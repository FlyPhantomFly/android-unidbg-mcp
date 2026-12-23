package com.github.unidbg.mcp;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.Emulator;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.apache.commons.io.IOUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.InputStream;
import java.io.PipedInputStream;
import java.io.PipedOutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.LongFunction;

public class McpServer {

    private static final Logger log = LoggerFactory.getLogger(McpServer.class);

    private final int port;
    private final McpTools mcpTools;
    private final Map<String, McpSession> sessions = new ConcurrentHashMap<>();
    private HttpServer httpServer;
    private ExecutorService executor;
    private PipedOutputStream commandPipe;
    private InputStream originalIn;
    private volatile boolean debugIdle;
    private final BlockingQueue<JSONObject> eventQueue = new LinkedBlockingQueue<>();

    public McpServer(Emulator<?> emulator, int port) {
        this.port = port;
        this.mcpTools = new McpTools(emulator, this);
    }

    public int getPort() {
        return port;
    }

    public void addCustomTool(String name, String description, String... paramNames) {
        mcpTools.addCustomTool(name, description, paramNames);
    }

    public void start() throws IOException {
        commandPipe = new PipedOutputStream();
        InputStream commandIn = new PipedInputStream(commandPipe, 65536);

        originalIn = System.in;
        System.setIn(new MergedInputStream(originalIn, commandIn));

        ThreadFactory daemonFactory = r -> {
            Thread t = new Thread(r);
            t.setDaemon(true);
            t.setName("mcp-server");
            return t;
        };
        executor = Executors.newCachedThreadPool(daemonFactory);
        httpServer = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), port), 0) /* LOCAL UB-05 */;
        httpServer.setExecutor(executor);
        httpServer.createContext("/sse", this::handleSse);
        httpServer.createContext("/message", this::handleMessage);
        httpServer.start();
    }

    public void stop() {
        for (McpSession session : sessions.values()) {
            session.close();
        }
        sessions.clear();
        if (httpServer != null) {
            httpServer.stop(0);
            httpServer = null;
        }
        if (executor != null) {
            executor.shutdownNow();
            executor = null;
        }
        if (commandPipe != null) {
            try {
                commandPipe.close();
            } catch (IOException ignored) {
            }
            commandPipe = null;
        }
        if (originalIn != null) {
            System.setIn(originalIn);
            originalIn = null;
        }
    }

    public void injectCommand(String command) {
        if (commandPipe != null) {
            try {
                commandPipe.write((command + "\n").getBytes(StandardCharsets.UTF_8));
                commandPipe.flush();
            } catch (IOException e) {
                log.warn("Failed to inject command: {}", command, e);
            }
        }
    }

    /** How long a tool call waits before a started operation is reported as still running. */
    private static final long OPERATION_TIMEOUT_SECONDS = 30;

    private static final class Operation {
        final Callable<JSONObject> body;
        final CompletableFuture<JSONObject> reply = new CompletableFuture<>();
        boolean started;
        /** The caller already got an interim reply; deliver the real result as a call_completed event. */
        boolean detached;
        boolean finished;
        volatile boolean stopRequested;

        Operation(Callable<JSONObject> body) {
            this.body = body;
        }

        synchronized boolean detach(JSONObject interimReply) {
            if (!started || reply.isDone()) {
                return false;
            }
            detached = true;
            reply.complete(interimReply);
            return true;
        }
    }

    // LOCAL UB-01: a queue instead of one slot guarded by a lock held for the whole native call, so
    // that tools still work while an operation is paused at a breakpoint.
    private final BlockingQueue<Operation> operations = new LinkedBlockingQueue<>();
    private volatile Operation activeOperation;
    private volatile Operation outermostOperation;

    /**
     * Execute an operation on the debugger thread (required for backend operations like hardware breakpoints).
     * Returns its result, or an interim reply if it pauses at a breakpoint or outlives the timeout; the
     * result then arrives as a call_completed event.
     */
    public JSONObject runOnDebuggerThread(Callable<JSONObject> body) {
        Operation operation = new Operation(body);
        operations.add(operation);
        wakeDebugger();
        try {
            return operation.reply.get(OPERATION_TIMEOUT_SECONDS, TimeUnit.SECONDS);
        } catch (TimeoutException e) {
            if (operations.remove(operation)) {
                return McpTools.errorResult("Operation timed out waiting for debugger thread");
            }
            // No effect if the operation finished while we were timing out: join() then gives its result.
            synchronized (operation) {
                if (operation.detach(McpTools.textResult("STILL RUNNING after " + OPERATION_TIMEOUT_SECONDS +
                        "s. The result will arrive as a call_completed event via poll_events. stop_execution ends the call."))) {
                    debugIdle = false; // refuse other tools; completion sets it back
                }
            }
            return operation.reply.join();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            operations.remove(operation);
            return McpTools.errorResult("Operation interrupted");
        } catch (ExecutionException e) {
            return McpTools.errorResult("Operation failed: " + e.getCause());
        }
    }

    private volatile int stopCount; // written by the debugger thread only

    /** Tells one stop from the next. */
    int getStopCount() {
        return stopCount;
    }

    private final Object commandLock = new Object();
    private long wakeUpsSent;
    private long wakeUpsHandled; // debugger thread only
    // LOCAL UB-09: step_until_mnemonic stops without any event. If the wake-up sent after a resume finds
    // emulation stopped and nothing reported it, report it here.
    private boolean reportSilentStop; // debugger thread only
    private long silentStopAfter;

    /**
     * Resume emulation. Call it from an operation, while paused: tools are refused from here on, until the
     * next stop or call_completed, so no other client can resume the same stop again.
     */
    void resume(String command) {
        debugIdle = false;
        synchronized (commandLock) { // wake-ups sent before the command are still read by the current stop
            reportSilentStop = true;
            silentStopAfter = wakeUpsSent;
            injectCommand(command);
            wakeDebugger();
        }
    }

    private void wakeDebugger() {
        synchronized (commandLock) {
            wakeUpsSent++;
            injectCommand("_mcp");
        }
    }

    private void reportSilentStop() {
        wakeUpsHandled++;
        if (!mcpTools.isRunning()) {
            debugIdle = true; // LOCAL UB-07: a resume that arrived after the call had ended left this false
        }
        if (!reportSilentStop || wakeUpsHandled <= silentStopAfter) {
            return;
        }
        reportSilentStop = false;
        if (!debugIdle && mcpTools.isRunning()) {
            queueEvent(mcpTools.describeStop());
        }
    }

    /** Runs every queued operation. Re-entered from the debugger loop while an operation is paused. */
    public void executePendingOperation() {
        reportSilentStop();
        Operation operation;
        while ((operation = operations.poll()) != null) {
            Operation outer = activeOperation;
            synchronized (operation) {
                operation.started = true;
            }
            activeOperation = operation;
            if (outer == null) {
                outermostOperation = operation;
            }
            JSONObject result;
            try {
                result = operation.body.call();
            } catch (Throwable t) { // LOCAL UB-01: an Error must not leave the caller waiting
                result = McpTools.errorResult("Operation failed: " + t);
            } finally {
                activeOperation = outer;
            }
            boolean detached;
            synchronized (operation) {
                detached = operation.detached;
                operation.finished = true;
                if (outer == null || detached) { // detaching refused other tools, also while a call is paused
                    debugIdle = true;
                }
                operation.reply.complete(result);
            }
            if (detached) {
                JSONObject event = new JSONObject(true);
                event.put("event", "call_completed");
                event.put("result", result);
                queueEvent(event);
            }
        }
    }

    /** LOCAL UB-13: end the native call in progress, whether it is running, paused or waiting. */
    public JSONObject stopCall() {
        Operation call = outermostOperation;
        if (call == null || !mcpTools.isCalling()) {
            return McpTools.errorResult("No call is in progress.");
        }
        call.stopRequested = true;
        long start = System.nanoTime(), lastRunning = start;
        while (System.nanoTime() - start < TimeUnit.SECONDS.toNanos(5)) {
            synchronized (call) { // a stop sent after the call has ended could hit the next one
                if (call.finished) {
                    return McpTools.textResult("Stopped. The call ends with a STOPPED result.");
                }
                if (mcpTools.isRunning()) {
                    lastRunning = System.nanoTime();
                    mcpTools.stopEmulation();
                }
            }
            if (!stopIfPaused(call) && System.nanoTime() - lastRunning > TimeUnit.MILLISECONDS.toNanos(300)) {
                mcpTools.abortWait();
            }
        }
        return McpTools.errorResult("The call did not stop. The Dynarmic backend cannot interrupt looping native code; restart the server.");
    }

    /**
     * Only a debugger loop runs queued operations, so one that runs during a call proves that the call is paused.
     * Resuming from inside it means that the "stop" cannot reach a later call.
     */
    private boolean stopIfPaused(Operation call) {
        Operation stop = new Operation(() -> {
            if (outermostOperation != call || !mcpTools.isRunning()) {
                return McpTools.errorResult("");
            }
            if (debugIdle) { // otherwise it has already been resumed
                resume("stop");
            }
            return McpTools.textResult("");
        });
        operations.add(stop);
        wakeDebugger();
        try {
            return !stop.reply.get(100, TimeUnit.MILLISECONDS).containsKey("isError");
        } catch (TimeoutException e) {
            operations.remove(stop);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (ExecutionException ignored) {
        }
        return false;
    }

    /** Runs body, on the debugger thread, while stopCall cannot stop emulation. */
    void withoutStops(Runnable body) {
        synchronized (outermostOperation) {
            body.run();
        }
    }

    boolean isStopRequested() {
        Operation call = outermostOperation;
        return call != null && call.stopRequested;
    }

    /** LOCAL UB-14: trace events beyond this are counted, not kept, until the client polls. */
    private static final int MAX_QUEUED_TRACE_EVENTS = 10000;
    private final AtomicLong droppedEvents = new AtomicLong();

    long takeDroppedEvents() {
        return droppedEvents.getAndSet(0);
    }

    public void queueEvent(JSONObject event) {
        if (event.getString("event").startsWith("trace_") && eventQueue.size() >= MAX_QUEUED_TRACE_EVENTS) {
            droppedEvents.incrementAndGet();
            return;
        }
        Operation paused = "breakpoint_hit".equals(event.getString("event")) ? activeOperation : null;
        if (paused == null) {
            eventQueue.add(event);
            return;
        }
        synchronized (paused) {
            eventQueue.add(event); // before the reply, or a client that polls at once would miss it
            stopCount++;
            debugIdle = true;
            paused.detach(McpTools.textResult("PAUSED at " + event.getString("pc") +
                    " before returning. Inspect state, then continue_execution; the result will arrive as a call_completed event via poll_events."));
        }
    }

    public int getPendingEventCount() {
        return eventQueue.size();
    }

    public List<JSONObject> pollEvents(long timeoutMs, int maxEvents) {
        List<JSONObject> events = new ArrayList<>();
        try {
            JSONObject first = eventQueue.poll(Math.max(0, timeoutMs), TimeUnit.MILLISECONDS);
            if (first != null) {
                events.add(first);
                eventQueue.drainTo(events, maxEvents - 1);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        return events;
    }

    public void broadcastNotification(String event, JSONObject data) {
        JSONObject notification = new JSONObject();
        notification.put("jsonrpc", "2.0");
        notification.put("method", "notifications/message");

        JSONObject params = new JSONObject();
        params.put("level", "info");
        params.put("logger", "unidbg");
        data.put("event", event);
        params.put("data", data.toJSONString());
        notification.put("params", params);

        sessions.entrySet().removeIf(entry -> entry.getValue().isClosed());
        for (McpSession session : sessions.values()) {
            session.sendNotification(notification);
        }
    }

    private void handleSse(HttpExchange exchange) throws IOException {
        String method = exchange.getRequestMethod();
        log.debug("[MCP] /sse {} from {} headers={}", method, exchange.getRemoteAddress(),
                exchange.getRequestHeaders().entrySet());
        if (rejectNonLocal(exchange)) {
            return;
        }
        if ("POST".equals(method)) {
            handleStreamableHttp(exchange);
            return;
        }
        if (!"GET".equals(method)) {
            log.debug("[MCP] /sse rejected method: {}", method);
            sendErrorResponse(exchange, 405, "Method Not Allowed");
            return;
        }

        McpSession session = new McpSession();
        sessions.put(session.getSessionId(), session);
        log.debug("[MCP] SSE session created: {}", session.getSessionId());

        session.attachSseStream(exchange);
        session.sendEndpointEvent(""); // LOCAL UB-05: relative, so it matches whichever loopback name the client used

        while (!session.isClosed()) {
            try {
                TimeUnit.SECONDS.sleep(5);
                session.sendKeepAlive(); // LOCAL UB-06: the only way to notice that the client left
            } catch (InterruptedException e) {
                break;
            }
        }
        log.debug("[MCP] SSE session closed: {}", session.getSessionId());
        sessions.remove(session.getSessionId());
    }

    private void handleStreamableHttp(HttpExchange exchange) throws IOException {
        String body = IOUtils.toString(exchange.getRequestBody(), StandardCharsets.UTF_8);
        log.debug("[MCP] /sse POST body: {}", body);
        JSONObject request;
        try {
            request = JSON.parseObject(body);
        } catch (Exception e) {
            log.warn("[MCP] Invalid JSON in /sse POST: {}", e.getMessage());
            sendErrorResponse(exchange, 400, "Invalid JSON: " + e.getMessage());
            return;
        }
        if (request == null) {
            sendErrorResponse(exchange, 400, "Empty JSON body");
            return;
        }

        String rpcMethod = request.getString("method");
        Object id = request.get("id");

        if (rpcMethod != null && rpcMethod.startsWith("notifications/")) {
            log.debug("[MCP] notification: {}", rpcMethod);
            exchange.sendResponseHeaders(202, -1);
            exchange.close();
            return;
        }

        JSONObject response = buildJsonRpcResponse(id, rpcMethod, request.getJSONObject("params"));

        byte[] responseBytes = response.toJSONString().getBytes(StandardCharsets.UTF_8);
        log.debug("[MCP] /sse POST response ({}): {} bytes", rpcMethod, responseBytes.length);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(200, responseBytes.length);
        exchange.getResponseBody().write(responseBytes);
        exchange.close();
    }

    private void handleMessage(HttpExchange exchange) throws IOException {
        if (rejectNonLocal(exchange)) {
            return;
        }

        if (!"POST".equals(exchange.getRequestMethod())) {
            sendErrorResponse(exchange, 405, "Method Not Allowed");
            return;
        }

        String query = exchange.getRequestURI().getQuery();
        String sessionId = null;
        if (query != null) {
            for (String param : query.split("&")) {
                if (param.startsWith("sessionId=")) {
                    sessionId = param.substring("sessionId=".length());
                    break;
                }
            }
        }

        McpSession session = sessionId != null ? sessions.get(sessionId) : null;
        if (session == null) {
            sendErrorResponse(exchange, 400, "Invalid session");
            return;
        }

        String body = IOUtils.toString(exchange.getRequestBody(), StandardCharsets.UTF_8);
        JSONObject request;
        try {
            request = JSON.parseObject(body);
        } catch (Exception e) {
            log.warn("[MCP] Invalid JSON in /message: {}", e.getMessage());
            sendErrorResponse(exchange, 400, "Invalid JSON: " + e.getMessage());
            return;
        }
        if (request == null) {
            sendErrorResponse(exchange, 400, "Empty JSON body");
            return;
        }

        exchange.sendResponseHeaders(202, -1);
        exchange.close();

        String method = request.getString("method");
        Object id = request.get("id");

        if ("notifications/initialized".equals(method) || (method != null && method.startsWith("notifications/"))) {
            return;
        }

        JSONObject response = buildJsonRpcResponse(id, method, request.getJSONObject("params"));

        session.sendJsonRpcResponse(response);
    }

    private JSONObject buildJsonRpcResponse(Object id, String method, JSONObject params) {
        JSONObject response = new JSONObject();
        response.put("jsonrpc", "2.0");
        response.put("id", id);
        try {
            JSONObject result = dispatch(method, params);
            response.put("result", result);
        } catch (Exception e) {
            JSONObject error = new JSONObject();
            error.put("code", -32603);
            error.put("message", e.getMessage());
            response.put("error", error);
        }
        return response;
    }

    private JSONObject dispatch(String method, JSONObject params) {
        if ("initialize".equals(method)) {
            return handleInitialize();
        }
        if ("tools/list".equals(method)) {
            return handleToolsList();
        }
        if ("tools/call".equals(method)) {
            return handleToolsCall(params);
        }
        if ("ping".equals(method)) {
            return new JSONObject();
        }
        throw new RuntimeException("Unknown method: " + method);
    }

    private JSONObject handleInitialize() {
        JSONObject result = new JSONObject();

        JSONObject serverInfo = new JSONObject();
        serverInfo.put("name", "unidbg-mcp");
        serverInfo.put("version", "1.0.0");
        result.put("serverInfo", serverInfo);

        JSONObject capabilities = new JSONObject();
        JSONObject tools = new JSONObject();
        tools.put("listChanged", false);
        capabilities.put("tools", tools);
        JSONObject logging = new JSONObject();
        capabilities.put("logging", logging);
        result.put("capabilities", capabilities);

        result.put("protocolVersion", "2024-11-05");
        result.put("instructions", buildInstructions());
        return result;
    }

    private String buildInstructions() {
        return "unidbg MCP — ARM emulator debugger for Android/iOS native libraries.\n\n" +
                "## State\n" +
                "- debug_idle=true: paused, tools ready. false: running, only execution tools + poll_events work.\n" +
                "- isRunning=true: cannot call call_function/call_symbol/dump_objc_class/dump_gpb_protobuf/allocate_memory(malloc).\n\n" +
                "## Modes\n" +
                "1. Breakpoint debug: paused at breakpoint, all tools available. Resume → next bp or exit.\n" +
                "2. Custom tools (DebugRunnable): repeatable execution, set bp/trace BEFORE calling custom tool, poll_events after.\n\n" +
                "## Execution Flow\n" +
                "call_function/call_symbol return the result. If they reply PAUSED (breakpoint) or STILL RUNNING, the result arrives later as a call_completed event.\n" +
                "While paused: inspect, then continue_execution or a step tool, then poll_events for breakpoint_hit or call_completed.\n" +
                "stop_execution ends a call that is paused, waiting or never returns.\n\n" +
                "## call_function/call_symbol Arg Format\n" +
                "Args array elements MUST be strings:\n" +
                "- Hex integer: \"0x1234\" or \"1234\" (BOTH parsed as hex. \"128\"=0x128=296 decimal)\n" +
                "- 64-bit integer (long long, jlong) on a 32-bit target: \"l:0x1234\"\n" +
                "- C string: \"s:hello world\" (auto-allocated)\n" +
                "- Byte array: \"b:48656c6c6f\" (hex-encoded, auto-allocated)\n" +
                "- Null: \"null\"\n" + mcpTools.getExtraArgHelp() + "\n" +
                "## Backend Capabilities\n" +
                "- Unicorn/Unicorn2: FULL (all tools)\n" +
                "- Hypervisor: PARTIAL (limited hw breakpoints, 1 code trace, no next_block/step_until_mnemonic)\n" +
                "- Dynarmic: MINIMAL (calls, memory, patches, breakpoints and step_out; no trace or other steps; a breakpoint address reads as brk)\n" +
                "- KVM: MINIMAL (breakpoints only, no trace/step)\n\n" +
                "## Tips\n" +
                "- Prefer add_breakpoint_by_symbol/add_breakpoint_by_offset over find_symbol + add_breakpoint.\n" +
                "- Use read_string/read_std_string/read_typed/read_pointer for structured data.\n" +
                "- find_symbol only has .dynsym/exports. For stripped symbols: address = module_base + IDA_offset.\n" +
                "- allocate_memory: malloc when stopped (efficient), mmap when running (page-aligned). free_memory to release.\n" +
                "- iOS: dump_objc_class/dump_gpb_protobuf call ObjC runtime internally, WILL modify registers/stack.";
    }

    private JSONObject handleToolsList() {
        JSONObject result = new JSONObject();
        JSONArray toolsArray = mcpTools.getToolSchemas();
        result.put("tools", toolsArray);
        return result;
    }

    private JSONObject handleToolsCall(JSONObject params) {
        if (params == null || params.getString("name") == null) {
            throw new IllegalArgumentException("tools/call needs params with a tool name");
        }
        String name = params.getString("name");
        JSONObject arguments = params.getJSONObject("arguments");
        if (arguments == null) {
            arguments = new JSONObject();
        }
        return mcpTools.callTool(name, arguments);
    }

    /**
     * LOCAL UB-05: refuse web pages (foreign Origin) and DNS rebinding (foreign Host).
     */
    private boolean rejectNonLocal(HttpExchange exchange) throws IOException {
        String host = exchange.getRequestHeaders().getFirst("Host");
        String origin = exchange.getRequestHeaders().getFirst("Origin");
        if (isLoopback("http://" + host) && (origin == null || isLoopback(origin))) {
            return false;
        }
        sendErrorResponse(exchange, 403, "Forbidden: local clients only");
        return true;
    }

    private static boolean isLoopback(String url) {
        try {
            String host = URI.create(url).getHost();
            return "localhost".equalsIgnoreCase(host) || "127.0.0.1".equals(host);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private void sendErrorResponse(HttpExchange exchange, int code, String message) throws IOException {
        byte[] bytes = message.getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(code, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }

    /** LOCAL EXTENSION, see {@link McpTools#setCallExtension}. */
    public void setCallExtension(String help, Consumer<List<Long>> beforeCall, Function<String, Object> args, LongFunction<String> result) {
        mcpTools.setCallExtension(help, beforeCall, args, result);
    }

    public void setDebugIdle(boolean idle) {
        this.debugIdle = idle;
    }

    public boolean isDebugIdle() {
        return debugIdle;
    }
}
