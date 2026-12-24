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
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.LongFunction;

public class McpServer {

    private static final Logger log = LoggerFactory.getLogger(McpServer.class);

    /** LOCAL EXTENSION: the version of the jar, or "unknown" when run from an unidbg source tree. */
    static final String VERSION = readVersion();

    private static String readVersion() {
        Properties properties = new Properties();
        try (InputStream in = McpServer.class.getResourceAsStream("/META-INF/maven/com.github.dragon/unidbg-mcp/pom.properties")) {
            if (in != null) {
                properties.load(in);
            }
        } catch (IOException e) {
            log.warn("Cannot read the version", e);
        }
        return properties.getProperty("version", "unknown");
    }

    private final int port;
    private volatile McpTools mcpTools; // another one after reset_emulator or load_library
    private final Map<String, McpSession> sessions = new ConcurrentHashMap<>();
    private HttpServer httpServer;
    private ExecutorService executor;
    private volatile boolean debugIdle;
    private final BlockingQueue<JSONObject> eventQueue = new LinkedBlockingQueue<>();

    public McpServer(Emulator<?> emulator, int port) {
        this.port = port;
        this.mcpTools = new McpTools(emulator, this);
        mcpTools.loadEnded();
    }

    public int getPort() {
        return port;
    }

    public void addCustomTool(String name, String description, String... paramNames) {
        mcpTools.addCustomTool(name, description, paramNames);
    }

    public void start() throws IOException {
        ThreadFactory daemonFactory = r -> {
            Thread t = new Thread(r);
            t.setDaemon(true);
            t.setName("mcp-server");
            return t;
        };
        executor = Executors.newCachedThreadPool(daemonFactory);
        httpServer = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), port), 0) /* LOCAL UB-05 */;
        httpServer.setExecutor(executor);
        httpServer.createContext("/mcp", this::handleMcp);
        httpServer.createContext("/sse", this::handleSse);
        httpServer.createContext("/message", this::handleMessage);
        httpServer.start();
    }

    public void stop() {
        mcpTools.closeTraceFile();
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
    }

    /** How long a tool call waits before a started operation is reported as still running. */
    private static final long OPERATION_TIMEOUT_SECONDS = 30;

    private static final class Operation {
        final Callable<JSONObject> body;
        final CompletableFuture<JSONObject> reply = new CompletableFuture<>();
        boolean started;
        /** The caller already got an interim reply; deliver the real result as a call_completed event. */
        volatile boolean detached;
        volatile boolean finished;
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
        return runOnDebuggerThread(new Operation(body));
    }

    private static final long ABANDON_CHECK_NANOS = TimeUnit.MILLISECONDS.toNanos(100);

    /**
     * LOCAL UB-30: runs a native call. If its client gives up on it, the result becomes a call_completed event, as for a call that
     * outlives the timeout: it cannot be had again without another call.
     */
    JSONObject runCall(Callable<JSONObject> body) {
        Caller caller = currentCaller.get();
        if (caller == null) {
            return runOnDebuggerThread(body);
        }
        Operation operation = new Operation(body);
        long start = System.nanoTime();
        waitingCallers.add(caller);
        try {
            JSONObject result = runOnDebuggerThread(operation);
            // The check takes a few milliseconds, and nobody gives up on a call that takes less than that
            if (System.nanoTime() - start > ABANDON_CHECK_NANOS && operation.finished && !operation.detached && caller.hasLeft()) {
                queueCompleted(result);
            }
            return result;
        } finally {
            waitingCallers.remove(caller);
        }
    }

    private void queueCompleted(JSONObject result) {
        JSONObject event = new JSONObject(true);
        event.put("event", "call_completed");
        event.put("result", result);
        queueEvent(event);
    }

    private JSONObject runOnDebuggerThread(Operation operation) {
        operations.add(operation);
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

    private DebuggerLoop debuggerLoop; // debugger thread only: the innermost one
    private Consumer<DebuggerLoop> resumption; // debugger thread only

    /**
     * Resume emulation. Call it from an operation, while paused: tools are refused from here on, until the
     * next stop or call_completed, so no other client can resume the same stop again.
     * @param how what to set up for the next stop
     */
    void resume(Consumer<DebuggerLoop> how) {
        debugIdle = false;
        resumption = how;
    }

    /**
     * Runs the queued operations, waiting for the first at most the timeout. The debugger's loop calls this again and again, also while
     * an operation is paused. Returns true to leave the loop, which resumes emulation.
     */
    public boolean serve(DebuggerLoop loop, long timeout, TimeUnit unit) throws InterruptedException {
        if (afterSwitch != null) {
            Runnable finish = afterSwitch;
            afterSwitch = null;
            finish.run();
        }
        Operation operation = operations.poll(timeout, unit);
        while (operation != null) {
            run(operation, loop);
            operation = operations.poll();
        }
        Consumer<DebuggerLoop> how = resumption;
        if (how == null) {
            return false;
        }
        resumption = null;
        how.accept(loop);
        return true;
    }

    private void run(Operation operation, DebuggerLoop loop) {
        Operation outer = activeOperation;
        DebuggerLoop outerLoop = debuggerLoop;
        synchronized (operation) {
            operation.started = true;
        }
        activeOperation = operation;
        debuggerLoop = loop;
        if (outer == null) {
            outermostOperation = operation;
        }
        JSONObject result;
        try {
            result = operation.body.call();
        } catch (Throwable t) { // LOCAL UB-01: an Error must not leave the caller waiting
            result = McpTools.errorResult("Operation failed: " + (t instanceof IllegalArgumentException && t.getMessage() != null ? t.getMessage() : t));
        } finally {
            activeOperation = outer;
            debuggerLoop = outerLoop;
        }
        if (switched) { // answer from the loop of the new debugger, which is the first to be ready for the next request
            switched = false;
            JSONObject reply = result;
            afterSwitch = () -> finish(operation, outer, reply);
            throw new TargetSwitched();
        }
        finish(operation, outer, result);
    }

    /** Runs a custom tool: its name, then its arguments. Call it from an operation. */
    void runCustomTool(String[] args) throws Exception {
        debuggerLoop.runTool(args);
    }

    /** The debugger's loop takes commands from now on. */
    public void loopEntered() {
        debugIdle = true;
    }

    /** The debugger's loop ended, which resumes emulation. */
    public void loopExited() {
        debugIdle = false;
    }

    /** Tools that come in while a call runs wait for its end or for its next stop, so there is nothing to do. */
    public void executionStarted() {
    }

    /** Called at every stop. Traces last for the whole call here, see {@link McpTools}. */
    public void stopTraces() {
    }

    private volatile RuntimeException emulateFailure;

    /** Emulation ended with an exception, for which a call returns -1. */
    public void emulateFailed(RuntimeException e) {
        emulateFailure = e;
    }

    RuntimeException takeEmulateFailure() {
        RuntimeException failure = emulateFailure;
        emulateFailure = null;
        return failure;
    }

    /** A stop at a breakpoint or a step, or the end of a run that the console started. */
    public void publishStop(JSONObject event, boolean pause) {
        publishEvent(event);
    }

    public void publishEvent(JSONObject event) {
        queueEvent(event);
        broadcastNotification(event);
    }

    private void finish(Operation operation, Operation outer, JSONObject result) {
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
            queueCompleted(result);
        }
    }

    /** LOCAL EXTENSION: a new emulator with its library, ready to take over. */
    public static final class Target {
        final String description;
        final Runnable activate;

        /** @param activate runs just before the old emulator is closed; it must detach that one's debugger from this server */
        public Target(String description, Runnable activate) {
            this.description = description;
            this.activate = activate;
        }
    }

    /** LOCAL EXTENSION: how the host starts another emulator, for reset_emulator and load_library. */
    public interface TargetLoader {
        /**
         * Runs on the debugger thread. Must not change anything about the current target.
         * @param library null for the current one
         * @param created to be told about the new emulator before any of its code runs, so that stop_execution can reach it
         */
        Target load(String library, Consumer<Emulator<?>> created) throws Exception;
    }

    /** LOCAL EXTENSION: leaves the loop of the old emulator's debugger. The host then runs the new one's. An Error, as that loop catches exceptions. */
    public static final class TargetSwitched extends Error {
        TargetSwitched() {
            super("another emulator took over", null, false, false);
        }
    }

    private TargetLoader targetLoader;
    private volatile McpTools loading;
    private boolean switched; // debugger thread only
    private Runnable afterSwitch; // debugger thread only

    public void setTargetLoader(TargetLoader loader) {
        targetLoader = loader;
    }

    boolean canSwitchTarget() {
        return targetLoader != null;
    }

    McpTools getTools() {
        return mcpTools;
    }

    /** The old emulator goes only once the new one works. */
    JSONObject switchTarget(String library) {
        McpTools old = mcpTools;
        if (old.isRunning()) {
            return McpTools.errorResult(stuck ? STUCK : "A call is paused. End it with continue_execution or stop_execution first.");
        }
        try {
            Target target = targetLoader.load(library, emulator -> loading = old.forEmulator(emulator));
            McpTools next = loading;
            if (isStopRequested()) {
                next.close();
                return McpTools.textResult("STOPPED by stop_execution while loading. The emulator from before is still there, unchanged.");
            }
            next.loadEnded();
            target.activate.run();
            loading = null;
            mcpTools = next;
            switched = true;
            eventQueue.removeIf(event -> !"call_completed".equals(event.getString("event"))); // of the old emulator
            takeDroppedEvents();
            old.close();
            return McpTools.textResult(target.description);
        } catch (Throwable t) {
            if (loading != null) {
                loading.close();
            }
            return isStopRequested() ? McpTools.textResult("STOPPED by stop_execution while loading. The emulator from before is still there, unchanged.") :
                    McpTools.errorResult("Loading failed: " + (t.getMessage() == null ? t : t.getMessage()) + ". The emulator from before is still there, unchanged.");
        } finally {
            loading = null;
        }
    }

    /** LOCAL UB-13: end the native call in progress, whether it is running, paused or waiting. */
    public JSONObject stopCall() {
        Operation call = outermostOperation;
        McpTools beingLoaded = loading;
        McpTools tools = beingLoaded == null ? mcpTools : beingLoaded;
        if (call == null || !tools.isCalling()) {
            return McpTools.errorResult("No call is in progress.");
        }
        if (stuck) {
            return McpTools.errorResult(STUCK);
        }
        call.stopRequested = true;
        long start = System.nanoTime(), lastRunning = start;
        while (System.nanoTime() - start < TimeUnit.SECONDS.toNanos(5)) {
            synchronized (call) { // a stop sent after the call has ended could hit the next one
                if (call.finished) {
                    return McpTools.textResult("Stopped. The call ends with a STOPPED result.");
                }
                if (tools.isRunning()) {
                    lastRunning = System.nanoTime();
                    tools.stopEmulation();
                }
            }
            if (!stopIfPaused(call) && System.nanoTime() - lastRunning > TimeUnit.MILLISECONDS.toNanos(300)) {
                tools.abortWait();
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
                resume(loop -> mcpTools.stopEmulation());
            }
            return McpTools.textResult("");
        });
        operations.add(stop);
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

    /**
     * LOCAL UB-31: Dynarmic's native code reports an instruction it cannot run and then aborts the process, whatever we do. We
     * only have the time until we return to it, so never do: the state can still be read, and the client decides when to restart.
     */
    static final String STUCK = "Dynarmic cannot run the instruction at this address, and going on or stopping here would end the server. " +
            "Read what you need, then restart the server. The Unicorn2 backend can stop such a call.";
    private volatile boolean stuck;

    boolean isStuck() {
        return stuck;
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
        if (paused != null && mcpTools.isDynarmicAborting()) {
            stuck = true;
            event.put("note", STUCK);
        }
        if (paused == null) {
            addEvent(event);
            return;
        }
        synchronized (paused) {
            addEvent(event); // before the reply, or a client that polls at once would miss it
            stopCount++;
            debugIdle = true;
            paused.detach(McpTools.textResult("PAUSED at " + event.getString("pc") + " before returning. " + (stuck ? STUCK :
                    "Inspect state, then continue_execution; the result will arrive as a call_completed event via poll_events.")));
        }
    }

    public int getPendingEventCount() {
        return eventQueue.size();
    }

    /**
     * LOCAL UB-27: the client behind a request. One that gave up on poll_events must not take events any more: they
     * would be lost, as would the result of a call. It either says so (notifications/cancelled) or just closes the connection.
     */
    private abstract static class Caller {
        final McpSession session;
        String requestId;
        volatile boolean cancelled;

        Caller(McpSession session) {
            this.session = session;
        }

        /** Sends something without meaning. */
        abstract void probe() throws IOException;

        final boolean hasLeft() {
            if (cancelled) {
                return true;
            }
            try {
                probe(); // to a closed connection, the first write still succeeds
                Thread.sleep(5);
                probe();
            } catch (IOException e) {
                return true;
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return true;
            }
            return cancelled;
        }
    }

    private static final long CALLER_CHECK_MS = 1000;
    private final ThreadLocal<Caller> currentCaller = new ThreadLocal<>();
    private final Set<Caller> waitingCallers = ConcurrentHashMap.newKeySet();

    public List<JSONObject> pollEvents(long timeoutMs, int maxEvents) {
        List<JSONObject> events = new ArrayList<>();
        if (eventQueue.drainTo(events, maxEvents) > 0) {
            return events;
        }
        Caller caller = currentCaller.get();
        if (caller != null) {
            waitingCallers.add(caller);
        }
        long start = System.nanoTime();
        try {
            while (events.isEmpty()) {
                synchronized (eventQueue) {
                    long left = timeoutMs - TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
                    if (eventQueue.isEmpty()) {
                        if (left <= 0) {
                            break;
                        }
                        eventQueue.wait(Math.min(left, CALLER_CHECK_MS));
                    }
                }
                if (caller != null && caller.hasLeft()) {
                    break;
                }
                eventQueue.drainTo(events, maxEvents);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            if (caller != null) {
                waitingCallers.remove(caller);
            }
        }
        return events;
    }

    private void addEvent(JSONObject event) {
        synchronized (eventQueue) {
            eventQueue.add(event);
            eventQueue.notifyAll();
        }
    }

    /**
     * A request id is unique for one client only. If this ends another client's poll, that client just polls again; if it hits
     * another client's call, that client gets the reply all the same. The call itself goes on: stop_execution ends it.
     */
    private void cancelRequest(Object params, McpSession session) {
        Object id = params instanceof JSONObject ? ((JSONObject) params).get("requestId") : null;
        if (id == null) {
            return;
        }
        for (Caller caller : waitingCallers) {
            if (caller.session == session && id.toString().equals(caller.requestId)) {
                caller.cancelled = true;
            }
        }
        synchronized (eventQueue) {
            eventQueue.notifyAll();
        }
    }

    public void broadcastNotification(JSONObject data) {
        JSONObject notification = new JSONObject();
        notification.put("jsonrpc", "2.0");
        notification.put("method", "notifications/message");

        JSONObject params = new JSONObject();
        params.put("level", "info");
        params.put("logger", "unidbg");
        params.put("data", data.toJSONString());
        notification.put("params", params);

        sessions.entrySet().removeIf(entry -> entry.getValue().isClosed());
        for (McpSession session : sessions.values()) {
            if (session.wantsInfo()) {
                session.sendNotification(notification);
            }
        }
    }

    /** Streamable HTTP: POST takes a message, GET opens a stream of notifications. */
    private void handleMcp(HttpExchange exchange) throws IOException {
        handleEndpoint(exchange, false);
    }

    /** The older HTTP+SSE transport: GET opens a session, whose messages go to /message. A POST is taken as Streamable HTTP. */
    private void handleSse(HttpExchange exchange) throws IOException {
        handleEndpoint(exchange, true);
    }

    private void handleEndpoint(HttpExchange exchange, boolean withSession) throws IOException {
        String method = exchange.getRequestMethod();
        log.debug("[MCP] {} {} from {} headers={}", exchange.getRequestURI().getPath(), method, exchange.getRemoteAddress(),
                exchange.getRequestHeaders().entrySet());
        if (rejectNonLocal(exchange)) {
            return;
        }
        String version = exchange.getRequestHeaders().getFirst("MCP-Protocol-Version");
        if (version != null && !PROTOCOL_VERSIONS.contains(version)) { // also tells clients of a later protocol to fall back to initialize
            sendErrorResponse(exchange, 400, "Unsupported MCP-Protocol-Version. Supported: " + String.join(", ", PROTOCOL_VERSIONS));
            return;
        }
        if ("POST".equals(method)) {
            handleStreamableHttp(exchange);
        } else if ("GET".equals(method)) {
            streamSession(exchange, withSession);
        } else {
            exchange.getResponseHeaders().set("Allow", "GET, POST");
            sendErrorResponse(exchange, 405, "Method Not Allowed");
        }
    }

    /** Holds a stream open until the client leaves. */
    private void streamSession(HttpExchange exchange, boolean withEndpoint) throws IOException {
        McpSession session = new McpSession();
        sessions.put(session.getSessionId(), session);
        log.debug("[MCP] SSE session created: {}", session.getSessionId());

        session.attachSseStream(exchange);
        if (withEndpoint) {
            session.sendEndpointEvent(""); // LOCAL UB-05: relative, so it matches whichever loopback name the client used
        } else {
            session.sendKeepAlive(); // the response headers only leave with the first data
        }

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

    /** Takes one message or, as protocol 2025-03-26 wants, a batch of them. */
    private void handleStreamableHttp(HttpExchange exchange) throws IOException {
        String path = exchange.getRequestURI().getPath();
        String body = IOUtils.toString(exchange.getRequestBody(), StandardCharsets.UTF_8);
        log.debug("[MCP] {} POST body: {}", path, body);
        Object parsed;
        try {
            parsed = JSON.parse(body);
        } catch (Exception e) {
            log.warn("[MCP] Invalid JSON in {} POST: {}", path, e.getMessage());
            sendErrorResponse(exchange, 400, "Invalid JSON: " + e.getMessage());
            return;
        }
        boolean batch = parsed instanceof JSONArray;
        List<?> messages = batch ? (JSONArray) parsed : Collections.singletonList(parsed);
        if (messages.isEmpty() || !messages.stream().allMatch(message -> message instanceof JSONObject)) {
            sendErrorResponse(exchange, 400, "The body must be a JSON-RPC message, or an array of them");
            return;
        }

        List<JSONObject> requests = new ArrayList<>();
        for (Object message : messages) {
            JSONObject request = (JSONObject) message;
            String method = request.getString("method");
            if (method == null && (request.containsKey("result") || request.containsKey("error"))) {
                continue; // a response, but we never ask anything
            }
            if (method == null || !method.startsWith("notifications/")) {
                requests.add(request);
                continue;
            }
            log.debug("[MCP] notification: {}", method);
            if ("notifications/cancelled".equals(method)) {
                cancelRequest(request.get("params"), null);
            }
        }
        if (requests.isEmpty()) {
            exchange.sendResponseHeaders(202, -1);
            exchange.close();
            return;
        }

        boolean[] started = new boolean[1];
        JSONArray responses = new JSONArray();
        for (JSONObject request : requests) {
            responses.add(buildJsonRpcResponse(request.get("id"), request.getString("method"), request.get("params"), new Caller(null) {
                @Override
                void probe() throws IOException {
                    if (!started[0]) {
                        started[0] = true;
                        exchange.getResponseHeaders().set("Content-Type", "application/json");
                        exchange.sendResponseHeaders(200, 0);
                    }
                    exchange.getResponseBody().write(' '); // allowed before the JSON text
                    exchange.getResponseBody().flush();
                }
            }));
        }

        byte[] responseBytes = (batch ? responses.toJSONString() : responses.getJSONObject(0).toJSONString()).getBytes(StandardCharsets.UTF_8);
        log.debug("[MCP] {} POST response: {} bytes", path, responseBytes.length);
        if (!started[0]) {
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, responseBytes.length);
        }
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

        if ("notifications/cancelled".equals(method)) {
            cancelRequest(request.get("params"), session);
        }
        if (method != null && method.startsWith("notifications/")) {
            return;
        }

        JSONObject response = buildJsonRpcResponse(id, method, request.get("params"), new Caller(session) {
            @Override
            void probe() throws IOException {
                session.sendKeepAlive();
                if (session.isClosed()) {
                    throw new IOException("session closed");
                }
            }
        });

        session.sendJsonRpcResponse(response);
    }

    // LOCAL UB-24: JSON-RPC error codes, and a reply instead of a dropped connection when params is not an object
    private static final int METHOD_NOT_FOUND = -32601;
    private static final int INVALID_PARAMS = -32602;
    private static final int INTERNAL_ERROR = -32603;

    private static final class RpcException extends RuntimeException {
        final int code;

        RpcException(int code, String message) {
            super(message);
            this.code = code;
        }
    }

    private static JSONObject asObject(String name, Object value) {
        if (value != null && !(value instanceof JSONObject)) {
            throw new RpcException(INVALID_PARAMS, name + " must be an object");
        }
        return value == null ? new JSONObject() : (JSONObject) value;
    }

    private JSONObject buildJsonRpcResponse(Object id, String method, Object params, Caller caller) {
        caller.requestId = String.valueOf(id);
        currentCaller.set(caller);
        JSONObject response = new JSONObject();
        response.put("jsonrpc", "2.0");
        response.put("id", id);
        try {
            JSONObject result = dispatch(method, asObject("params", params), caller.session);
            response.put("result", result);
        } catch (Exception e) {
            JSONObject error = new JSONObject();
            error.put("code", e instanceof RpcException ? ((RpcException) e).code : INTERNAL_ERROR);
            error.put("message", e.getMessage());
            response.put("error", error);
        } finally {
            currentCaller.remove();
        }
        return response;
    }

    private JSONObject dispatch(String method, JSONObject params, McpSession session) {
        if ("initialize".equals(method)) {
            return handleInitialize(params);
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
        if ("logging/setLevel".equals(method)) {
            return handleSetLevel(params, session);
        }
        throw new RpcException(METHOD_NOT_FOUND, "Unknown method: " + method);
    }

    private static final List<String> LOG_LEVELS = Arrays.asList("debug", "info", "notice", "warning", "error", "critical", "alert", "emergency");

    /** Notifications go to SSE sessions only, all with level info. */
    private JSONObject handleSetLevel(JSONObject params, McpSession session) {
        int level = LOG_LEVELS.indexOf(params.getString("level"));
        if (level < 0) {
            throw new RpcException(INVALID_PARAMS, "level must be one of " + String.join(", ", LOG_LEVELS));
        }
        if (session != null) {
            session.setWantsInfo(level <= LOG_LEVELS.indexOf("info"));
        }
        return new JSONObject();
    }

    /** Those that start with initialize, oldest first. */
    private static final List<String> PROTOCOL_VERSIONS = Arrays.asList("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25");

    private JSONObject handleInitialize(JSONObject params) {
        JSONObject result = new JSONObject();

        JSONObject serverInfo = new JSONObject();
        serverInfo.put("name", "unidbg-mcp");
        serverInfo.put("version", VERSION);
        result.put("serverInfo", serverInfo);

        JSONObject capabilities = new JSONObject();
        JSONObject tools = new JSONObject();
        tools.put("listChanged", false);
        capabilities.put("tools", tools);
        JSONObject logging = new JSONObject();
        capabilities.put("logging", logging);
        result.put("capabilities", capabilities);

        String requested = params.getString("protocolVersion");
        result.put("protocolVersion", PROTOCOL_VERSIONS.contains(requested) ? requested : PROTOCOL_VERSIONS.get(PROTOCOL_VERSIONS.size() - 1));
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
                "- Floating point: \"f:1.5\" (float), \"d:1.5\" (double). If the function returns one, set return_type\n" +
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
                "- Large data: save_memory and load_memory copy between memory and a file, instead of hex in the conversation.\n" +
                "- To see who calls a function, with what and what it returns: add_hook, call, read_hook_log. It does not pause, unlike a breakpoint.\n" +
                "- To try many inputs from the same state: save_snapshot, call, restore_snapshot, call, ...\n" +
                (canSwitchTarget() ? "- reset_emulator starts afresh with the same library, load_library with another one. Both discard breakpoints, patches and memory.\n" : "") +
                "- iOS: dump_objc_class/dump_gpb_protobuf call ObjC runtime internally, WILL modify registers/stack.";
    }

    private JSONObject handleToolsList() {
        JSONObject result = new JSONObject();
        JSONArray toolsArray = mcpTools.getToolSchemas();
        result.put("tools", toolsArray);
        return result;
    }

    private JSONObject handleToolsCall(JSONObject params) {
        String name = params.getString("name");
        if (name == null) {
            throw new RpcException(INVALID_PARAMS, "tools/call needs params with a tool name");
        }
        return mcpTools.callTool(name, asObject("arguments", params.get("arguments")));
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

    /** LOCAL EXTENSION, see {@link McpTools#addHostTool}. */
    public void addHostTool(String name, String description, Map<String, String> params, Function<JSONObject, String> body) {
        mcpTools.addHostTool(name, description, params, body);
    }

    public boolean isDebugIdle() {
        return debugIdle;
    }
}
