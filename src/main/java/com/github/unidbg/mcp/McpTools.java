package com.github.unidbg.mcp;

import capstone.api.Instruction;
import capstone.api.RegsAccess;
import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONException;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.Emulator;
import com.github.unidbg.EndedCall;
import com.github.unidbg.Family;
import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.TraceHook;
import com.github.unidbg.arm.ARM;
import com.github.unidbg.arm.Cpsr;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.debugger.BreakPoint;
import com.github.unidbg.debugger.Debugger;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.MemoryBlock;
import com.github.unidbg.memory.MemRegion;
import com.github.unidbg.memory.MemoryMap;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.thread.Task;
import com.github.unidbg.unwind.Frame;
import com.github.unidbg.unwind.Unwinder;
import com.github.zhkl0228.demumble.DemanglerFactory;
import com.github.unidbg.arm.AbstractARMDebugger;
import com.github.unidbg.signal.SignalTask;
import com.github.unidbg.thread.Task;
import com.github.unidbg.thread.ThreadDispatcher;
import com.github.unidbg.thread.UniThreadDispatcher;
import com.github.unidbg.thread.Waiter;
import com.github.zhkl0228.demumble.GccDemangler;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.IntByReference;
import com.sun.jna.ptr.PointerByReference;
import keystone.KeystoneArchitecture;
import keystone.KeystoneError;
import keystone.KeystoneMode;
import keystone.exceptions.AssembleFailedKeystoneException;
import keystone.exceptions.OpenFailedKeystoneException;
import keystone.natives.DirectMappingKeystoneNative;
import org.apache.commons.codec.DecoderException;
import org.apache.commons.codec.binary.Hex;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.Arm64Const;
import unicorn.ArmConst;
import unicorn.UnicornConst;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.Callable;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.LongFunction;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class McpTools {

    /** Java 8 has no OutputStream.nullOutputStream; the overlay build compiles this source with source 8. */
    private static final OutputStream NULL_OUTPUT = new OutputStream() {
        @Override
        public void write(int b) {
        }
    };

    private static final Logger log = LoggerFactory.getLogger(McpTools.class);

    private final Emulator<?> emulator;
    private final McpServer server;
    private final CallHooks hooks;
    private final List<CustomTool> customTools = new ArrayList<>();
    private final Map<Long, Allocation> allocatedBlocks = new LinkedHashMap<>();
    private TraceHook activeTraceCode;
    private TraceHook activeTraceRead;
    private TraceHook activeTraceWrite;
    private volatile TraceFile activeTraceFile;
    private String traceFileSummary;

    private static class Allocation {
        final MemoryBlock block;
        final boolean runtime;
        final int size;
        Allocation(MemoryBlock block, boolean runtime, int size) {
            this.block = block;
            this.runtime = runtime;
            this.size = size;
        }
    }

    public McpTools(Emulator<?> emulator, McpServer server) {
        this.emulator = emulator;
        this.server = server;
        hooks = new CallHooks(emulator, this, this::hookHit);
        watchForDeadlocks();
    }

    public void addCustomTool(String name, String description, String... paramNames) {
        customTools.add(new CustomTool(name, description, paramNames));
    }

    private String extraArgHelp = "";
    private Consumer<List<Long>> beforeCall = numbers -> {};
    private Function<String, Object> extraArgs = arg -> null;
    private LongFunction<String> describeResult = value -> null;
    private Function<String, String> failureHint = failure -> null;

    /** LOCAL EXTENSION: lets the host add advice to a failed call, such as how to answer a Java method; returns null for none. */
    public void setFailureHint(Function<String, String> hint) {
        failureHint = hint;
    }

    private String hintFor(Throwable failure) {
        for (Throwable t = failure; t != null; t = t.getCause()) {
            String hint = failureHint.apply(String.valueOf(t.getMessage()));
            if (hint != null) {
                return hint + '\n';
            }
        }
        return "";
    }

    /**
     * LOCAL EXTENSION: lets the host add call argument forms that need more than the emulator, such as JNI handles.
     * @param beforeCall runs before each call, with the numeric arguments of that call
     * @param args returns the value for an argument string, or null if it is not one of the added forms
     * @param result returns a description of a return value, or null
     */
    public void setCallExtension(String help, Consumer<List<Long>> beforeCall, Function<String, Object> args, LongFunction<String> result) {
        extraArgHelp = help;
        this.beforeCall = beforeCall;
        extraArgs = args;
        describeResult = result;
    }

    private static final class HostTool {
        final JSONObject schema;
        final Function<JSONObject, String> body;

        HostTool(JSONObject schema, Function<JSONObject, String> body) {
            this.schema = schema;
            this.body = body;
        }
    }

    private final Map<String, HostTool> hostTools = new LinkedHashMap<>();

    /** LOCAL EXTENSION: the same tools for another emulator. */
    McpTools forEmulator(Emulator<?> other) {
        McpTools tools = new McpTools(other, server);
        tools.customTools.addAll(customTools);
        tools.hostTools.putAll(hostTools);
        tools.setCallExtension(extraArgHelp, beforeCall, extraArgs, describeResult);
        tools.failureHint = failureHint;
        tools.calling = true; // until loadEnded: initialisers and JNI_OnLoad can hang like any call
        return tools;
    }

    void loadEnded() {
        calling = false;
        dropMainTasks(); // of a JNI_OnLoad that failed
    }

    void close() {
        try {
            if (activeTraceFile != null) {
                activeTraceFile.discard();
            }
            if (snapshot != null) {
                snapshot.close();
            }
            emulator.close();
        } catch (IOException | RuntimeException e) {
            log.warn("closing the emulator failed", e);
        }
    }

    /**
     * LOCAL EXTENSION: a tool that needs more than the emulator. It runs on the debugger thread and returns its text.
     * @param params names and descriptions of the text parameters. One that is not required says "Optional".
     */
    public void addHostTool(String name, String description, Map<String, String> params, Function<JSONObject, String> body) {
        JSONObject[] schemas = params.entrySet().stream().map(p -> param(p.getKey(), "string", p.getValue())).toArray(JSONObject[]::new);
        hostTools.put(name, new HostTool(toolSchema(name, description, schemas), body));
    }

    /** LOCAL EXTENSION */
    boolean hasHostTool(String name) {
        return hostTools.containsKey(name);
    }

    String getExtraArgHelp() {
        return extraArgHelp;
    }

    public JSONArray getToolSchemas() {
        JSONArray tools = new JSONArray();
        tools.add(toolSchema("check_connection", "Check emulator status: architecture, backend, mode, state, modules. Call first."));
        tools.add(toolSchema("read_memory", "Read memory at address and return hex dump",
                param("address", "string", "Hex address, e.g. 0x40001000"),
                param("size", "integer", "Number of bytes to read, default 0x70")));
        tools.add(toolSchema("write_memory", "Write hex-encoded bytes to memory at address.",
                param("address", "string", "Hex address"),
                param("hex_bytes", "string", "Hex-encoded bytes, e.g. \"48656c6c6f\". Also accepts: data, hex_data, bytes.")));
        tools.add(toolSchema("save_memory", "Copy memory to a file on the server's machine, up to 256 MiB. Give module_name for a whole library, such as one that decrypted itself, or address and size.",
                param("module_name", "string", "Optional. Module name"),
                param("address", "string", "Optional. Hex address"),
                param("size", "integer", "Optional. Number of bytes, decimal"),
                param("file_name", "string", "Optional. Name for the new file, without a directory. Default: an unused name")));
        tools.add(toolSchema("load_memory", "Copy a file into memory that is already mapped, such as from allocate_memory. " +
                        "Only reads files in the directory that save_memory writes to.",
                param("file_name", "string", "Name of the file, or its path in that directory"),
                param("address", "string", "Hex address to write to"),
                param("offset", "string", "Optional. Hex offset in the file to start from. Default 0"),
                param("size", "integer", "Optional. Number of bytes, decimal. Default: the rest of the file")));
        tools.add(toolSchema("list_memory_map", "List all memory mapped regions with base, size and permissions"));
        tools.add(toolSchema("search_memory", "Search memory for hex pattern (with ?? wildcards) or text string.",
                param("pattern", "string", "Hex bytes, ?? matches any byte, or text if type='string'"),
                param("type", "string", "Optional. 'hex' (default) or 'string'"),
                param("module_name", "string", "Optional. Limit search to this module"),
                param("start", "string", "Optional. Hex start address"),
                param("end", "string", "Optional. Hex end address"),
                param("scope", "string", "Optional. 'stack' or 'heap'"),
                param("permission", "string", "Optional. For scope='heap': 'read'/'write'/'execute'. Default 'write'"),
                param("max_results", "integer", "Optional. Default 50")));

        tools.add(toolSchema("get_registers", "Read all general purpose registers"));
        tools.add(toolSchema("get_register", "Read a specific register by name",
                param("name", "string", "Register name, e.g. X0, R0, SP, PC, LR, or S0, D0, Q0 for floating point")));
        tools.add(toolSchema("set_register", "Write a value to a specific register",
                param("name", "string", "Register name"),
                param("value", "string", "Hex value to write. Also f:1.5 for an S register and d:1.5 for a D register")));

        tools.add(toolSchema("disassemble", "Disassemble instructions at address. Branch targets auto-annotated with symbol names.",
                param("address", "string", "Hex address. 32-bit: odd = Thumb"),
                param("count", "integer", "Number of instructions, default 10")));
        tools.add(toolSchema("assemble", "Assemble instruction text to machine code hex (does not write to memory)",
                param("assembly", "string", "Assembly instruction text, e.g. 'mov x0, #1'"),
                param("address", "string", "Hex address for PC-relative encoding, default 0")));
        tools.add(toolSchema("patch", "Assemble instruction and write to memory at address",
                param("address", "string", "Hex address to patch. 32-bit: odd = Thumb"),
                param("assembly", "string", "Assembly instruction text")));
        tools.add(toolSchema("add_breakpoint", "Add breakpoint at address.",
                param("address", "string", "Hex address"),
                param("temporary", "boolean", "Auto-remove after first hit. Default false.")));
        tools.add(toolSchema("remove_breakpoint", "Remove breakpoint at address.",
                param("address", "string", "Hex address")));
        tools.add(toolSchema("list_breakpoints", "List all breakpoints with address, module info and disassembly."));
        tools.add(toolSchema("add_breakpoint_by_symbol", "Add breakpoint at module symbol (preferred over find_symbol + add_breakpoint).",
                param("module_name", "string", "Module name"),
                param("symbol_name", "string", "Symbol name, e.g. JNI_OnLoad"),
                param("temporary", "boolean", "Auto-remove after first hit. Default false.")));
        tools.add(toolSchema("add_breakpoint_by_offset", "Add breakpoint at module base + offset (for IDA/Ghidra offsets).",
                param("module_name", "string", "Module name"),
                param("offset", "string", "Hex offset, e.g. 0x1234"),
                param("temporary", "boolean", "Auto-remove after first hit. Default false.")));
        tools.add(toolSchema("add_hook", "Log every call of a function, with arguments, caller and return value, without pausing. Give address, or module_name with symbol_name or offset. " +
                        "It must be the first instruction of the function. Stays until remove_hook. Read the log with read_hook_log.",
                param("address", "string", "Optional. Hex address. 32-bit: odd = Thumb"),
                param("module_name", "string", "Optional. Module name"),
                param("symbol_name", "string", "Optional. Symbol name"),
                param("offset", "string", "Optional. Hex offset in the module. 32-bit: odd = Thumb"),
                listParam("arg_types", "Optional. One type per argument: ptr, int, int64, str (C string), float, double, bytes:N (N bytes at the pointer), " +
                        "out:N (N bytes at the pointer when the function returns). N is decimal, up to 256. Default: 4 x ptr"),
                param("return_type", "string", "Optional. As arg_types but not out:N, or 'none' to not wait for the return. Default ptr")));
        tools.add(toolSchema("remove_hook", "Remove a hook. The log is kept.",
                param("address", "string", "Optional. Hex address of the function. Without it, all hooks are removed.")));
        tools.add(toolSchema("read_hook_log", "List the hooks and the calls they logged, in the order they began. Also works while the code runs. The last 10000 calls are kept.",
                param("after", "integer", "Optional. Only calls after this number, as given in the previous reply. Default 0."),
                param("limit", "integer", "Optional. Most calls to return. Default 200.")));
        tools.add(toolSchema("continue_execution", "Resume execution from current PC."));
        tools.add(toolSchema("stop_execution", "End the current call_function/call_symbol, whether it is running, paused or waiting. The call then ends with a STOPPED result."));
        tools.add(toolSchema("step_over", "Step over current instruction (skip function calls)."));
        tools.add(toolSchema("step_into", "Execute N instructions then stop.",
                param("count", "integer", "Number of instructions. Default 1.")));
        tools.add(toolSchema("step_out", "Run until the current function returns."));
        tools.add(toolSchema("next_block", "Break at next basic block start. Unicorn only."));
        tools.add(toolSchema("step_until_mnemonic", "Break when specified mnemonic executes.",
                param("mnemonic", "string", "e.g. 'bl', 'ret'. Lowercase.")));
        tools.add(toolSchema("poll_events", "Poll runtime events (breakpoint_hit, execution_completed, trace_code/read/write). Also call_completed: the result of a call that paused or timed out.",
                param("timeout_ms", "integer", "Max ms to wait. Default 10000. 0=no wait."),
                param("max_events", "integer", "Default 200. The reply says how many more are waiting.")));

        tools.add(toolSchema("trace_read", "Trace memory reads in address range. Events via poll_events. Auto-removed when the call finishes.",
                param("begin", "string", "Hex start address"),
                param("end", "string", "Hex end address"),
                param("break_on", "string", "Optional. Hex address to pause on when hit.")));
        tools.add(toolSchema("trace_write", "Trace memory writes in address range. Events via poll_events. Auto-removed when the call finishes.",
                param("begin", "string", "Hex start address"),
                param("end", "string", "Hex end address"),
                param("break_on", "string", "Optional. Hex address to pause on when hit.")));
        tools.add(toolSchema("trace_code", "Trace instruction execution in range. Auto-removed when the call finishes. Events include regs_read (before) and prev_write (after previous insn) for data flow tracking.",
                param("begin", "string", "Hex start address"),
                param("end", "string", "Hex end address"),
                param("break_on", "string", "Optional. Hex PC to pause on when reached.")));
        tools.add(toolSchema("trace_to_file", "Record every executed instruction of the next call to a file, without the event limit of trace_code. " +
                        "Give module_name, or begin and end. The call's result then names the file and lists the most executed code.",
                param("module_name", "string", "Optional. Record all code of this module"),
                param("begin", "string", "Optional. Hex start address"),
                param("end", "string", "Optional. Hex end address"),
                param("format", "string", "Optional. 'text' (default): one line per instruction with registers and memory accesses. 'ktr': KernelTrace file for Cortex; 64-bit, whole module only"),
                param("max_instructions", "integer", "Optional. Stop recording after this many, default 1000000")));
        tools.add(toolSchema("summarize_trace", "Find the structure in a text file of trace_to_file: loops, calls, dispatchers (interpreters, flattened code), lookup tables, and constants of known algorithms.",
                param("file_name", "string", "Name of the trace, or its path in the directory that trace_to_file writes to")));
        tools.add(toolSchema("compare_traces", "Compare two text files of trace_to_file, such as of two calls with different input: where they take different paths, and which instructions bring in different data.",
                param("file_a", "string", "Name of the first trace"),
                param("file_b", "string", "Name of the second trace")));
        tools.add(toolSchema("find_value_origin", "Follow a register or memory back through a text file of trace_to_file, to the input, constants and calls it was made from. 64-bit only.",
                param("file_name", "string", "Name of the trace, or its path in the directory that trace_to_file writes to"),
                param("register", "string", "Optional. Such as x0, w8, sp, nzcv or v0. Give this, or address"),
                param("address", "string", "Optional. Hex address of memory"),
                param("size", "integer", "Optional. Bytes of memory, decimal, up to 4096. Default 8"),
                param("line", "integer", "Optional. Line number in the file, as from grep -n: the value after this instruction. Default: the last line"),
                param("follow_addresses", "boolean", "Optional. Also follow the pointers that memory was accessed with, not only table indexes. Default false"),
                param("max_steps", "integer", "Optional. Show so many of the instructions it went through, up to 1000. Default 40. The result covers all of them")));
        tools.add(toolSchema("get_callstack", "Get call stack (backtrace) with PC, module, offset and nearest symbol."));
        tools.add(toolSchema("find_symbol", "Find symbol by name in module, or find nearest symbol to an address.",
                param("module_name", "string", "Optional. Module name"),
                param("symbol_name", "string", "Optional. Symbol name"),
                param("address", "string", "Optional. Hex address to find nearest symbol for")));
        tools.add(toolSchema("read_string", "Read null-terminated C string (UTF-8) from memory.",
                param("address", "string", "Hex address"),
                param("max_length", "integer", "Max bytes. Default 256.")));
        tools.add(toolSchema("read_std_string", "Read C++ std::string (libc++ layout, auto-detects SSO/heap).",
                param("address", "string", "Hex address of std::string object")));
        tools.add(toolSchema("read_pointer", "Read pointer(s) at address, optionally follow chain (isa, vtable, etc).",
                param("address", "string", "Hex address"),
                param("depth", "integer", "Optional. Chain depth, up to 256. Default 1."),
                param("offset", "integer", "Optional. Byte offset at each dereference. Default 0.")));
        tools.add(toolSchema("read_typed", "Read memory as typed values: int8/16/32/64, uint8/16/32/64, float, double, pointer.",
                param("address", "string", "Hex address"),
                param("type", "string", "Data type"),
                param("count", "integer", "Optional. Number of elements. Default 1.")));
        tools.add(toolSchema("call_function", "Call native function at address. Requires isRunning=false. Arg format in instructions. " +
                        "Traces set before this call remain active. Returns function result with auto pointer preview.",
                param("address", "string", "Hex address of function"),
                argsParam(),
                param("return_type", "string", "Optional. 'float' or 'double' if the function returns one"),
                param("preview_size", "integer", "Optional. Hex preview bytes at return pointer. Default 64. 0=disable.")));

        tools.add(toolSchema("call_symbol", "Call exported function by module+symbol name. Requires isRunning=false. Same arg format as call_function.",
                param("module_name", "string", "Module name, e.g. 'libc.so'"),
                param("symbol_name", "string", "Symbol name, e.g. 'malloc'"),
                argsParam(),
                param("return_type", "string", "Optional. 'float' or 'double' if the function returns one"),
                param("preview_size", "integer", "Optional. Default 64. 0=disable.")));

        tools.add(toolSchema("list_modules", "List loaded modules with name, base and size.",
                param("filter", "string", "Optional. Case-insensitive name filter.")));
        tools.add(toolSchema("get_module_info", "Get module details: base, size, exports count, dependencies.",
                param("module_name", "string", "Module name")));
        tools.add(toolSchema("list_exports", "List exported symbols of a module with addresses and demangled names.",
                param("module_name", "string", "Module name"),
                param("filter", "string", "Optional. Case-insensitive name filter.")));
        tools.add(toolSchema("get_threads", "List all threads/tasks with IDs and status."));
        tools.add(toolSchema("allocate_memory", "Allocate RW memory. See instructions for malloc vs mmap strategy.",
                param("size", "integer", "Bytes to allocate. Optional if data is given."),
                param("data", "string", "Optional. Hex bytes to fill immediately."),
                param("runtime", "boolean", "Optional. true=mmap, false=malloc. Auto-selected based on state.")));
        tools.add(toolSchema("free_memory", "Free memory allocated via allocate_memory.",
                param("address", "string", "Hex address to free")));
        tools.add(toolSchema("list_allocations", "List active allocations from allocate_memory."));

        tools.add(toolSchema("save_snapshot", "Save memory, mappings and registers, to go back to with restore_snapshot. One snapshot is kept: saving again replaces it. Not while a call is paused."));
        tools.add(toolSchema("restore_snapshot", "Go back to the saved snapshot, any number of times: undoes writes, patches, allocations and mappings since. " +
                "Breakpoints stay. Java objects, open files and signal handlers are not restored. Not while a call is paused."));

        if (server.canSwitchTarget()) {
            tools.add(toolSchema("reset_emulator", "Start afresh: load the current library again, from disk, into a new emulator. Discards breakpoints, patches, memory and Java objects. " +
                    "Frees locks that a stopped call left behind. Not while a call is paused."));
            tools.add(toolSchema("load_library", "Load another library into a new emulator and discard the current one, as reset_emulator does. If loading fails, nothing changes. " +
                            "32 or 64-bit is detected. Runs the library's initialisers and JNI_OnLoad. With apk, unidbg answers package name, version and " +
                            "signatures from the APK, serves its assets, and loads the app's own libraries that this one needs from it.",
                    param("path", "string", "Absolute path of the .so file on the server's machine, or with apk the name of a library inside it, such as libfoo.so"),
                    param("apk", "string", "Optional. Absolute path of the app's APK. reset_emulator keeps it; load_library without it drops it.")));
        }

        if (emulator.getFamily() == Family.iOS) {
            tools.add(toolSchema("inspect_objc_msg", "Show current objc_msgSend: receiver class + selector from X0/X1. Pure memory parsing, no state change."));
            tools.add(toolSchema("get_objc_class_name", "Get ObjC class name of object. Pure memory parsing, no state change.",
                    param("address", "string", "Hex address of ObjC object")));
            tools.add(toolSchema("dump_objc_class", "Dump ObjC class definition (properties, methods, ivars). Requires isRunning=false. Modifies registers/stack.",
                    param("class_name", "string", "Exact ObjC class name, e.g. 'NSString'")));
        }

        if (emulator.getFamily() == Family.iOS && emulator.is64Bit()) {
            tools.add(toolSchema("dump_gpb_protobuf", "Dump GPB protobuf message schema as .proto. iOS 64-bit only. Requires isRunning=false. Modifies registers/stack.",
                    param("class_name", "string", "GPBMessage subclass name, e.g. 'GPBStruct', 'MyApp_SearchRequest'")));
        }

        hostTools.values().forEach(tool -> tools.add(tool.schema));

        for (CustomTool ct : customTools) {
            JSONObject schema = new JSONObject(true);
            schema.put("name", ct.name);
            schema.put("description", "[Custom] " + ct.description + ". Triggers target function execution (library already loaded). Set breakpoints/traces BEFORE calling, then poll_events for results.");
            schema.put("inputSchema", buildInputSchema(ct.paramNames));
            tools.add(schema);
        }
        return tools;
    }

    /** LOCAL UB-18: upstream checks only assemble and patch, where a missing text aborted the JVM. */
    private JSONObject checkArguments(String name, JSONObject args) {
        args.values().removeIf(Objects::isNull); // null means "not given"
        for (Object tool : getToolSchemas()) {
            if (!name.equals(((JSONObject) tool).getString("name"))) {
                continue;
            }
            JSONObject schema = ((JSONObject) tool).getJSONObject("inputSchema");
            JSONObject error = checkNames(name, schema.getJSONObject("properties"), args);
            if (error != null) return error;
            error = checkLists(schema.getJSONObject("properties"), args);
            if (error != null) return error;
            error = checkIntegersAndBooleans(schema.getJSONObject("properties"), args);
            if (error != null) return error;
            error = checkNumbers(schema.getJSONObject("properties"), args);
            if (error != null) return error;
            JSONArray required = schema.getJSONArray("required");
            if (required == null) {
                continue;
            }
            for (Object param : required) {
                if (args.get(param) == null && !"hex_bytes".equals(param)) { // write_memory checks its aliases itself
                    return errorResult("Missing required parameter '" + param + "'.");
                }
            }
        }
        return null;
    }

    /** LOCAL UB-22: a misspelt parameter was ignored, and the tool ran without its value. */
    private static JSONObject checkNames(String tool, JSONObject properties, JSONObject args) {
        for (String key : args.keySet()) {
            boolean alias = "write_memory".equals(tool) && Arrays.asList("data", "hex_data", "bytes").contains(key);
            if (!alias && (properties == null || !properties.containsKey(key))) {
                return errorResult("Unknown parameter '" + key + "'. " + tool + (properties == null || properties.isEmpty() ?
                        " takes no parameters." : " takes: " + String.join(", ", properties.keySet()) + "."));
            }
        }
        return null;
    }

    /** LOCAL UB-28: a list must be one, or its JSON text, which some clients send. Its items must be strings. */
    private static JSONObject checkLists(JSONObject properties, JSONObject args) {
        for (Map.Entry<String, Object> arg : args.entrySet()) {
            JSONObject property = properties == null ? null : properties.getJSONObject(arg.getKey());
            if (arg.getValue() == null || property == null || !"array".equals(property.getString("type"))) {
                continue;
            }
            if (arg.getValue() instanceof String) {
                try {
                    arg.setValue(JSON.parse((String) arg.getValue()));
                } catch (JSONException ignored) { // refused below
                }
            }
            if (!(arg.getValue() instanceof JSONArray) ||
                    !((JSONArray) arg.getValue()).stream().allMatch(item -> item instanceof String || item instanceof Number)) { // checkNumbers explains numbers
                return errorResult("'" + arg.getKey() + "' must be a list of strings, such as [\"0x10\", \"s:text\", \"null\"].");
            }
        }
        return null;
    }

    /** Text is read as hex, so the JSON number 16 would silently become 0x16. */
    private static JSONObject checkNumbers(JSONObject properties, JSONObject args) {
        for (Map.Entry<String, Object> arg : args.entrySet()) {
            JSONObject property = properties == null ? null : properties.getJSONObject(arg.getKey());
            Object value = arg.getValue();
            boolean number = value instanceof Number && property != null && "string".equals(property.getString("type"));
            if (number || value instanceof JSONArray && ((JSONArray) value).stream().anyMatch(item -> item instanceof Number)) {
                return errorResult("'" + arg.getKey() + "' takes hex strings such as \"0x10\", not JSON numbers.");
            }
        }
        return null;
    }

    /**
     * LOCAL UB-32: fastjson cuts numbers to 32 bits, drops fractions and takes most text for false. Numbers and booleans sent as
     * text are accepted, as some clients do that.
     */
    private static JSONObject checkIntegersAndBooleans(JSONObject properties, JSONObject args) {
        for (Map.Entry<String, Object> arg : args.entrySet()) {
            JSONObject property = properties == null ? null : properties.getJSONObject(arg.getKey());
            String type = property == null ? null : property.getString("type");
            String text = String.valueOf(arg.getValue()).trim();
            if ("integer".equals(type)) {
                try {
                    if (text.length() > 20) { // BigDecimal would write out 1e999999999
                        throw new NumberFormatException();
                    }
                    arg.setValue(new BigDecimal(text).intValueExact());
                } catch (ArithmeticException | NumberFormatException e) {
                    return errorResult("'" + arg.getKey() + "' must be a whole decimal number between " + Integer.MIN_VALUE + " and " + Integer.MAX_VALUE + ".");
                }
            } else if ("boolean".equals(type)) {
                if (!"true".equalsIgnoreCase(text) && !"false".equalsIgnoreCase(text)) {
                    return errorResult("'" + arg.getKey() + "' must be true or false.");
                }
                arg.setValue(Boolean.valueOf(text));
            }
        }
        return null;
    }

    private static final List<String> CALL_TOOLS = Arrays.asList("call_function", "call_symbol");

    public JSONObject callTool(String name, JSONObject args) {
        JSONObject invalid = checkArguments(name, args);
        if (invalid != null) return invalid;
        if (isExecutionTool(name)) {
            return dispatchTool(name, args);
        }
        if (!server.isDebugIdle()) {
            return errorResult("Emulator is not in debug idle state. Tools can only be called when emulator is stopped at a breakpoint.");
        }
        Callable<JSONObject> body = () -> server.getTools().dispatchTool(name, args); // another emulator may have taken over by then
        return CALL_TOOLS.contains(name) || isCustomTool(name) ? server.runCall(body) : server.runOnDebuggerThread(body);
    }

    /** LOCAL UB-07: resume/step commands sent while nothing is paused would sit in the queue. */
    private boolean isPaused() {
        return server.isDebugIdle() && emulator.isRunning();
    }

    private static JSONObject nothingPaused() {
        return errorResult("Nothing is paused at a breakpoint. Set a breakpoint, then call_function/call_symbol.");
    }

    boolean isRunning() {
        return emulator.isRunning();
    }

    private volatile boolean calling;

    boolean isCalling() {
        return calling;
    }

    void stopEmulation() {
        emulator.getBackend().emu_stop();
    }

    /** The main thread is blocked in a wait that nothing will end: make its next dispatch fail. */
    void abortWait() {
        for (Task task : emulator.getThreadDispatcher().getTaskList().toArray(new Task[0])) {
            if (task != null && task.isMainThread()) {
                task.setWaiter(emulator, new Waiter() {
                    @Override
                    public boolean canDispatch() {
                        return true;
                    }

                    @Override
                    public void onContinueRun(Emulator<?> emulator) {
                        throw new IllegalStateException("stopped while waiting");
                    }

                    @Override
                    public void onSignal(SignalTask task) {
                    }
                });
            }
        }
    }

    private static final class Deadlock extends RuntimeException {
        Deadlock() {
            super("the call waits for a lock that nothing can release: all threads are waiting. If an earlier call was stopped or crashed " +
                    "while it held the lock, for example inside malloc, reset_emulator frees it, and so does restore_snapshot if the snapshot is from before.");
        }
    }

    /**
     * LOCAL UB-29: unidbg's scheduler waits forever if no thread can go on. That happens easily after stop_execution: the lock that
     * the stopped code held stays locked. The scheduler goes through its task list again and again, so check there. An extra task
     * would be simpler, but system calls behave differently if there is more than one.
     */
    private void watchForDeadlocks() {
        ThreadDispatcher dispatcher = emulator.getThreadDispatcher();
        try {
            Field field = UniThreadDispatcher.class.getDeclaredField("taskList");
            field.setAccessible(true);
            field.set(dispatcher, new ArrayList<Task>(rawTaskList()) {
                @Override
                public Iterator<Task> iterator() {
                    if (calling && isDeadlock(this)) {
                        throw new Deadlock();
                    }
                    return super.iterator();
                }

                /** Since unidbg b1371a6881 each round of the scheduler goes over a copy, which is made with this. */
                @Override
                public Object[] toArray() {
                    if (calling && isDeadlock(this)) {
                        throw new Deadlock();
                    }
                    return super.toArray();
                }
            });
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The live task list; getTaskList() returns a copy since unidbg 1.0.0. */
    @SuppressWarnings("unchecked")
    private List<Task> rawTaskList() {
        try {
            Field field = UniThreadDispatcher.class.getDeclaredField("taskList");
            field.setAccessible(true);
            return (List<Task>) field.get(emulator.getThreadDispatcher());
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(e);
        }
    }

    /** A futex wait without a time limit, such as malloc's lock. */
    private static boolean waitsIndefinitelyForLock(Waiter waiter) {
        String name = waiter.getClass().getSimpleName();
        if (!"FutexWaiter".equals(name) && !"FutexLockWaiter".equals(name)) { // of unidbg-android
            return false;
        }
        try {
            Field endNanos = waiter.getClass().getDeclaredField("endNanos");
            endNanos.setAccessible(true);
            return endNanos.get(waiter) == null;
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Whether the main thread is among the tasks and all of them wait, without a time limit, for one of the others. */
    private boolean isDeadlock(List<Task> tasks) {
        boolean main = false;
        for (int i = 0; i < tasks.size(); i++) { // not an iterator: that would come back here
            Task task = tasks.get(i);
            Waiter waiter = task.getWaiter();
            if (waiter == null || !waitsIndefinitelyForLock(waiter) ||
                    task.isFinish() || !task.getSignalTaskList().isEmpty() || waiter.canDispatch()) {
                return false;
            }
            main |= task.isMainThread();
        }
        return main && emulator.getThreadDispatcher().getTaskCount() == tasks.size(); // else a new thread is about to start
    }

    /** A call that ended with an exception leaves its task behind, which a later call would then resume. */
    private void dropMainTasks() {
        rawTaskList().removeIf(task -> {
            if (task.isMainThread()) {
                task.destroy(emulator);
                return true;
            }
            return false;
        });
    }

    private JSONObject stoppedResult() {
        return textResult("STOPPED by stop_execution at 0x" + Long.toHexString(readPc()) + ". There is no return value. " +
                "A lock that the code held, such as malloc's, stays locked until reset_emulator, or restore_snapshot if the snapshot is from before.");
    }

    private boolean isDynarmic() {
        return emulator.getBackend().getClass().getSimpleName().contains("Dynarmic");
    }

    /**
     * Backends keep running code they have already translated: drop the translations in [begin, end). Since unidbg
     * a8147f6c every backend does it in removeJitCodeCache, and writes go under Dynarmic's breakpoints, which stay
     * (UB-02, UB-19 and UB-20 were local fixes until then).
     */
    private void codeChanged(long begin, long end) {
        for (MemoryMap map : emulator.getMemory().getMemoryMap()) {
            long from = Math.max(begin, map.base);
            long to = Math.min(end, map.base + map.size);
            if (from < to && (map.prot & UnicornConst.UC_PROT_EXEC) != 0) {
                emulator.getBackend().removeJitCodeCache(from, to);
            }
        }
    }

    private void writeCode(long address, byte[] data) {
        emulator.getBackend().mem_write(address, data);
        codeChanged(address, address + data.length);
    }

    void breakPointAdded(long address) {
        if (isDynarmic() && emulator.isRunning() && codeAddress(address) == readPc()) {
            // Dynarmic is about to run the instruction we are paused at and expects the real one there
            callDynarmic("liftBreakPoint", new Class<?>[]{long.class}, codeAddress(address));
        }
    }

    /** Calls a method that unidbg keeps to its backends. */
    private void callDynarmic(String name, Class<?>[] types, Object... args) {
        Backend backend = emulator.getBackend();
        for (Class<?> type = backend.getClass(); type != null; type = type.getSuperclass()) {
            try {
                Method method = type.getDeclaredMethod(name, types);
                method.setAccessible(true);
                method.invoke(backend, args);
                return;
            } catch (NoSuchMethodException ignored) { // declared further up
            } catch (ReflectiveOperationException e) {
                throw new IllegalStateException(e);
            }
        }
        throw new IllegalStateException("no " + name);
    }

    private long skipBreakpointOnce = -1;

    /** Breakpoint callback: true means do not stop. */
    private boolean skipRepeatedHit(Emulator<?> emulator, long address) {
        boolean skip = address == skipBreakpointOnce;
        skipBreakpointOnce = -1;
        return skip;
    }

    /** The callback of all breakpoints of the user. A hook may be at the same address. */
    private boolean breakPointHit(Emulator<?> emulator, long address) {
        if (skipRepeatedHit(emulator, address)) {
            return true;
        }
        hooks.hit(address);
        restoreHook(address); // a temporary breakpoint is gone by now
        noteBlockStart(address);
        return false;
    }

    /**
     * The callback of breakpoints that are there only for a hook. A single step or the like that ends here would be
     * lost, as the backend does not tell it from the breakpoint: so stop while one is under way.
     */
    private boolean hookHit(Emulator<?> emulator, long address) {
        if (skipRepeatedHit(emulator, address)) {
            return true;
        }
        hooks.hit(address);
        if (stepping) {
            noteBlockStart(address);
        }
        return !stepping;
    }

    private boolean stepping;
    private long blockStart = -1;

    /** next_block stops before the breakpoint at the same address is reached: that one must not count again. */
    private void noteBlockStart(long address) {
        if (stepping && Arrays.stream(Thread.currentThread().getStackTrace()).anyMatch(frame -> "hookBlock".equals(frame.getMethodName()))) {
            blockStart = address;
        }
    }

    /** Puts back a hook that a removed breakpoint of the user stood in for. */
    private void restoreHook(long address) {
        boolean thumb = emulator.is32Bit() && hooks.isThumb(address);
        hooks.restore(thumb ? address | 1 : address);
    }

    private long readPc() {
        long pc = emulator.getBackend().reg_read(emulator.is64Bit() ? Arm64Const.UC_ARM64_REG_PC : ArmConst.UC_ARM_REG_PC).longValue();
        return emulator.is64Bit() ? pc : pc & 0xffffffffL;
    }

    /** Runs on the debugger thread just before resuming. Returns true if the current instruction is visited again. */
    private boolean prepareResume() {
        long pc = readPc();
        boolean again = blockStart == pc;
        blockStart = -1;
        skipBreakpointOnce = again ? pc : -1;
        return again;
    }

    /** Resume in the way that prepare returns, or up to the next breakpoint for null. It runs on the debugger thread, once it is sure that we are paused. */
    private JSONObject resume(String message, Callable<Consumer<DebuggerLoop>> prepare) {
        int stop = server.getStopCount();
        if (!isPaused()) return nothingPaused();
        return server.runOnDebuggerThread(() -> {
            // The call may have ended meanwhile, or another client resumed it, perhaps up to the next stop.
            if (!isPaused() || server.getStopCount() != stop) return nothingPaused();
            removeStepBreakPoints(); // of a step that another stop interrupted: the new command replaces it
            Consumer<DebuggerLoop> step = prepare.call();
            stepping = step != null;
            server.resume(step != null ? step : loop -> {});
            return textResult(message);
        });
    }

    private final Map<Long, BreakPoint> stepBreakPoints = new HashMap<>();

    long readSp() {
        long sp = emulator.getBackend().reg_read(emulator.is64Bit() ? Arm64Const.UC_ARM64_REG_SP : ArmConst.UC_ARM_REG_SP).longValue();
        return emulator.is64Bit() ? sp : sp & 0xffffffffL;
    }

    /**
     * Pause at address during this call, unless a breakpoint already does. Not while SP is below minSp: then a
     * deeper call of a recursive function got there first.
     */
    private void addStepBreakPoint(long address, long minSp) {
        long code = codeAddress(address);
        Debugger debugger = emulator.attach();
        BreakPoint existing = debugger.getBreakPoints().get(code);
        if (existing == null || hooks.isOwn(existing)) {
            // Not temporary: that would remove it at the first hit, also when we go on.
            BreakPoint breakPoint = debugger.addBreakPoint(address, (emulator, at) -> {
                if (skipRepeatedHit(emulator, at)) {
                    return true;
                }
                hooks.hit(at);
                if (Long.compareUnsigned(readSp(), minSp) < 0) {
                    return true;
                }
                BreakPoint own = stepBreakPoints.remove(code);
                if (own != null && debugger.getBreakPoints().get(code) == own) {
                    debugger.removeBreakPoint(code);
                    restoreHook(code);
                }
                return false;
            });
            stepBreakPoints.put(code, breakPoint);
            breakPointAdded(code);
        }
    }

    private void removeStepBreakPoints() {
        Debugger debugger = emulator.attach();
        stepBreakPoints.forEach((address, breakPoint) -> {
            if (debugger.getBreakPoints().get(address) == breakPoint) {
                debugger.removeBreakPoint(address);
                restoreHook(address);
            }
        });
        stepBreakPoints.clear();
    }

    private boolean isExecutionTool(String name) {
        if ("continue_execution".equals(name)) return true;
        if ("step_over".equals(name)) return true;
        if ("stop_execution".equals(name)) return true;
        if ("step_into".equals(name)) return true;
        if ("step_out".equals(name)) return true;
        if ("next_block".equals(name)) return true;
        if ("step_until_mnemonic".equals(name)) return true;
        if ("poll_events".equals(name)) return true;
        if ("read_hook_log".equals(name)) return true;
        if ("check_connection".equals(name)) return true;
        return false;
    }

    private boolean isCustomTool(String name) {
        return customTools.stream().anyMatch(tool -> tool.name.equals(name));
    }

    private JSONObject dispatchTool(String name, JSONObject args) {
        switch (name) {
            case "check_connection": return checkConnection();
            case "read_memory": return readMemory(args);
            case "write_memory": return writeMemory(args);
            case "save_memory": return saveMemory(args);
            case "load_memory": return loadMemory(args);
            case "list_memory_map": return listMemoryMap();
            case "search_memory": return searchMemory(args);
            case "get_registers": return getRegisters();
            case "get_register": return getRegister(args);
            case "set_register": return setRegister(args);
            case "disassemble": return disassemble(args);
            case "assemble": return assemble(args);
            case "patch": return patch(args);
            case "add_breakpoint": return addBreakpoint(args);
            case "add_breakpoint_by_symbol": return addBreakpointBySymbol(args);
            case "add_breakpoint_by_offset": return addBreakpointByOffset(args);
            case "remove_breakpoint": return removeBreakpoint(args);
            case "list_breakpoints": return listBreakpoints();
            case "continue_execution": return continueExecution();
            case "step_over": return stepOver();
            case "stop_execution": return server.stopCall();
            case "step_into": return stepInto(args);
            case "step_out": return stepOut();
            case "next_block": return nextBlock();
            case "step_until_mnemonic": return stepUntilMnemonic(args);
            case "add_hook": return addHook(args);
            case "remove_hook": return removeHook(args);
            case "read_hook_log": return readHookLog(args);
            case "poll_events": return pollEvents(args);
            case "trace_read": return traceRead(args);
            case "trace_write": return traceWrite(args);
            case "trace_code": return traceCode(args);
            case "trace_to_file": return traceToFile(args);
            case "summarize_trace": return summarizeTrace(args);
            case "compare_traces": return compareTraces(args);
            case "find_value_origin": return findValueOrigin(args);
            case "get_callstack": return getCallstack();
            case "find_symbol": return findSymbol(args);
            case "read_string": return readString(args);
            case "read_std_string": return readStdString(args);
            case "read_pointer": return readPointer(args);
            case "read_typed": return readTyped(args);
            case "call_function": return callFunction(args);
            case "call_symbol": return callSymbol(args);
            case "list_modules": return listModules(args);
            case "get_module_info": return getModuleInfo(args);
            case "list_exports": return listExports(args);
            case "get_threads": return getThreads();
            case "allocate_memory": return allocateMemory(args);
            case "free_memory": return freeMemory(args);
            case "list_allocations": return listAllocations();
            case "save_snapshot": return saveSnapshot();
            case "restore_snapshot": return restoreSnapshot();
            case "reset_emulator": return server.switchTarget(null, null);
            case "load_library": return server.switchTarget(args.getString("path"), args.getString("apk"));
            case "inspect_objc_msg": return inspectObjcMsg();
            case "get_objc_class_name": return getObjcClassName(args);
            case "dump_objc_class": return dumpObjcClass(args);
            case "dump_gpb_protobuf": return dumpGpbProtobuf(args);
            default:
                HostTool hostTool = hostTools.get(name);
                if (hostTool != null) {
                    try {
                        return textResult(hostTool.body.apply(args));
                    } catch (IllegalArgumentException e) { // LOCAL EXTENSION: the host refuses the arguments
                        return errorResult(e.getMessage());
                    }
                }
                for (CustomTool ct : customTools) {
                    if (ct.name.equals(name)) {
                        return executeCustomTool(ct, args);
                    }
                }
                return errorResult("Unknown tool: " + name);
        }
    }

    private JSONObject checkConnection() {
        StringBuilder sb = new StringBuilder();
        Family family = emulator.getFamily();
        String backendClass = emulator.getBackend().getClass().getSimpleName();
        Debugger debugger = emulator.attach();
        boolean hasRunnable = debugger.hasRunnable();
        sb.append(family.name()).append(' ').append(emulator.is64Bit() ? "ARM64" : "ARM32")
                .append(" | ").append(backendClass).append(" (").append(getBackendCapabilities(backendClass))
                .append(") | unidbg-mcp ").append(McpServer.VERSION).append('\n');
        String processName = emulator.getProcessName();
        int lastSlash = processName.lastIndexOf('/');
        sb.append(lastSlash >= 0 ? processName.substring(lastSlash + 1) : processName);
        sb.append(" | ").append(hasRunnable ? "custom_tools" : "bp_debug")
                .append(" idle=").append(server.isDebugIdle())
                .append(" running=").append(emulator.isRunning())
                .append(" bp=").append(userBreakPoints().size())
                .append(" events=").append(server.getPendingEventCount()).append('\n');
        Collection<Module> modules = emulator.getMemory().getLoadedModules();
        sb.append(modules.size()).append(" modules");
        for (Module m : modules) {
            boolean isSystemLib = m.name.startsWith("lib") || m.base > 0x100000000L;
            if (!isSystemLib) {
                sb.append(", ").append(m.name).append("@0x").append(Long.toHexString(m.base));
            }
        }
        sb.append('\n');
        return textResult(sb.toString());
    }

    private static String getBackendCapabilities(String backendClass) {
        if (backendClass.contains("Unicorn")) return "FULL";
        if (backendClass.contains("Hypervisor") || backendClass.contains("Dynarmic")) return "PARTIAL";
        if (backendClass.contains("Kvm")) return "MINIMAL";
        return "unknown";
    }

    private static final int MAX_READ_SIZE = 0x100000;

    /** LOCAL UB-08: huge reads crash the JVM in native code. */
    private static JSONObject checkReadSize(String name, int count, int elementSize) {
        int max = MAX_READ_SIZE / elementSize;
        return count > 0 && count <= max ? null : errorResult(name + " must be between 1 and " + max);
    }

    private JSONObject readMemory(JSONObject args) {
        long address = parseAddress(args.getString("address"));
        int size = args.containsKey("size") ? args.getIntValue("size") : 0x70;
        JSONObject sizeError = checkReadSize("size", size, 1);
        if (sizeError != null) return sizeError;
        try {
            byte[] data = emulator.getBackend().mem_read(address, size);
            return textResult(hexDump(data, address));
        } catch (Exception e) {
            return errorResult("Failed to read memory at 0x" + Long.toHexString(address) + ": " + exMsg(e));
        }
    }

    private static String hexDump(byte[] data, long baseAddr) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < data.length; i += 16) {
            sb.append(String.format("%08x: ", baseAddr + i));
            int end = Math.min(i + 16, data.length);
            for (int j = i; j < i + 16; j++) {
                if (j < end) {
                    sb.append(String.format("%02X ", data[j]));
                } else {
                    sb.append("   ");
                }
            }
            sb.append(' ');
            for (int j = i; j < end; j++) {
                char c = (char) (data[j] & 0xFF);
                sb.append(c >= 0x20 && c <= 0x7e ? c : '.');
            }
            sb.append('\n');
        }
        return sb.toString();
    }

    private JSONObject writeMemory(JSONObject args) {
        long address = parseAddress(args.getString("address"));
        String hexBytes = args.getString("hex_bytes");
        if (hexBytes == null) hexBytes = args.getString("data");
        if (hexBytes == null) hexBytes = args.getString("hex_data");
        if (hexBytes == null) hexBytes = args.getString("bytes");
        if (hexBytes == null) {
            return errorResult("Missing required parameter. Use 'hex_bytes' (hex encoded string, e.g. \"48656c6c6f\"). " +
                    "Also accepts aliases: 'data', 'hex_data', 'bytes'.");
        }
        try {
            byte[] data = Hex.decodeHex(hexBytes.toCharArray());
            writeCode(address, data);
            return textResult("Written " + data.length + " bytes to 0x" + Long.toHexString(address));
        } catch (DecoderException e) {
            return errorResult("Invalid hex string: \"" + hexBytes + "\". Expected hex-encoded bytes, e.g. \"48656c6c6f\" for \"Hello\".");
        } catch (Exception e) {
            return errorResult("Failed to write memory at 0x" + Long.toHexString(address) + ": " + exMsg(e));
        }
    }

    /** LOCAL EXTENSION, see {@link MemoryFile}. */
    private JSONObject saveMemory(JSONObject args) {
        String moduleName = args.getString("module_name");
        boolean range = args.containsKey("address") && args.containsKey("size");
        if ((moduleName == null) != range || moduleName != null && (args.containsKey("address") || args.containsKey("size"))) {
            return errorResult("Give either module_name, or address and size.");
        }
        long address, size;
        if (moduleName == null) {
            address = parseAddress(args.getString("address"));
            size = args.getIntValue("size");
        } else {
            Module module = emulator.getMemory().findModule(moduleName);
            if (module == null) {
                return errorResult("Module not found: " + moduleName);
            }
            address = module.base;
            size = module.size;
        }
        if (size < 1 || size > MemoryFile.MAX_SIZE) {
            return errorResult("size must be between 1 and " + MemoryFile.MAX_SIZE);
        }
        JSONObject error = checkRange(address, size);
        if (error != null) return error;
        try {
            return textResult(MemoryFile.save(this::readParts, address, (int) size, args.getString("file_name")));
        } catch (FileAlreadyExistsException e) {
            return errorResult("Failed to save memory: " + e.getMessage() + " exists already. Choose another file_name.");
        } catch (Exception e) {
            return errorResult("Failed to save memory: " + exMsg(e));
        }
    }

    /** LOCAL EXTENSION, see {@link MemoryFile}. */
    private JSONObject loadMemory(JSONObject args) {
        long address = parseAddress(args.getString("address"));
        long offset = parseAddress(args.getString("offset"));
        Integer size = args.getInteger("size");
        if (size != null && size < 1) {
            return errorResult("size must be between 1 and " + MemoryFile.MAX_SIZE);
        }
        JSONObject error = checkRange(address, size == null ? 1 : size);
        if (error != null) return error;
        try {
            return textResult(MemoryFile.load(args.getString("file_name"), offset, size, address, this::readParts, this::writeCode));
        } catch (Exception e) {
            return errorResult("Failed to load the file: " + exMsg(e));
        }
    }

    /** Addresses that would be cut to 32 bits or run over the end. */
    private JSONObject checkRange(long address, long size) {
        long end = address + size;
        return address >= 0 && end > 0 && (emulator.is64Bit() || end <= 1L << 32) ? null :
                errorResult("0x" + Long.toHexString(address) + " with " + size + " bytes is outside the address space.");
    }

    private JSONObject listMemoryMap() {
        Collection<MemoryMap> maps = emulator.getMemory().getMemoryMap();
        Memory memory = emulator.getMemory();
        LinkedHashMap<String, long[]> moduleRanges = new LinkedHashMap<>();
        List<long[]> anonymous = new ArrayList<>();
        for (MemoryMap map : maps) {
            Module module = memory.findModuleByAddress(map.base);
            if (module != null) {
                long[] range = moduleRanges.get(module.name);
                long end = map.base + map.size;
                if (range == null) {
                    moduleRanges.put(module.name, new long[]{map.base, end});
                } else {
                    if (map.base < range[0]) range[0] = map.base;
                    if (end > range[1]) range[1] = end;
                }
            } else {
                anonymous.add(new long[]{map.base, map.base + map.size, map.prot});
            }
        }
        StringBuilder sb = new StringBuilder();
        sb.append(moduleRanges.size()).append(" modules, ").append(anonymous.size()).append(" anonymous:\n");
        for (Map.Entry<String, long[]> e : moduleRanges.entrySet()) {
            long[] r = e.getValue();
            sb.append(e.getKey()).append(" 0x").append(Long.toHexString(r[0]))
                    .append("-0x").append(Long.toHexString(r[1]))
                    .append(" 0x").append(Long.toHexString(r[1] - r[0])).append('\n');
        }
        for (long[] r : anonymous) {
            sb.append(String.format("0x%x-0x%x 0x%x %s\n", r[0], r[1], r[1] - r[0], permString((int) r[2])));
        }
        return textResult(sb.toString());
    }

    private static final int PAGE = 0x1000;

    private static long pageEnd(long address) {
        return (address & -PAGE) + PAGE;
    }

    private byte[] tryRead(long address, long size) {
        try {
            return emulator.getBackend().mem_read(address, size);
        } catch (Exception e) {
            return null;
        }
    }

    /** The readable parts of a range by address: one unmapped page makes a read of the whole range fail. */
    private Map<Long, byte[]> readParts(long address, int size) {
        byte[] all = tryRead(address, size);
        if (all != null) {
            return Collections.singletonMap(address, all);
        }
        Map<Long, byte[]> parts = new LinkedHashMap<>();
        long end = address + size;
        boolean mapped = tryRead(address, 1) != null || tryRead(end - 1, 1) != null; // not every mapping is in the memory map
        for (MemoryMap map : emulator.getMemory().getMemoryMap()) {
            mapped |= map.base < end && map.base + map.size > address;
        }
        ByteArrayOutputStream part = new ByteArrayOutputStream();
        long partStart = address;
        for (long page = address; mapped && page < end; page = pageEnd(page)) {
            byte[] data = tryRead(page, Math.min(pageEnd(page), end) - page);
            if (data != null) {
                part.write(data, 0, data.length);
                continue;
            }
            if (part.size() > 0) {
                parts.put(partStart, part.toByteArray());
                part.reset();
            }
            partStart = pageEnd(page);
        }
        if (part.size() > 0) {
            parts.put(partStart, part.toByteArray());
        }
        return parts;
    }

    /** Up to max bytes, fewer if the readable memory ends before that. */
    byte[] readUpTo(long address, int max) {
        byte[] data = readParts(address, max).get(address);
        return data != null ? data : emulator.getBackend().mem_read(address, 1); // throws the reason
    }

    private JSONObject searchMemory(JSONObject args) {
        String patternStr = args.getString("pattern");
        String type = args.containsKey("type") ? args.getString("type") : "hex";
        String moduleName = args.getString("module_name");
        String startStr = args.getString("start");
        String endStr = args.getString("end");
        String scope = args.getString("scope");
        if (scope != null && !scope.isEmpty() && !"stack".equalsIgnoreCase(scope) && !"heap".equalsIgnoreCase(scope)) {
            return errorResult("scope must be 'stack' or 'heap'.");
        }
        if (!"hex".equalsIgnoreCase(type) && !"string".equalsIgnoreCase(type)) {
            return errorResult("type must be 'hex' or 'string'.");
        }
        if ((startStr == null) != (endStr == null)) {
            return errorResult("start and end must be given together.");
        }
        String permission = args.getString("permission");
        int maxResults = args.containsKey("max_results") ? args.getIntValue("max_results") : 50;
        if (maxResults < 1) {
            return errorResult("max_results must be at least 1.");
        }

        byte[] patternBytes;
        byte[] maskBytes;
        try {
            if ("string".equalsIgnoreCase(type)) {
                patternBytes = patternStr.getBytes(java.nio.charset.StandardCharsets.UTF_8);
                maskBytes = null;
            } else {
                String hex = patternStr.replace(" ", "");
                if (hex.length() % 2 != 0) {
                    return errorResult("Hex pattern must have even number of characters: " + patternStr);
                }
                int byteLen = hex.length() / 2;
                patternBytes = new byte[byteLen];
                maskBytes = new byte[byteLen];
                boolean hasMask = false;
                for (int i = 0; i < byteLen; i++) {
                    String byteStr = hex.substring(i * 2, i * 2 + 2);
                    if ("??".equals(byteStr)) {
                        patternBytes[i] = 0;
                        maskBytes[i] = 0;
                        hasMask = true;
                    } else {
                        patternBytes[i] = (byte) Integer.parseInt(byteStr, 16);
                        maskBytes[i] = (byte) 0xFF;
                    }
                }
                if (!hasMask) {
                    maskBytes = null;
                }
            }
        } catch (NumberFormatException e) {
            return errorResult("Invalid hex pattern: " + patternStr);
        }

        if (patternBytes.length == 0) {
            return errorResult("pattern is empty.");
        }

        List<long[]> ranges = new ArrayList<>();
        if ("stack".equalsIgnoreCase(scope)) {
            UnidbgPointer sp = emulator.getContext().getStackPointer();
            long stackBase = emulator.getMemory().getStackBase();
            ranges.add(new long[]{sp.peer, stackBase});
        } else if ("heap".equalsIgnoreCase(scope)) {
            int prot = resolvePermission(permission);
            for (MemoryMap map : emulator.getMemory().getMemoryMap()) {
                if ((map.prot & prot) != 0) {
                    ranges.add(new long[]{map.base, map.base + map.size});
                }
            }
        } else if (moduleName != null && !moduleName.isEmpty()) {
            Module module = emulator.getMemory().findModule(moduleName);
            if (module == null) {
                return errorResult("Module not found: " + moduleName);
            }
            ranges.add(new long[]{module.getBaseHeader(), module.base + module.size});
        } else if (startStr != null && endStr != null) {
            long start = parseAddress(startStr), end = parseAddress(endStr);
            if (end - start <= 0 || end - start > 0x100000000L) { // LOCAL UB-08: a wider range keeps the server busy for hours
                return errorResult("end must be above start, by at most 4 GiB");
            }
            ranges.add(new long[]{start, end});
        } else {
            for (MemoryMap map : emulator.getMemory().getMemoryMap()) {
                if ((map.prot & 1) != 0) {
                    ranges.add(new long[]{map.base, map.base + map.size});
                }
            }
        }

        Memory memory = emulator.getMemory();
        List<String> results = new ArrayList<>();
        int chunkSize = Math.max(0x10000, patternBytes.length * 2);

        for (long[] range : ranges) {
            long rangeStart = range[0];
            long rangeEnd = range[1];
            long overlap = patternBytes.length - 1;
            long step = Math.max(1, chunkSize - overlap);

            for (long addr = rangeStart; addr < rangeEnd && results.size() < maxResults; addr += step) {
                int readSize = (int) Math.min(chunkSize, rangeEnd - addr);
                for (Map.Entry<Long, byte[]> part : readParts(addr, readSize).entrySet()) {
                    byte[] data = part.getValue();
                    for (int i = 0; i <= data.length - patternBytes.length && results.size() < maxResults; i++) {
                        if (matchPattern(data, i, patternBytes, maskBytes)) {
                            long matchAddr = part.getKey() + i;
                            StringBuilder sb = new StringBuilder();
                            sb.append("0x").append(Long.toHexString(matchAddr));
                            Module module = memory.findModuleByAddress(matchAddr);
                            if (module != null) {
                                sb.append("  (").append(module.name).append("+0x").append(Long.toHexString(matchAddr - module.base)).append(')');
                            }
                            results.add(sb.toString());
                        }
                    }
                }
            }
            if (results.size() >= maxResults) break;
        }

        if (results.isEmpty()) {
            return textResult("Pattern not found.");
        }
        StringBuilder sb = new StringBuilder();
        sb.append("Found ").append(results.size()).append(" match(es)");
        if (results.size() >= maxResults) {
            sb.append(" (limit reached)");
        }
        sb.append(":\n");
        for (String r : results) {
            sb.append(r).append('\n');
        }
        return textResult(sb.toString());
    }

    private static boolean matchPattern(byte[] data, int offset, byte[] pattern, byte[] mask) {
        for (int j = 0; j < pattern.length; j++) {
            if (mask != null) {
                if ((data[offset + j] & mask[j]) != (pattern[j] & mask[j])) {
                    return false;
                }
            } else {
                if (data[offset + j] != pattern[j]) {
                    return false;
                }
            }
        }
        return true;
    }

    private JSONObject getRegisters() {
        Backend backend = emulator.getBackend();
        StringBuilder sb = new StringBuilder();
        if (emulator.is64Bit()) {
            List<String> zeros = new ArrayList<>();
            for (int i = 0; i <= 28; i++) {
                long val = backend.reg_read(Arm64Const.UC_ARM64_REG_X0 + i).longValue();
                if (val == 0) {
                    zeros.add("X" + i);
                } else {
                    sb.append("X").append(i).append("=0x").append(Long.toHexString(val)).append('\n');
                }
            }
            sb.append("FP=0x").append(Long.toHexString(backend.reg_read(Arm64Const.UC_ARM64_REG_FP).longValue())).append('\n');
            sb.append("LR=0x").append(Long.toHexString(backend.reg_read(Arm64Const.UC_ARM64_REG_LR).longValue())).append('\n');
            sb.append("SP=0x").append(Long.toHexString(backend.reg_read(Arm64Const.UC_ARM64_REG_SP).longValue())).append('\n');
            sb.append("PC=0x").append(Long.toHexString(backend.reg_read(Arm64Const.UC_ARM64_REG_PC).longValue())).append('\n');
            if (!zeros.isEmpty()) {
                sb.append("Zero: ").append(String.join(",", zeros)).append('\n');
            }
        } else {
            List<String> zeros = new ArrayList<>();
            for (int i = 0; i <= 12; i++) {
                long val = backend.reg_read(ArmConst.UC_ARM_REG_R0 + i).intValue() & 0xffffffffL;
                if (val == 0) {
                    zeros.add("R" + i);
                } else {
                    sb.append("R").append(i).append("=0x").append(Long.toHexString(val)).append('\n');
                }
            }
            sb.append("SP=0x").append(Long.toHexString(backend.reg_read(ArmConst.UC_ARM_REG_SP).intValue() & 0xffffffffL)).append('\n');
            sb.append("LR=0x").append(Long.toHexString(backend.reg_read(ArmConst.UC_ARM_REG_LR).intValue() & 0xffffffffL)).append('\n');
            sb.append("PC=0x").append(Long.toHexString(backend.reg_read(ArmConst.UC_ARM_REG_PC).intValue() & 0xffffffffL)).append('\n');
            if (!zeros.isEmpty()) {
                sb.append("Zero: ").append(String.join(",", zeros)).append('\n');
            }
        }
        return textResult(sb.toString());
    }

    private JSONObject getRegister(JSONObject args) {
        String raw = args.getString("name");
        if (raw == null || raw.isEmpty()) {
            return errorResult("Missing required parameter 'name'. Specify a register name, e.g. X0, SP, PC.");
        }
        String name = raw.toUpperCase();
        try {
            Matcher vector = VECTOR_REGISTER.matcher(name);
            if (vector.matches()) {
                return textResult(describeVector(name, readVector(name.charAt(0), Integer.parseInt(vector.group(2)))));
            }
            int regId = resolveRegister(name);
            Backend backend = emulator.getBackend();
            if (emulator.is64Bit()) {
                long val = backend.reg_read(regId).longValue();
                if (name.startsWith("W")) {
                    val &= 0xFFFFFFFFL;
                }
                return textResult(name + " = 0x" + Long.toHexString(val));
            } else {
                long val = backend.reg_read(regId).intValue() & 0xffffffffL;
                return textResult(name + " = 0x" + Long.toHexString(val));
            }
        } catch (Exception e) {
            return errorResult("Failed to read register " + name + ": " + exMsg(e));
        }
    }

    private JSONObject setRegister(JSONObject args) {
        String raw = args.getString("name");
        if (raw == null || raw.isEmpty()) {
            return errorResult("Missing required parameter 'name'. Specify a register name, e.g. X0, SP, PC.");
        }
        String name = raw.toUpperCase();
        Matcher vector = VECTOR_REGISTER.matcher(name);
        if (vector.matches()) {
            try {
                BigInteger bits = parseVectorValue(name.charAt(0), args.getString("value").trim());
                writeVector(name.charAt(0), Integer.parseInt(vector.group(2)), bits);
                return textResult(describeVector(name, bits).replaceFirst(" = ", " set to "));
            } catch (Exception e) {
                return errorResult("Failed to set register " + name + ": " + exMsg(e));
            }
        }
        long value = parseAddress(args.getString("value"));
        if (emulator.is32Bit() && value >>> 32 != 0) {
            return errorResult("The value does not fit a 32-bit register.");
        }
        try {
            int regId = resolveRegister(name);
            emulator.getBackend().reg_write(regId, value);
            return textResult(name + " set to 0x" + Long.toHexString(value));
        } catch (Exception e) {
            return errorResult("Failed to set register " + name + ": " + exMsg(e));
        }
    }

    private JSONObject disassemble(JSONObject args) {
        long address = parseAddress(args.getString("address"));
        int count = args.containsKey("count") ? args.getIntValue("count") : 10;
        JSONObject sizeError = checkReadSize("count", count, 4);
        if (sizeError != null) return sizeError;
        try {
            int size = count * 4;
            boolean thumb = isThumbAt(address);
            address = codeAddress(address);
            byte[] code = emulator.getBackend().mem_read(address, size);
            Instruction[] insns = emulator.disassemble(address, code, thumb, count);
            Memory memory = emulator.getMemory();
            GccDemangler demangler = DemanglerFactory.createDemangler();
            StringBuilder sb = new StringBuilder();
            for (Instruction insn : insns) {
                sb.append(String.format("0x%x: %s %s", insn.getAddress(), insn.getMnemonic(), insn.getOpStr()));
                String annotation = resolveInsnTargetSymbol(insn, memory, demangler);
                if (annotation != null) {
                    sb.append("  ; ").append(annotation);
                }
                sb.append('\n');
            }
            if (insns.length == 0) {
                sb.append("No instructions at 0x").append(Long.toHexString(address));
            }
            return textResult(sb.toString());
        } catch (Exception e) {
            return errorResult("Disassemble failed: " + exMsg(e));
        }
    }

    private static final java.util.regex.Pattern IMM_ADDR_PATTERN = java.util.regex.Pattern.compile("#0x([0-9a-fA-F]+)");

    private String resolveInsnTargetSymbol(Instruction insn, Memory memory, GccDemangler demangler) {
        String mnemonic = insn.getMnemonic().toLowerCase();
        if (!isBranchMnemonic(mnemonic)) {
            return null;
        }
        java.util.regex.Matcher m = IMM_ADDR_PATTERN.matcher(insn.getOpStr());
        long target = -1;
        while (m.find()) {
            try {
                target = Long.parseUnsignedLong(m.group(1), 16);
            } catch (NumberFormatException ignored) {
            }
        }
        if (target <= 0) {
            return null;
        }
        Module module = memory.findModuleByAddress(target);
        if (module == null) {
            return null;
        }
        Symbol symbol = module.findClosestSymbolByAddress(target, false);
        if (symbol != null && target - symbol.getAddress() <= Unwinder.SYMBOL_SIZE) {
            String name = demangler.demangle(symbol.getName());
            long offset = target - symbol.getAddress();
            if (offset == 0) {
                return name;
            }
            return name + "+0x" + Long.toHexString(offset);
        }
        return module.name + "+0x" + Long.toHexString(target - module.base);
    }

    private static boolean isBranchMnemonic(String mnemonic) {
        switch (mnemonic) {
            case "b": case "bl": case "br": case "blr":
            case "cbz": case "cbnz": case "tbz": case "tbnz":
            case "bx": case "blx":
                return true;
            default:
                if (mnemonic.startsWith("b.")) return true;
                if (mnemonic.startsWith("bl") && mnemonic.length() <= 5) return true;
                return mnemonic.startsWith("b") && mnemonic.length() <= 4
                        && !mnemonic.startsWith("bic") && !mnemonic.startsWith("bfi") && !mnemonic.startsWith("bfc");
        }
    }

    private JSONObject assemble(JSONObject args) {
        String assembly = args.getString("assembly");
        long address = parseAddress(args.getString("address"));
        try {
            byte[] code = assemble(assembly, codeAddress(address), isThumbAt(address));
            return textResult("Machine code: " + Hex.encodeHexString(code) + " (" + code.length + " bytes)");
        } catch (Exception e) {
            return errorResult("Assemble failed: " + exMsg(e));
        }
    }

    private JSONObject patch(JSONObject args) {
        long address = parseAddress(args.getString("address"));
        String assembly = args.getString("assembly");
        try {
            boolean thumb = isThumbAt(address);
            address = codeAddress(address);
            byte[] code = assemble(assembly, address, thumb);
            writeCode(address, code);
            return textResult("Patched " + code.length + " bytes at 0x" + Long.toHexString(address) +
                    ": " + Hex.encodeHexString(code));
        } catch (Exception e) {
            return errorResult("Patch failed: " + exMsg(e));
        }
    }

    /** LOCAL UB-23: Unicorn accepts a breakpoint on unmapped memory, where it can never be hit. */
    private JSONObject checkMapped(long address) {
        try {
            emulator.getBackend().mem_read(codeAddress(address), 2);
            return null;
        } catch (Exception e) {
            return errorResult("Unmapped address: 0x" + Long.toHexString(address));
        }
    }

    /** LOCAL UB-25: a temporary breakpoint took the place of a permanent one, and both were gone after the first hit. */
    private JSONObject keepPermanent(long address, boolean temporary) {
        long code = codeAddress(address);
        BreakPoint existing = emulator.attach().getBreakPoints().get(code);
        if (!temporary || existing == null || existing.isTemporary() || hooks.isOwn(existing) || stepBreakPoints.get(code) == existing) {
            return null;
        }
        return textResult("A permanent breakpoint is already set at 0x" + Long.toHexString(code) + ". It stays, and stops there too.");
    }

    private JSONObject addBreakpoint(JSONObject args) {
        long address = parseAddress(args.getString("address"));
        JSONObject unmapped = checkMapped(address);
        if (unmapped != null) return unmapped;
        boolean temporary = args.containsKey("temporary") && args.getBooleanValue("temporary");
        try {
            JSONObject kept = keepPermanent(address, temporary);
            if (kept != null) return kept;
            BreakPoint bp = emulator.attach().addBreakPoint(address, this::breakPointHit);
            breakPointAdded(address);
            if (temporary) {
                bp.setTemporary(true);
            }
            String type = temporary ? "Temporary breakpoint" : "Breakpoint";
            return textResult(type + " added at 0x" + Long.toHexString(address));
        } catch (Exception e) {
            return errorResult("Failed to add breakpoint: " + exMsg(e));
        }
    }

    private JSONObject addBreakpointBySymbol(JSONObject args) {
        String moduleName = args.getString("module_name");
        String symbolName = args.getString("symbol_name");
        boolean temporary = args.containsKey("temporary") && args.getBooleanValue("temporary");
        try {
            Module module = emulator.getMemory().findModule(moduleName);
            if (module == null) {
                return errorResult("Module not found: " + moduleName);
            }
            Debugger debugger = emulator.attach();
            Symbol existing = module.findSymbolByName(symbolName, false);
            if (existing != null) {
                JSONObject kept = keepPermanent(existing.getAddress(), temporary);
                if (kept != null) return kept;
            }
            BreakPoint bp = debugger.addBreakPoint(module, symbolName, this::breakPointHit);
            if (bp == null) {
                return errorResult("Symbol '" + symbolName + "' not found in " + moduleName);
            }
            if (temporary) {
                bp.setTemporary(true);
            }
            long addr = 0;
            for (Map.Entry<Long, BreakPoint> entry : debugger.getBreakPoints().entrySet()) {
                if (entry.getValue() == bp) {
                    addr = entry.getKey();
                    break;
                }
            }
            breakPointAdded(addr);
            String typeStr = temporary ? "Temporary breakpoint" : "Breakpoint";
            return textResult(typeStr + " added at " + symbolName + " (0x" + Long.toHexString(addr) +
                    ", " + moduleName + "+0x" + Long.toHexString(addr - module.base) + ")");
        } catch (Exception e) {
            return errorResult("Failed to add breakpoint by symbol: " + exMsg(e));
        }
    }

    private JSONObject addBreakpointByOffset(JSONObject args) {
        String moduleName = args.getString("module_name");
        long offset = parseAddress(args.getString("offset"));
        boolean temporary = args.containsKey("temporary") && args.getBooleanValue("temporary");
        try {
            Module module = emulator.getMemory().findModule(moduleName);
            if (module == null) {
                return errorResult("Module not found: " + moduleName);
            }
            JSONObject unmapped = checkMapped(module.base + offset);
            if (unmapped != null) return unmapped;
            JSONObject kept = keepPermanent(module.base + offset, temporary);
            if (kept != null) return kept;
            BreakPoint bp = emulator.attach().addBreakPoint(module, offset, this::breakPointHit);
            breakPointAdded(module.base + offset);
            if (temporary) {
                bp.setTemporary(true);
            }
            long addr = module.base + offset;
            String typeStr = temporary ? "Temporary breakpoint" : "Breakpoint";
            return textResult(typeStr + " added at " + moduleName + "+0x" + Long.toHexString(offset) +
                    " (0x" + Long.toHexString(addr) + ")");
        } catch (Exception e) {
            return errorResult("Failed to add breakpoint by offset: " + exMsg(e));
        }
    }

    private Map<Long, BreakPoint> userBreakPoints() {
        Map<Long, BreakPoint> own = new LinkedHashMap<>(emulator.attach().getBreakPoints());
        own.values().removeIf(hooks::isOwn);
        return own;
    }

    private JSONObject listBreakpoints() {
        try {
            Map<Long, BreakPoint> breakPoints = userBreakPoints();
            if (breakPoints.isEmpty()) {
                return textResult("No breakpoints set.");
            }
            Memory memory = emulator.getMemory();
            Backend backend = emulator.getBackend();
            StringBuilder sb = new StringBuilder();
            sb.append(String.format("Total: %d breakpoint(s)%n", breakPoints.size()));
            for (Map.Entry<Long, BreakPoint> entry : breakPoints.entrySet()) {
                long addr = entry.getKey();
                BreakPoint bp = entry.getValue();
                Module module = memory.findModuleByAddress(addr);
                String location;
                if (module != null) {
                    long offset = addr - module.base;
                    location = String.format("%s+0x%x", module.name, offset);
                } else {
                    location = "unknown";
                }
                String temp = bp.isTemporary() ? " [temporary]" : "";
                sb.append(String.format("0x%x  %s%s", addr, location, temp));
                try {
                    byte[] code = backend.mem_read(addr, 4);
                    Instruction[] insns = emulator.disassemble(addr, code, bp.isThumb(), 1);
                    if (insns.length > 0) {
                        sb.append(String.format("  ; %s %s", insns[0].getMnemonic(), insns[0].getOpStr()));
                    }
                } catch (Exception ignored) {
                }
                sb.append('\n');
            }
            return textResult(sb.toString());
        } catch (Exception e) {
            return errorResult("Failed to list breakpoints: " + exMsg(e));
        }
    }

    private JSONObject removeBreakpoint(JSONObject args) {
        long address = parseAddress(args.getString("address"));
        try {
            if (!userBreakPoints().containsKey(codeAddress(address))) {
                return errorResult("No breakpoint found at 0x" + Long.toHexString(address) + (hooks.isHooked(codeAddress(address)) ? ", only a hook: use remove_hook." : ""));
            }
            boolean removed = emulator.attach().removeBreakPoint(address);
            restoreHook(codeAddress(address));
            if (removed) {
                return textResult("Breakpoint removed at 0x" + Long.toHexString(address));
            } else {
                return errorResult("No breakpoint found at 0x" + Long.toHexString(address));
            }
        } catch (Exception e) {
            return errorResult("Failed to remove breakpoint: " + exMsg(e));
        }
    }

    private JSONObject addHook(JSONObject args) {
        String moduleName = args.getString("module_name");
        String symbolName = args.getString("symbol_name");
        String offset = args.getString("offset");
        String at = args.getString("address");
        if ((at == null ? 0 : 1) + (symbolName == null ? 0 : 1) + (offset == null ? 0 : 1) != 1 || (moduleName == null) != (at != null)) {
            return errorResult("Give address, or module_name with either symbol_name or offset.");
        }
        long address;
        String name;
        if (at != null) {
            address = parseAddress(at);
            name = null;
        } else {
            Module module = emulator.getMemory().findModule(moduleName);
            if (module == null) {
                return errorResult("Module not found: " + moduleName);
            }
            if (symbolName != null) {
                Symbol symbol = module.findSymbolByName(symbolName, false);
                if (symbol == null) {
                    return errorResult("Symbol '" + symbolName + "' not found in " + moduleName);
                }
                address = symbol.getAddress();
                name = symbolName;
            } else {
                address = module.base + parseAddress(offset);
                name = null;
            }
        }
        JSONObject unmapped = checkMapped(address);
        if (unmapped != null) return unmapped;
        if ((address & (emulator.is64Bit() ? 3 : 2)) != 0 && (emulator.is64Bit() || (address & 1) == 0)) { // LOCAL UB-33
            return errorResult("No instruction can start at 0x" + Long.toHexString(address) + ": it must be a multiple of 4" +
                    (emulator.is64Bit() ? "." : ". For Thumb code, add 1."));
        }
        if (name == null) {
            Module module = emulator.getMemory().findModuleByAddress(address);
            name = module == null ? "0x" + Long.toHexString(address) : module.name + "+0x" + Long.toHexString(codeAddress(address) - module.base);
        }
        JSONArray types = args.getJSONArray("arg_types");
        List<String> argTypes = types == null ? Arrays.asList("ptr", "ptr", "ptr", "ptr") : types.toJavaList(String.class);
        for (String type : argTypes) {
            String error = CallHooks.checkType(String.valueOf(type), true);
            if (error != null) return errorResult(error);
        }
        String returnType = args.containsKey("return_type") ? args.getString("return_type") : "ptr";
        String error = "none".equals(returnType) ? null : CallHooks.checkType(String.valueOf(returnType), false);
        if (error != null) return errorResult(error);
        if ("none".equals(returnType) && argTypes.stream().anyMatch(type -> type.startsWith("out:"))) {
            return errorResult("out:N is read when the function returns, which return_type 'none' does not watch.");
        }
        try {
            hooks.add(new CallHooks.Hook(address, name, argTypes, returnType));
            return textResult("Hook added at 0x" + Long.toHexString(address) + " (" + name + "). Read what it logs with read_hook_log.");
        } catch (RuntimeException e) {
            return errorResult("Failed to add a hook: " + exMsg(e));
        }
    }

    private JSONObject removeHook(JSONObject args) {
        String address = args.getString("address");
        if (address == null) {
            List<Long> all = hooks.addresses();
            all.forEach(hooks::remove);
            return textResult("Removed " + all.size() + " hook(s). The log is kept.");
        }
        return hooks.remove(codeAddress(parseAddress(address))) ? textResult("Hook removed at " + address + ". The log is kept.") : errorResult("No hook at " + address);
    }

    private JSONObject readHookLog(JSONObject args) {
        long after = args.containsKey("after") ? args.getLongValue("after") : 0;
        int limit = args.containsKey("limit") ? args.getIntValue("limit") : 200;
        if (after < 0 || limit < 1) {
            return errorResult("after must not be negative, and limit must be at least 1.");
        }
        return textResult(hooks.describe(after, limit));
    }

    private JSONObject continueExecution() {
        return resume("Resumed.", () -> {
            prepareResume();
            return null;
        });
    }

    /** bl, blx, blr and their conditional forms, but not the branches ble, blt, bls and blo. */
    private static final Pattern CALL_MNEMONIC = Pattern.compile("bl(x|r|ra[ab]z?)?|blx?(eq|ne|hs|cs|lo|cc|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al)");

    private JSONObject stepOver() {
        // LOCAL UB-10: the debugger's "n" always breaks at the next address, so it runs away on a taken branch.
        return resume("Stepping over.", () -> {
            long pc = readPc();
            boolean thumb = emulator.is32Bit() && ARM.isThumb(emulator.getBackend());
            Instruction insn = emulator.disassemble(pc, emulator.getBackend().mem_read(pc, 4), thumb, 1)[0];
            String mnemonic = insn.getMnemonic();
            if (!CALL_MNEMONIC.matcher(mnemonic).matches()) {
                return stepInstructions(1);
            }
            long next = pc + insn.getSize();
            addStepBreakPoint(thumb ? next | 1 : next, readSp());
            prepareResume();
            return null;
        });
    }

    private JSONObject stepInto(JSONObject args) {
        int count = args.containsKey("count") ? args.getIntValue("count") : 1;
        if (count < 1) return errorResult("count must be at least 1.");
        return resume("Stepping " + count + " insn.", () -> stepInstructions(count));
    }

    private Consumer<DebuggerLoop> stepInstructions(int count) {
        int steps = prepareResume() ? count + 1 : count;
        return loop -> loop.stepInto(steps);
    }

    private JSONObject stepOut() {
        return resume("Resumed, will break when the current function returns. If the call itself is the current function, it runs to its end.", () -> {
            breakAtReturn();
            prepareResume();
            return null;
        });
    }

    /** LR holds the return address only until the function makes a call of its own, so ask the unwinder. */
    private void breakAtReturn() throws ReflectiveOperationException {
        long lr = emulator.getBackend().reg_read(emulator.is64Bit() ? Arm64Const.UC_ARM64_REG_LR : ArmConst.UC_ARM_REG_LR).longValue();
        long fp = emulator.getBackend().reg_read(emulator.is64Bit() ? Arm64Const.UC_ARM64_REG_FP : ArmConst.UC_ARM_REG_R7).longValue();
        if (emulator.is32Bit()) {
            lr &= 0xffffffffL;
            fp &= 0xffffffffL;
        }
        // getFrames() does not tell a finished stack from one it could not read
        Method step = Unwinder.class.getDeclaredMethod("unw_step", Emulator.class, Frame.class);
        step.setAccessible(true);
        Frame caller = (Frame) step.invoke(emulator.getUnwinder(), emulator, null);
        long sp = readSp();
        if (caller == null) {
            addStepBreakPoint(lr, sp);
            return;
        }
        long address = caller.ip.peer;
        if (address == emulator.getReturnAddress()) {
            return; // the call ends there
        }
        // The unwinder gives an address inside the call instruction.
        if (emulator.is64Bit() || (address & 1) == 0 || ARM.adjust_ip(caller.ip.share(4, 0)).peer == address) {
            address += 4;
        } else {
            address += 2;
        }
        // With unwind information fp is what SP will be after the return; without, it is only the frame register.
        boolean guessed = address == lr && caller.fp != null && caller.fp.peer == fp;
        addStepBreakPoint(address, guessed || caller.fp == null ? sp : Math.max(sp, caller.fp.peer));
    }

    private JSONObject nextBlock() {
        String backendClass = emulator.getBackend().getClass().getSimpleName();
        if (backendClass.contains("Hypervisor") || backendClass.contains("Dynarmic") || backendClass.contains("Kvm")) {
            return errorResult("next_block is not supported on " + backendClass + " backend. Only Unicorn/Unicorn2 backends support BlockHook.");
        }
        return resume("Resuming, break at next block.", () -> {
            prepareResume();
            return DebuggerLoop::stepToNextBlock;
        });
    }

    private JSONObject stepUntilMnemonic(JSONObject args) {
        String mnemonic = args.getString("mnemonic").trim().toLowerCase(Locale.ROOT);
        if (!mnemonic.matches("[a-z][a-z0-9.]*")) { // anything else could be read as another debugger command
            return errorResult("mnemonic must be an instruction name such as 'bl' or 'b.ne'.");
        }
        String backendClass = emulator.getBackend().getClass().getSimpleName();
        if (backendClass.contains("Hypervisor") || backendClass.contains("Kvm")) {
            return errorResult("step_until_mnemonic is not supported on " + backendClass +
                    " backend. Only Unicorn/Unicorn2 and Dynarmic backends support per-instruction hook (setFastDebug).");
        }
        return resume("Resuming, break on '" + mnemonic + "'.", () -> {
            prepareResume();
            return loop -> loop.stepUntilMnemonic(mnemonic);
        });
    }

    private JSONObject pollEvents(JSONObject args) {
        long timeoutMs = args.containsKey("timeout_ms") ? args.getLongValue("timeout_ms") : 10000;
        int maxEvents = Math.max(1, args.containsKey("max_events") ? args.getIntValue("max_events") : 200);
        java.util.List<JSONObject> events = server.pollEvents(timeoutMs, maxEvents);
        if (events.isEmpty()) {
            return textResult("No events received within timeout.");
        }
        long dropped = server.takeDroppedEvents();
        StringBuilder sb = new StringBuilder();
        sb.append(String.format("%d event(s):%n", events.size()));
        for (JSONObject event : events) {
            sb.append(event.toJSONString()).append('\n');
        }
        if (dropped > 0) {
            sb.append(dropped).append(" trace event(s) were dropped while the queue was full. Trace a smaller range.\n");
        }
        int waiting = server.getPendingEventCount();
        if (waiting > 0) {
            sb.append(waiting).append(" more event(s) waiting. Poll again.\n");
        }
        return textResult(sb.toString());
    }

    private JSONObject traceRead(JSONObject args) {
        long begin = parseAddress(args.getString("begin"));
        long end = parseAddress(args.getString("end"));
        if (Long.compareUnsigned(begin, end) > 0) { // the backends take that as "everything"
            return errorResult("begin must not be above end.");
        }
        String breakOnStr = args.getString("break_on");
        final long breakOn = breakOnStr != null ? parseAddress(breakOnStr) : -1;
        try {
            if (activeTraceRead != null) {
                activeTraceRead.stopTrace();
                activeTraceRead = null;
            }
            activeTraceRead = emulator.traceRead(begin, end, (emu, address, data, hex) -> {
                JSONObject event = new JSONObject(true);
                event.put("event", "trace_read");
                event.put("pc", "0x" + Long.toHexString(emu.getBackend().reg_read(
                        emu.is64Bit() ? Arm64Const.UC_ARM64_REG_PC : ArmConst.UC_ARM_REG_PC).longValue()));
                event.put("address", "0x" + Long.toHexString(address));
                event.put("size", data.length);
                event.put("hex", hex);
                putModuleInfo(event, emu, address);
                server.queueEvent(event);
                if (breakOn != -1 && address == breakOn) {
                    emu.getBackend().setSingleStep(1);
                }
                return false;
            });
            activeTraceRead.setRedirect(new PrintStream(NULL_OUTPUT)); // the events are enough; do not fill the log
            StringBuilder msg = new StringBuilder("Trace read started: 0x" + Long.toHexString(begin) + " - 0x" + Long.toHexString(end));
            if (breakOn != -1) {
                msg.append(", will break on address 0x").append(Long.toHexString(breakOn));
            }
            msg.append(".");
            return textResult(msg.toString());
        } catch (Exception e) {
            return errorResult("Failed to start trace read: " + e.getClass().getName() + ": " + exMsg(e));
        }
    }

    private JSONObject traceWrite(JSONObject args) {
        long begin = parseAddress(args.getString("begin"));
        long end = parseAddress(args.getString("end"));
        if (Long.compareUnsigned(begin, end) > 0) { // the backends take that as "everything"
            return errorResult("begin must not be above end.");
        }
        String breakOnStr = args.getString("break_on");
        final long breakOn = breakOnStr != null ? parseAddress(breakOnStr) : -1;
        try {
            if (activeTraceWrite != null) {
                activeTraceWrite.stopTrace();
                activeTraceWrite = null;
            }
            activeTraceWrite = emulator.traceWrite(begin, end, (emu, address, size, value) -> {
                JSONObject event = new JSONObject(true);
                event.put("event", "trace_write");
                event.put("pc", "0x" + Long.toHexString(emu.getBackend().reg_read(
                        emu.is64Bit() ? Arm64Const.UC_ARM64_REG_PC : ArmConst.UC_ARM_REG_PC).longValue()));
                event.put("address", "0x" + Long.toHexString(address));
                event.put("size", size);
                event.put("value", "0x" + Long.toHexString(value));
                putModuleInfo(event, emu, address);
                server.queueEvent(event);
                if (breakOn != -1 && address == breakOn) {
                    emu.getBackend().setSingleStep(1);
                }
                return false;
            });
            activeTraceWrite.setRedirect(new PrintStream(NULL_OUTPUT)); // the events are enough; do not fill the log
            StringBuilder msg = new StringBuilder("Trace write started: 0x" + Long.toHexString(begin) + " - 0x" + Long.toHexString(end));
            if (breakOn != -1) {
                msg.append(", will break on address 0x").append(Long.toHexString(breakOn));
            }
            msg.append(".");
            return textResult(msg.toString());
        } catch (Exception e) {
            return errorResult("Failed to start trace write: " + e.getClass().getName() + ": " + exMsg(e));
        }
    }

    private short[] lastTraceWriteRegs;
    private Instruction lastTraceInsn;

    private String formatRegValues(Instruction insn, short[] regs) {
        if (regs == null || regs.length == 0) return null;
        Backend backend = emulator.getBackend();
        StringBuilder sb = new StringBuilder();
        for (short reg : regs) {
            int regId = insn.mapToUnicornReg(reg);
            if (emulator.is32Bit()) {
                if ((regId >= ArmConst.UC_ARM_REG_R0 && regId <= ArmConst.UC_ARM_REG_R12) ||
                        regId == ArmConst.UC_ARM_REG_LR || regId == ArmConst.UC_ARM_REG_SP ||
                        regId == ArmConst.UC_ARM_REG_CPSR) {
                    if (sb.length() > 0) sb.append(", ");
                    if (regId == ArmConst.UC_ARM_REG_CPSR) {
                        Cpsr cpsr = Cpsr.getArm(backend);
                        sb.append(String.format(Locale.US, "cpsr: N=%d, Z=%d, C=%d, V=%d",
                                cpsr.isNegative() ? 1 : 0, cpsr.isZero() ? 1 : 0,
                                cpsr.hasCarry() ? 1 : 0, cpsr.isOverflow() ? 1 : 0));
                    } else {
                        int value = backend.reg_read(regId).intValue();
                        sb.append(insn.regName(reg)).append("=0x").append(Long.toHexString(value & 0xffffffffL));
                    }
                }
            } else {
                if ((regId >= Arm64Const.UC_ARM64_REG_X0 && regId <= Arm64Const.UC_ARM64_REG_X28) ||
                        (regId >= Arm64Const.UC_ARM64_REG_X29 && regId <= Arm64Const.UC_ARM64_REG_SP)) {
                    if (sb.length() > 0) sb.append(", ");
                    if (regId == Arm64Const.UC_ARM64_REG_NZCV) {
                        Cpsr cpsr = Cpsr.getArm64(backend);
                        if (cpsr.isA32()) {
                            sb.append(String.format(Locale.US, "cpsr: N=%d, Z=%d, C=%d, V=%d",
                                    cpsr.isNegative() ? 1 : 0, cpsr.isZero() ? 1 : 0,
                                    cpsr.hasCarry() ? 1 : 0, cpsr.isOverflow() ? 1 : 0));
                        } else {
                            sb.append(String.format(Locale.US, "nzcv: N=%d, Z=%d, C=%d, V=%d",
                                    cpsr.isNegative() ? 1 : 0, cpsr.isZero() ? 1 : 0,
                                    cpsr.hasCarry() ? 1 : 0, cpsr.isOverflow() ? 1 : 0));
                        }
                    } else {
                        long value = backend.reg_read(regId).longValue();
                        sb.append(insn.regName(reg)).append("=0x").append(Long.toHexString(value));
                    }
                } else if (regId >= Arm64Const.UC_ARM64_REG_W0 && regId <= Arm64Const.UC_ARM64_REG_W30) {
                    if (sb.length() > 0) sb.append(", ");
                    int value = backend.reg_read(regId).intValue();
                    sb.append(insn.regName(reg)).append("=0x").append(Long.toHexString(value & 0xffffffffL));
                }
            }
        }
        return sb.length() > 0 ? sb.toString() : null;
    }

    private static final long MAX_TRACE_INSTRUCTIONS = 100_000_000;

    /** LOCAL EXTENSION, see {@link TraceFile}. */
    private JSONObject traceToFile(JSONObject args) {
        String moduleName = args.getString("module_name");
        String format = args.containsKey("format") ? args.getString("format") : "text";
        long limit = args.containsKey("max_instructions") ? args.getLongValue("max_instructions") : 1_000_000;
        boolean ktr = "ktr".equals(format);
        if (!ktr && !"text".equals(format)) {
            return errorResult("format must be 'text' or 'ktr'.");
        }
        if (limit < 1 || limit > MAX_TRACE_INSTRUCTIONS) {
            return errorResult("max_instructions must be between 1 and " + MAX_TRACE_INSTRUCTIONS);
        }
        if ((moduleName == null) == (args.getString("begin") == null) || (args.getString("begin") == null) != (args.getString("end") == null)) {
            return errorResult("Give either module_name, or begin and end.");
        }
        if (ktr && (moduleName == null || emulator.is32Bit())) {
            return errorResult("ktr needs module_name and a 64-bit target.");
        }
        long begin, end;
        Module module = null;
        if (moduleName == null) {
            begin = parseAddress(args.getString("begin"));
            end = parseAddress(args.getString("end"));
            if (Long.compareUnsigned(begin, end) > 0) {
                return errorResult("begin must not be above end.");
            }
        } else {
            module = emulator.getMemory().findModule(moduleName);
            if (module == null) {
                return errorResult("Module not found: " + moduleName);
            }
            begin = Long.MAX_VALUE;
            end = 0;
            for (MemRegion region : module.getRegions()) {
                if ((region.perms & UnicornConst.UC_PROT_EXEC) != 0) {
                    begin = Math.min(begin, region.begin);
                    end = Math.max(end, region.end - 1);
                }
            }
            if (begin > end) {
                return errorResult(moduleName + " has no executable code.");
            }
        }
        if (activeTraceFile != null) {
            activeTraceFile.discard();
            activeTraceFile = null;
        }
        try {
            activeTraceFile = new TraceFile(emulator, begin, end, ktr ? module : null, limit);
            return textResult("Recording 0x" + Long.toHexString(begin) + " - 0x" + Long.toHexString(end) + " to " + activeTraceFile.getFile() +
                    ". The file is complete when the call has ended.");
        } catch (Exception e) {
            return errorResult("Failed to start the trace: " + exMsg(e));
        }
    }

    private static final int MAX_ORIGIN_SIZE = 4096;
    private static final int MAX_ORIGIN_STEPS = 1000;

    /** LOCAL EXTENSION: opens a trace to analyse. The reply has to come within 30 s, see McpServer. */
    private TraceLog openTrace(String name, long deadline) throws IOException {
        Path file = MemoryFile.find(name);
        if (activeTraceFile != null && activeTraceFile.getFile().exists() && Files.isSameFile(file, activeTraceFile.getFile().toPath())) {
            throw new IOException("the trace is still being recorded. It is complete when the call has ended");
        }
        return new TraceLog(file, deadline);
    }

    private static long traceDeadline() {
        return System.nanoTime() + TimeUnit.SECONDS.toNanos(25);
    }

    /** Symbols and memory, unless the trace is of another target: then the places in the trace are all there is. */
    private TraceSummary.Target traceTarget(TraceLog log) throws IOException {
        Map.Entry<Long, String> first = log.firstPlace();
        boolean same = first == null || isAt(TraceFile.describe(emulator, first.getKey()), first.getValue());
        return new TraceSummary.Target() {
            @Override
            public String describe(long address) {
                String place = log.place(address), known = same ? TraceFile.describe(emulator, address) : "0x" + Long.toHexString(address);
                return place == null || isAt(known, place) ? known : place;
            }

            @Override
            public byte[] read(long address, int size) {
                return same ? readParts(address, size).get(address) : null;
            }
        };
    }

    private static boolean isAt(String description, String place) {
        return description.equals(place) || description.startsWith(place + " ");
    }

    private JSONObject summarizeTrace(JSONObject args) {
        try (TraceLog log = openTrace(args.getString("file_name"), traceDeadline())) {
            return textResult(TraceSummary.of(log, traceTarget(log)));
        } catch (Exception e) {
            return errorResult("Failed to read the trace: " + exMsg(e));
        }
    }

    private JSONObject compareTraces(JSONObject args) {
        long deadline = traceDeadline();
        try (TraceLog a = openTrace(args.getString("file_a"), deadline); TraceLog b = openTrace(args.getString("file_b"), deadline)) {
            return textResult(TraceCompare.of(a, b, traceTarget(a)));
        } catch (Exception e) {
            return errorResult("Failed to compare the traces: " + exMsg(e));
        }
    }

    private JSONObject findValueOrigin(JSONObject args) {
        String register = args.getString("register");
        if ((register == null) == (args.getString("address") == null)) {
            return errorResult("Give either register or address.");
        }
        int size = args.containsKey("size") ? args.getIntValue("size") : 8;
        int steps = args.containsKey("max_steps") ? args.getIntValue("max_steps") : 40;
        long line = args.containsKey("line") ? args.getLongValue("line") : 0;
        if (size < 1 || size > MAX_ORIGIN_SIZE) {
            return errorResult("size must be between 1 and " + MAX_ORIGIN_SIZE);
        }
        if (steps < 1 || steps > MAX_ORIGIN_STEPS) {
            return errorResult("max_steps must be between 1 and " + MAX_ORIGIN_STEPS);
        }
        if (args.containsKey("line") && line < 1) {
            return errorResult("line must be at least 1");
        }
        try (TraceLog log = openTrace(args.getString("file_name"), traceDeadline())) {
            return textResult(TraceOrigin.of(log, traceTarget(log), register, parseAddress(args.getString("address")), size, line,
                    args.getBooleanValue("follow_addresses"), steps));
        } catch (Exception e) {
            return errorResult("Failed to follow the value: " + exMsg(e));
        }
    }

    /** The server ends: called on another thread, perhaps during a call. */
    void closeTraceFile() {
        TraceFile trace = activeTraceFile;
        if (trace != null) {
            trace.close();
        }
    }

    /** Paused by break_on: a trace that starts now begins with the next instruction. */
    private boolean inTraceCode;

    private JSONObject traceCode(JSONObject args) {
        long begin = parseAddress(args.getString("begin"));
        long end = parseAddress(args.getString("end"));
        if (Long.compareUnsigned(begin, end) > 0) { // the backends take that as "everything"
            return errorResult("begin must not be above end.");
        }
        String breakOnStr = args.getString("break_on");
        final long breakOn = breakOnStr != null ? parseAddress(breakOnStr) : -1;
        try {
            if (activeTraceCode != null) {
                activeTraceCode.stopTrace();
                activeTraceCode = null;
            }
            lastTraceWriteRegs = null;
            lastTraceInsn = null;
            // The trace begins with the instruction we are paused at: break_on must not stop there again
            long[] pausedAt = {emulator.isRunning() && !inTraceCode ? readPc() : -1};
            activeTraceCode = emulator.traceCode(begin, end, (emu, address, insn) -> {
                boolean wasPaused = address == pausedAt[0];
                pausedAt[0] = -1;
                JSONObject event = new JSONObject(true);
                event.put("event", "trace_code");
                event.put("address", "0x" + Long.toHexString(address));
                if (insn != null) {
                    event.put("mnemonic", insn.getMnemonic());
                    event.put("operands", insn.getOpStr());
                    event.put("size", insn.getSize());
                }
                Module module = emu.getMemory().findModuleByAddress(address);
                if (module != null) {
                    event.put("module", module.name);
                    event.put("offset", "0x" + Long.toHexString(address - module.base));
                }
                if (lastTraceWriteRegs != null && lastTraceInsn != null) {
                    String writeValues = formatRegValues(lastTraceInsn, lastTraceWriteRegs);
                    if (writeValues != null) {
                        event.put("prev_write", writeValues);
                    }
                }
                if (insn != null) {
                    RegsAccess regsAccess = insn.regsAccess();
                    if (regsAccess != null) {
                        String readValues = formatRegValues(insn, regsAccess.getRegsRead());
                        if (readValues != null) {
                            event.put("regs_read", readValues);
                        }
                        short[] regsWrite = regsAccess.getRegsWrite();
                        if (regsWrite != null && regsWrite.length > 0) {
                            lastTraceWriteRegs = regsWrite;
                            lastTraceInsn = insn;
                        } else {
                            lastTraceWriteRegs = null;
                            lastTraceInsn = null;
                        }
                    } else {
                        lastTraceWriteRegs = null;
                        lastTraceInsn = null;
                    }
                }
                server.queueEvent(event);
                if (breakOn != -1 && address == breakOn && !wasPaused) {
                    inTraceCode = true;
                    try {
                        emu.attach().debug("trace_code break_on address hit: 0x" + Long.toHexString(address));
                    } finally {
                        inTraceCode = false;
                    }
                }
            });
            activeTraceCode.setRedirect(new PrintStream(NULL_OUTPUT)); // the events are enough; do not fill the log
            StringBuilder msg = new StringBuilder("Trace code started: 0x" + Long.toHexString(begin) + " - 0x" + Long.toHexString(end));
            if (breakOn != -1) {
                msg.append(", will break on PC 0x").append(Long.toHexString(breakOn));
            }
            msg.append(".");
            return textResult(msg.toString());
        } catch (Exception e) {
            return errorResult("Failed to start trace code: " + e.getClass().getName() + ": " + exMsg(e));
        }
    }


    private JSONObject getCallstack() {
        try {
            Unwinder unwinder = emulator.getUnwinder();
            Memory memory = emulator.getMemory();
            java.util.List<Frame> frames = unwinder.getFrames(50);
            if (frames.isEmpty()) {
                return textResult("No call stack frames available.");
            }
            StringBuilder sb = new StringBuilder();
            GccDemangler demangler = DemanglerFactory.createDemangler();
            for (int i = 0; i < frames.size(); i++) {
                long pc = frames.get(i).ip.peer;
                Module module = memory.findModuleByAddress(pc);
                sb.append(String.format("#%-3d 0x%x", i, pc));
                if (module != null) {
                    sb.append(String.format("  %s+0x%x", module.name, pc - module.base));
                    Symbol symbol = module.findClosestSymbolByAddress(pc, false);
                    if (symbol != null && pc - symbol.getAddress() <= Unwinder.SYMBOL_SIZE) {
                        sb.append(String.format("  (%s+0x%x)", demangler.demangle(symbol.getName()), pc - symbol.getAddress()));
                    }
                }
                sb.append('\n');
            }
            return textResult(sb.toString());
        } catch (Exception e) {
            return errorResult("Failed to get callstack: " + e.getClass().getName() + ": " + exMsg(e));
        }
    }

    private JSONObject findSymbol(JSONObject args) {
        String moduleName = args.getString("module_name");
        String symbolName = args.getString("symbol_name");
        String addressStr = args.getString("address");
        try {
            if (addressStr != null && !addressStr.isEmpty()) {
                long address = parseAddress(addressStr);
                Module module = emulator.getMemory().findModuleByAddress(address);
                if (module == null) {
                    return errorResult("No module found at address 0x" + Long.toHexString(address));
                }
                Symbol symbol = module.findClosestSymbolByAddress(address, false);
                if (symbol == null || address - symbol.getAddress() > Unwinder.SYMBOL_SIZE) {
                    return textResult("No symbol found near 0x" + Long.toHexString(address) +
                            " (in " + module.name + "+0x" + Long.toHexString(address - module.base) + ")");
                }
                GccDemangler demangler = DemanglerFactory.createDemangler();
                return textResult("0x" + Long.toHexString(address) + " = " +
                        module.name + "!" + demangler.demangle(symbol.getName()) +
                        "+0x" + Long.toHexString(address - symbol.getAddress()));
            }
            if (moduleName != null && symbolName != null) {
                Module module = emulator.getMemory().findModule(moduleName);
                if (module == null) {
                    return errorResult("Module not found: " + moduleName);
                }
                Symbol symbol = module.findSymbolByName(symbolName, false);
                if (symbol == null) {
                    return errorResult("Symbol '" + symbolName + "' not found in " + moduleName);
                }
                GccDemangler demangler = DemanglerFactory.createDemangler();
                return textResult(demangler.demangle(symbol.getName()) +
                        " @ 0x" + Long.toHexString(symbol.getAddress()) +
                        " (" + moduleName + "+0x" + Long.toHexString(symbol.getAddress() - module.base) + ")");
            }
            return errorResult("Provide either (module_name + symbol_name) or (address).");
        } catch (Exception e) {
            return errorResult("Find symbol failed: " + e.getClass().getName() + ": " + exMsg(e));
        }
    }

    private JSONObject readString(JSONObject args) {
        long address = parseAddress(args.getString("address"));
        int maxLength = args.containsKey("max_length") ? args.getIntValue("max_length") : 256;
        JSONObject sizeError = checkReadSize("max_length", maxLength, 1);
        if (sizeError != null) return sizeError;
        try {
            byte[] data = readUpTo(address, maxLength);
            int len = 0;
            while (len < data.length && data[len] != 0) {
                len++;
            }
            String str = new String(data, 0, len, java.nio.charset.StandardCharsets.UTF_8);
            String result = "\"" + str + "\" (" + len + "B)";
            if (len == maxLength) {
                result += " [truncated]";
            } else if (len == data.length) {
                result += " [readable memory ends here]";
            }
            return textResult(result);
        } catch (Exception e) {
            return errorResult("Failed to read string at 0x" + Long.toHexString(address) + ": " + exMsg(e));
        }
    }

    private JSONObject readStdString(JSONObject args) {
        long address = parseAddress(args.getString("address"));
        try {
            UnidbgPointer pointer = UnidbgPointer.pointer(emulator, address);
            if (pointer == null) {
                return errorResult("Null pointer for address 0x" + Long.toHexString(address));
            }
            com.github.unidbg.unix.struct.StdString stdStr =
                    com.github.unidbg.unix.struct.StdString.createStdString(emulator, pointer);
            long dataSize = stdStr.getDataSize();
            boolean isTiny = (emulator.getBackend().mem_read(address, 1)[0] & 1) == 0;
            byte[] data = stdStr.getData(emulator);
            String str = new String(data, java.nio.charset.StandardCharsets.UTF_8);

            String result = "\"" + str + "\" (" + dataSize + "B, " + (isTiny ? "SSO" : "heap") + ")";
            return textResult(result);
        } catch (Exception e) {
            return errorResult("Failed to read std::string at 0x" + Long.toHexString(address) + ": " + exMsg(e));
        }
    }

    private void appendModuleAndSymbol(StringBuilder sb, Memory memory, GccDemangler demangler, long address) {
        Module module = memory.findModuleByAddress(address);
        if (module != null) {
            sb.append(String.format("  (%s+0x%x)", module.name, address - module.base));
            Symbol symbol = module.findClosestSymbolByAddress(address, false);
            if (symbol != null && address - symbol.getAddress() <= Unwinder.SYMBOL_SIZE) {
                sb.append(String.format("  <%s>", demangler.demangle(symbol.getName())));
            }
        }
    }

    private static final int MAX_POINTER_DEPTH = 256;

    private JSONObject readPointer(JSONObject args) {
        long address = parseAddress(args.getString("address"));
        long depth = args.containsKey("depth") ? args.getLongValue("depth") : 1;
        if (depth < 0 || depth > MAX_POINTER_DEPTH) { // LOCAL UB-26: a chain can be a loop
            return errorResult("depth must be between 0 and " + MAX_POINTER_DEPTH);
        }
        int offset = args.containsKey("offset") ? args.getIntValue("offset") : 0;
        boolean is64 = emulator.is64Bit();
        int ptrSize = is64 ? 8 : 4;
        Backend backend = emulator.getBackend();
        Memory memory = emulator.getMemory();
        GccDemangler demangler = DemanglerFactory.createDemangler();

        StringBuilder sb = new StringBuilder();
        long currentAddr = address;
        try {
            for (int level = 0; level <= depth; level++) {
                sb.append(String.format("[%d] 0x%x", level, currentAddr));
                appendModuleAndSymbol(sb, memory, demangler, currentAddr);
                sb.append('\n');

                if (level < depth) {
                    long readAddr = currentAddr + offset;
                    byte[] data = backend.mem_read(readAddr, ptrSize);
                    long ptrValue;
                    ptrValue = 0;
                    if (is64) {
                        for (int i = 7; i >= 0; i--) {
                            ptrValue = (ptrValue << 8) | (data[i] & 0xFFL);
                        }
                    } else {
                        for (int i = 3; i >= 0; i--) {
                            ptrValue = (ptrValue << 8) | (data[i] & 0xFFL);
                        }
                    }
                    if (offset != 0) {
                        sb.append(String.format("    -> read at 0x%x+0x%x = 0x%x%n", currentAddr, offset, ptrValue));
                    } else {
                        sb.append(String.format("    -> 0x%x%n", ptrValue));
                    }
                    if (ptrValue == 0) {
                        sb.append("    (null pointer, chain ends)\n");
                        break;
                    }
                    currentAddr = ptrValue;
                }
            }
        } catch (Exception e) {
            sb.append(String.format("    (read failed at 0x%x: %s)%n", currentAddr, exMsg(e)));
        }
        return textResult(sb.toString());
    }

    private JSONObject readTyped(JSONObject args) {
        long address = parseAddress(args.getString("address"));
        String rawType = args.getString("type");
        if (rawType == null || rawType.isEmpty()) {
            return errorResult("Missing required parameter 'type'. Supported: int8, uint8, int16, uint16, int32, uint32, int64, uint64, float, double, pointer");
        }
        String type = rawType.toLowerCase();
        int count = args.containsKey("count") ? args.getIntValue("count") : 1;

        int elemSize;
        switch (type) {
            case "int8": case "uint8": elemSize = 1; break;
            case "int16": case "uint16": elemSize = 2; break;
            case "int32": case "uint32": case "float": elemSize = 4; break;
            case "int64": case "uint64": case "double": elemSize = 8; break;
            case "pointer": elemSize = emulator.is64Bit() ? 8 : 4; break;
            default: return errorResult("Unsupported type: " + type + ". Supported: int8, uint8, int16, uint16, int32, uint32, int64, uint64, float, double, pointer");
        }

        JSONObject sizeError = checkReadSize("count", count, elemSize);
        if (sizeError != null) return sizeError;
        try {
            byte[] data = emulator.getBackend().mem_read(address, (long) elemSize * count);
            java.nio.ByteBuffer buf = java.nio.ByteBuffer.wrap(data).order(java.nio.ByteOrder.LITTLE_ENDIAN);
            Memory memory = emulator.getMemory();
            GccDemangler demangler = DemanglerFactory.createDemangler();
            StringBuilder sb = new StringBuilder();

            for (int i = 0; i < count; i++) {
                long elemAddr = address + (long) i * elemSize;
                sb.append(String.format("[%d] 0x%x: ", i, elemAddr));
                switch (type) {
                    case "int8": sb.append(data[i]); break;
                    case "uint8": sb.append(data[i] & 0xFF); break;
                    case "int16": sb.append(buf.getShort(i * 2)); break;
                    case "uint16": sb.append(buf.getShort(i * 2) & 0xFFFF); break;
                    case "int32": sb.append(buf.getInt(i * 4)); break;
                    case "uint32": sb.append(Integer.toUnsignedString(buf.getInt(i * 4))); break;
                    case "float": sb.append(buf.getFloat(i * 4)); break;
                    case "int64": sb.append(buf.getLong(i * 8)); break;
                    case "uint64": sb.append(Long.toUnsignedString(buf.getLong(i * 8))); break;
                    case "double": sb.append(buf.getDouble(i * 8)); break;
                    case "pointer": {
                        long ptrVal = emulator.is64Bit() ? buf.getLong(i * 8) : (buf.getInt(i * 4) & 0xFFFFFFFFL);
                        sb.append("0x").append(Long.toHexString(ptrVal));
                        if (ptrVal != 0) {
                            appendModuleAndSymbol(sb, memory, demangler, ptrVal);
                        }
                        break;
                    }
                }
                sb.append('\n');
            }
            return textResult(sb.toString());
        } catch (Exception e) {
            return errorResult("Failed to read typed data at 0x" + Long.toHexString(address) + ": " + exMsg(e));
        }
    }

    private JSONObject callFunction(JSONObject args) {
        if (emulator.isRunning()) {
            return errorResult("Cannot call function while emulator is running.");
        }
        long address = parseAddress(args.getString("address"));
        try { // LOCAL UB-08: executing unmapped memory aborts the JVM on Dynarmic
            emulator.getBackend().mem_read(address, 4);
        } catch (Exception e) {
            return errorResult("Missing or unmapped function address: 0x" + Long.toHexString(address));
        }
        for (MemoryMap map : emulator.getMemory().getMemoryMap()) { // so does executing data
            if (address >= map.base && address < map.base + map.size && (map.prot & UnicornConst.UC_PROT_EXEC) == 0) {
                return errorResult("Not executable: 0x" + Long.toHexString(address));
            }
        }
        return doCallFunction(address, args);
    }

    private JSONObject callSymbol(JSONObject args) {
        if (emulator.isRunning()) {
            return errorResult("Cannot call function while emulator is running.");
        }
        String moduleName = args.getString("module_name");
        String symbolName = args.getString("symbol_name");
        if (moduleName == null || moduleName.isEmpty()) {
            return errorResult("Missing required parameter 'module_name'.");
        }
        if (symbolName == null || symbolName.isEmpty()) {
            return errorResult("Missing required parameter 'symbol_name'.");
        }
        Module module = emulator.getMemory().findModule(moduleName);
        if (module == null) {
            return errorResult("Module not found: " + moduleName);
        }
        Symbol symbol = module.findSymbolByName(symbolName, false);
        if (symbol == null) {
            symbol = module.findSymbolByName("_" + symbolName, false);
        }
        if (symbol == null) {
            return errorResult("Symbol '" + symbolName + "' not found in " + moduleName +
                    ". Use list_exports to see available symbols.");
        }
        return doCallFunction(symbol.getAddress(), args);
    }

    private static List<Long> numbers(JSONArray args) {
        List<Long> numbers = new ArrayList<>();
        for (int i = 0; args != null && i < args.size(); i++) {
            try {
                numbers.add(parseAddress(args.getString(i)));
            } catch (NumberFormatException ignored) { // another kind of argument
            }
        }
        return numbers;
    }

    private JSONObject doCallFunction(long address, JSONObject args) {
        return withSummaries(runFunction(address, args));
    }

    /**
     * LOCAL UB-34: unidbg's run limiter does not preempt while the debugger counts as debugging, and the debugger's own
     * loop also serves the tools. Guest code that a tool runs must not leave it that way, or a spinning call never gives
     * another thread or signal a turn.
     */
    private <T> T withoutDebugging(Callable<T> call) throws Exception {
        Field debugging = AbstractARMDebugger.class.getDeclaredField("debugging");
        debugging.setAccessible(true);
        Object debugger = emulator.attach();
        boolean wasDebugging = debugging.getBoolean(debugger);
        debugging.setBoolean(debugger, false);
        try {
            return call.call();
        } finally {
            debugging.setBoolean(debugger, wasDebugging);
        }
    }

    /** Adds what trace_to_file and the hooks recorded during the call. */
    private JSONObject withSummaries(JSONObject result) {
        if (traceFileSummary != null) {
            JSONObject text = result.getJSONArray("content").getJSONObject(0);
            text.put("text", text.getString("text").trim() + '\n' + traceFileSummary);
            traceFileSummary = null;
        }
        String logged = hooks.summary();
        if (logged != null) {
            JSONObject text = result.getJSONArray("content").getJSONObject(0);
            text.put("text", text.getString("text").trim() + '\n' + logged);
        }
        return result;
    }

    private JSONObject runFunction(long address, JSONObject args) {
        if ((address & (emulator.is64Bit() ? 3 : 2)) != 0 && (emulator.is64Bit() || (address & 1) == 0)) { // LOCAL UB-33
            return errorResult("No instruction can start at 0x" + Long.toHexString(address) + ": it must be a multiple of 4" +
                    (emulator.is64Bit() ? "." : ". For Thumb code, add 1."));
        }
        String returnType = args.getString("return_type");
        if (returnType != null && !"float".equals(returnType) && !"double".equals(returnType)) {
            return errorResult("return_type must be 'float' or 'double'. Leave it out for anything else.");
        }
        JSONArray argsArray = args.getJSONArray("args");
        beforeCall.accept(numbers(argsArray));
        Object[] funcArgs;
        if (argsArray == null || argsArray.isEmpty()) {
            funcArgs = new Object[0];
        } else {
            funcArgs = new Object[argsArray.size()];
            for (int i = 0; i < argsArray.size(); i++) {
                String argStr = argsArray.getString(i);
                try {
                    funcArgs[i] = parseCallArg(argStr);
                } catch (Exception e) {
                    return errorResult("Invalid argument[" + i + "] '" + argStr + "': " + exMsg(e));
                }
            }
            if (emulator.is64Bit() && Arrays.stream(funcArgs).filter(arg -> arg instanceof Float || arg instanceof Double).count() > 8) {
                return errorResult("At most 8 floating-point arguments: unidbg cannot pass more on the stack.");
            }
        }

        StringBuilder sb = new StringBuilder();

        int previewSize = args.containsKey("preview_size") ? args.getIntValue("preview_size") : 64;
        if (previewSize > MAX_READ_SIZE) { // LOCAL UB-08
            return errorResult("preview_size must be at most " + MAX_READ_SIZE);
        }

        try {
            calling = true;
            server.takeEmulateFailure();
            Number result = withoutDebugging(() -> Module.emulateFunction(emulator, address, funcArgs));
            if (server.isStopRequested()) {
                return stoppedResult();
            }
            if (result instanceof EndedCall) { // registers are read as Long; an exception or guest exit is an EndedCall
                EndedCall ended = (EndedCall) result;
                RuntimeException failure = ended.getCause();
                if (failure == null) {
                    return errorResult("Call ENDED: the emulated code called exit with status " + ended.intValue() + ".");
                }
                return errorResult("Call FAILED: the emulated code raised an exception at 0x" + Long.toHexString(readPc()) +
                        ", for example a bad memory access or an unimplemented JNI function. " + exMsg(failure) + ". " +
                        "The server log has the details.\n" + hintFor(failure));
            }
            hooks.callEnded(true);
            if (returnType != null) {
                return textResult(floatResult(result.longValue(), "double".equals(returnType)) + '\n');
            }
            long retVal = emulator.is64Bit() ? result.longValue() : result.longValue() & 0xffffffffL; // else R1:R0
            sb.append("ret=0x").append(Long.toHexString(retVal));
            if (emulator.is32Bit()) {
                sb.append(" r1=0x").append(Long.toHexString(result.longValue() >>> 32));
            }
            if (retVal != 0 && retVal < 0x100000) {
                sb.append(" (").append(retVal).append(')');
            }

            Memory memory = emulator.getMemory();
            Module retModule = memory.findModuleByAddress(retVal);
            if (retModule != null) {
                GccDemangler demangler = DemanglerFactory.createDemangler();
                sb.append(' ').append(retModule.name).append("+0x").append(Long.toHexString(retVal - retModule.base));
                Symbol sym = retModule.findClosestSymbolByAddress(retVal, false);
                if (sym != null && retVal - sym.getAddress() <= Unwinder.SYMBOL_SIZE) {
                    sb.append(" <").append(demangler.demangle(sym.getName())).append('>');
                }
            }

            if (retVal > 0x1000 && previewSize > 0) {
                try {
                    byte[] previewData = readUpTo(retVal, previewSize);
                    String str = tryPrintableString(previewData);
                    if (str != null) {
                        sb.append(" \"").append(str).append('"');
                    }
                } catch (Exception ignored) {
                }
            }
            String description = describeResult.apply(retVal);
            if (description != null) {
                sb.append(' ').append(description);
            }
            sb.append('\n');
            return textResult(sb.toString());
        } catch (Deadlock e) {
            // stopping a thread that the main thread waits for looks like this too
            return server.isStopRequested() ? stoppedResult() : errorResult("Call FAILED: " + e.getMessage());
        } catch (Exception e) {
            if (server.isStopRequested()) {
                return stoppedResult();
            }
            sb.append("\nCall FAILED: ").append(e.getClass().getName()).append(": ").append(exMsg(e)).append('\n');
            Throwable cause = e.getCause();
            if (cause != null) {
                sb.append("Caused by: ").append(cause.getClass().getName()).append(": ").append(cause.getMessage() != null ? cause.getMessage() : cause.getClass().getName()).append('\n');
            }
            sb.append(hintFor(e));
            return errorResult(sb.toString());
        } finally {
            stopTraces();
            callEnded();
        }
    }

    private void callEnded() {
        calling = false;
        stepping = false;
        blockStart = -1;
        hooks.callEnded(false);
        clearPendingStops();
        removeStepBreakPoints();
        dropMainTasks();
    }

    /**
     * LOCAL UB-09: a step_until_mnemonic, next_block or step_into that the call never completed stays armed and
     * would stop the next call. The debugger has no API to disarm the first two.
     */
    private void clearPendingStops() {
        try {
            Field mnemonic = AbstractARMDebugger.class.getDeclaredField("breakMnemonic");
            Field nextBlock = AbstractARMDebugger.class.getDeclaredField("breakNextBlock");
            mnemonic.setAccessible(true);
            nextBlock.setAccessible(true);
            Object debugger = emulator.attach();
            if (mnemonic.get(debugger) != null) {
                mnemonic.set(debugger, null);
                emulator.getBackend().setFastDebug(true);
            }
            nextBlock.setBoolean(debugger, false);
            if (emulator.getBackend().getClass().getSimpleName().contains("Unicorn") || isDynarmic()) {
                emulator.getBackend().setSingleStep(0);
            }
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(e);
        }
    }

    /** LOCAL UB-11: traces are documented as removed when the call finishes, but nothing removed them. */
    private void stopTraces() {
        for (TraceHook hook : new TraceHook[]{activeTraceCode, activeTraceRead, activeTraceWrite}) {
            if (hook != null) {
                hook.stopTrace();
            }
        }
        activeTraceCode = activeTraceRead = activeTraceWrite = null;
        if (activeTraceFile != null) {
            traceFileSummary = activeTraceFile.finish();
            activeTraceFile = null;
        }
    }

    /** LOCAL EXTENSION, as all floating-point support below: 32-bit Android returns floating-point values in R0 and R1, 64-bit in D0. */
    private String floatResult(long general, boolean isDouble) {
        long bits = emulator.is64Bit() ? readVector('D', 0).longValue() : general;
        String register = emulator.is64Bit() ? isDouble ? "d0" : "s0" : isDouble ? "r1:r0" : "r0";
        return "ret=" + (isDouble ? Double.toString(Double.longBitsToDouble(bits)) : Float.toString(Float.intBitsToFloat((int) bits))) +
                " (" + register + "=0x" + (isDouble ? Long.toHexString(bits) : Integer.toHexString((int) bits)) + ")";
    }

    private static double parseDouble(String text) {
        switch (text.toLowerCase(Locale.ROOT)) {
            case "nan": return Double.NaN;
            case "inf": return Double.POSITIVE_INFINITY;
            case "-inf": return Double.NEGATIVE_INFINITY;
            default: return Double.parseDouble(text);
        }
    }

    private static float parseFloat(String text) {
        double value = parseDouble(text);
        if (Float.isInfinite((float) value) && !Double.isInfinite(value)) {
            throw new IllegalArgumentException("too large for a float");
        }
        return Double.isNaN(value) || Double.isInfinite(value) ? (float) value : Float.parseFloat(text);
    }

    /** S, D, Q (and V) registers: S and D are the low part of Q on 64-bit; on 32-bit, Q holds two D and D holds two S. */
    private static final Pattern VECTOR_REGISTER = Pattern.compile("([SDQV])(\\d{1,2})");

    BigInteger readVector(char type, int number) {
        int registers = emulator.is64Bit() || type == 'S' || type == 'D' ? 32 : 16;
        if (number >= registers || type == 'V' && emulator.is32Bit()) {
            throw new IllegalArgumentException("no such register");
        }
        if (emulator.is64Bit()) {
            BigInteger value = littleEndian(emulator.getBackend().reg_read_vector(Arm64Const.UC_ARM64_REG_Q0 + number), 16);
            return type == 'S' ? lowBits(value, 32) : type == 'D' ? lowBits(value, 64) : value;
        }
        switch (type) {
            case 'S': return lowBits(readD(number / 2).shiftRight(number % 2 * 32), 32);
            case 'D': return readD(number);
            default: return readD(number * 2 + 1).shiftLeft(64).or(readD(number * 2));
        }
    }

    private BigInteger readD(int number) {
        if (number > 15) {
            throw new UnsupportedOperationException("unidbg gives no access to D16 to D31 of a 32-bit target");
        }
        return littleEndian(emulator.getBackend().reg_read_vector(ArmConst.UC_ARM_REG_D0 + number), 8);
    }

    private static BigInteger lowBits(BigInteger value, int bits) {
        return value.and(BigInteger.ONE.shiftLeft(bits).subtract(BigInteger.ONE));
    }

    private static BigInteger littleEndian(byte[] data, int size) {
        byte[] bigEndian = new byte[size];
        for (int i = 0; i < size; i++) {
            bigEndian[i] = data[size - 1 - i];
        }
        return new BigInteger(1, bigEndian);
    }

    private String describeVector(String name, BigInteger value) {
        String text = name + " = 0x" + value.toString(16);
        switch (name.charAt(0)) {
            case 'S': return text + " (" + Float.intBitsToFloat(value.intValue()) + ")";
            case 'D': return text + " (" + Double.longBitsToDouble(value.longValue()) + ")";
            default: return text;
        }
    }

    private void writeVector(char type, int number, BigInteger value) {
        readVector(type, number); // checks the name
        int bits = type == 'S' ? 32 : type == 'D' ? 64 : 128;
        if (value.signum() < 0 || value.bitLength() > bits) {
            throw new IllegalArgumentException("the value does not fit " + bits + " bits");
        }
        if (emulator.is64Bit()) { // writing S or D clears the rest of Q, as the hardware does
            writeVectorBytes(Arm64Const.UC_ARM64_REG_Q0 + number, value);
        } else if (type == 'S') {
            int shift = number % 2 * 32;
            BigInteger other = readD(number / 2).andNot(BigInteger.valueOf(0xffffffffL).shiftLeft(shift));
            writeVectorBytes(ArmConst.UC_ARM_REG_D0 + number / 2, other.or(value.shiftLeft(shift)));
        } else if (type == 'D') {
            writeVectorBytes(ArmConst.UC_ARM_REG_D0 + number, value);
        } else {
            writeVectorBytes(ArmConst.UC_ARM_REG_D0 + number * 2, lowBits(value, 64));
            writeVectorBytes(ArmConst.UC_ARM_REG_D0 + number * 2 + 1, value.shiftRight(64));
        }
    }

    private void writeVectorBytes(int register, BigInteger value) {
        byte[] data = new byte[16];
        for (int i = 0; i < data.length; i++) {
            data[i] = value.shiftRight(i * 8).byteValue();
        }
        emulator.getBackend().reg_write_vector(register, data);
    }

    /** Hex bits, or f:1.5 for an S and d:1.5 for a D register. */
    private static BigInteger parseVectorValue(char type, String text) {
        if (text.startsWith("f:") && type == 'S') {
            return BigInteger.valueOf(Float.floatToRawIntBits(parseFloat(text.substring(2))) & 0xffffffffL);
        }
        if (text.startsWith("d:") && type == 'D') {
            return lowBits(BigInteger.valueOf(Double.doubleToRawLongBits(parseDouble(text.substring(2)))), 64);
        }
        try {
            return new BigInteger(text.startsWith("0x") || text.startsWith("0X") ? text.substring(2) : text, 16);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("the value must be hex, f:NUMBER for an S register or d:NUMBER for a D register");
        }
    }

    private Object parseCallArg(String argStr) throws DecoderException {
        if (argStr == null || "null".equalsIgnoreCase(argStr)) {
            return null;
        }
        if (argStr.startsWith("l:")) {
            return parseAddress(argStr.substring(2));
        }
        Object extra = extraArgs.apply(argStr);
        if (extra != null) {
            return registerSized(extra);
        }
        if (argStr.startsWith("f:")) {
            return parseFloat(argStr.substring(2));
        }
        if (argStr.startsWith("d:")) {
            return parseDouble(argStr.substring(2));
        }
        if (argStr.startsWith("s:")) {
            return argStr.substring(2);
        }
        if (argStr.startsWith("b:")) {
            return Hex.decodeHex(argStr.substring(2).toCharArray());
        }
        return registerSized(parseAddress(argStr));
    }

    /** LOCAL UB-17: on 32-bit a Long argument takes two registers, which shifts all the following ones. */
    private Object registerSized(Object value) {
        if (!(value instanceof Long) || emulator.is64Bit()) {
            return value;
        }
        long number = (Long) value;
        if (number >>> 32 != 0) {
            throw new IllegalArgumentException("does not fit a 32-bit register; use l:HEX for a 64-bit parameter");
        }
        return (int) number;
    }

    private JSONObject listModules(JSONObject args) {
        String filter = args != null ? args.getString("filter") : null;
        Collection<Module> modules = emulator.getMemory().getLoadedModules();
        StringBuilder sb = new StringBuilder();
        int count = 0;
        for (Module m : modules) {
            if (filter != null && !filter.isEmpty() && !m.name.toLowerCase().contains(filter.toLowerCase())) {
                continue;
            }
            sb.append(m.name).append(" 0x").append(Long.toHexString(m.base))
                    .append(" 0x").append(Long.toHexString(m.size)).append('\n');
            count++;
        }
        sb.insert(0, count + " modules" + (filter != null && !filter.isEmpty() ? " (filter: '" + filter + "', total: " + modules.size() + ")" : "") + ":\n");
        return textResult(sb.toString());
    }

    private JSONObject getModuleInfo(JSONObject args) {
        String moduleName = args.getString("module_name");
        Module module = emulator.getMemory().findModule(moduleName);
        if (module == null) {
            return errorResult("Module not found: " + moduleName);
        }
        StringBuilder sb = new StringBuilder();
        sb.append(module.name).append(" 0x").append(Long.toHexString(module.base))
                .append(" size=0x").append(Long.toHexString(module.size)).append('\n');
        Collection<Symbol> exports = module.getExportedSymbols();
        sb.append("exports=").append(exports.size());
        Collection<Module> deps = module.getNeededLibraries();
        if (!deps.isEmpty()) {
            sb.append(" deps=");
            boolean first = true;
            for (Module dep : deps) {
                if (!first) sb.append(',');
                sb.append(dep.name);
                first = false;
            }
        }
        sb.append('\n');
        return textResult(sb.toString());
    }

    private JSONObject executeCustomTool(CustomTool tool, JSONObject args) {
        if (emulator.isRunning()) {
            return errorResult("Cannot run a custom tool while a call is paused.");
        }
        String[] toolArgs = new String[tool.paramNames.length + 1]; // null for one that is missing
        toolArgs[0] = tool.name;
        for (int i = 0; i < tool.paramNames.length; i++) {
            toolArgs[i + 1] = args.getString(tool.paramNames[i]);
        }
        JSONObject result;
        try {
            calling = true;
            withoutDebugging(() -> {
                server.runCustomTool(toolArgs);
                return null;
            });
            result = server.isStopRequested() ? stoppedResult() : textResult(tool.name + " completed.");
        } catch (Exception e) {
            result = server.isStopRequested() ? stoppedResult() : errorResult(tool.name + " FAILED: " + e);
        } finally {
            stopTraces();
            callEnded();
        }
        return withSummaries(result);
    }

    private static final int MAX_EXPORT_LINES = 200;

    private JSONObject listExports(JSONObject args) {
        String moduleName = args.getString("module_name");
        String filter = args.getString("filter");
        try {
            Module module = emulator.getMemory().findModule(moduleName);
            if (module == null) {
                return errorResult("Module not found: " + moduleName);
            }
            Collection<Symbol> symbols = module.getExportedSymbols();
            if (symbols.isEmpty()) {
                return textResult("No exported symbols in " + moduleName);
            }
            GccDemangler demangler = DemanglerFactory.createDemangler();
            List<String> lines = new ArrayList<>();
            for (Symbol symbol : symbols) {
                if (filter != null && !filter.isEmpty()) {
                    String name = symbol.getName();
                    String demangled = demangler.demangle(name);
                    if (!name.toLowerCase().contains(filter.toLowerCase()) &&
                            !demangled.toLowerCase().contains(filter.toLowerCase())) {
                        continue;
                    }
                }
                long addr = symbol.getAddress();
                String demangled = demangler.demangle(symbol.getName());
                String line = "+0x" + Long.toHexString(addr - module.base) + " " +
                        (demangled.equals(symbol.getName()) ? symbol.getName() : demangled);
                lines.add(line);
            }
            StringBuilder sb = new StringBuilder();
            boolean truncated = lines.size() > MAX_EXPORT_LINES && (filter == null || filter.isEmpty());
            if (filter != null && !filter.isEmpty()) {
                sb.append(String.format("Showing %d of %d symbols (filter: '%s')%n", lines.size(), symbols.size(), filter));
            } else {
                sb.append(String.format("%d exported symbol(s)%s:%n", lines.size(),
                        truncated ? " (showing first " + MAX_EXPORT_LINES + ", use filter to narrow)" : ""));
            }
            int limit = truncated ? MAX_EXPORT_LINES : lines.size();
            for (int i = 0; i < limit; i++) {
                sb.append(lines.get(i)).append('\n');
            }
            if (truncated) {
                sb.append("... ").append(lines.size() - MAX_EXPORT_LINES).append(" more symbols omitted. Use filter parameter to search.\n");
            }
            return textResult(sb.toString());
        } catch (Exception e) {
            return errorResult("Failed to list exports: " + e.getClass().getName() + ": " + exMsg(e));
        }
    }

    private JSONObject getThreads() {
        try {
            List<Task> tasks = emulator.getThreadDispatcher().getTaskList();
            int starting = emulator.getThreadDispatcher().getTaskCount() - tasks.size();
            if (tasks.isEmpty() && starting == 0) {
                return textResult("No threads/tasks.");
            }
            StringBuilder sb = new StringBuilder();
            sb.append(String.format("%d thread(s):%n", tasks.size()));
            for (Task task : tasks) {
                sb.append(String.format("  tid=%d: %s%n", task.getId(), task));
            }
            if (starting > 0) {
                sb.append(starting).append(" more created but not started. Threads run only while a call is waiting.\n");
            }
            return textResult(sb.toString());
        } catch (Exception e) {
            return errorResult("Failed to get threads: " + exMsg(e));
        }
    }

    private JSONObject allocateMemory(JSONObject args) {
        String hexData = args.getString("data");
        byte[] initData = null;
        if (hexData != null && !hexData.isEmpty()) {
            try {
                initData = Hex.decodeHex(hexData.toCharArray());
            } catch (DecoderException e) {
                return errorResult("Invalid 'data' hex string: \"" + hexData + "\". Expected hex-encoded bytes, e.g. \"48656c6c6f\" for \"Hello\".");
            }
        }
        int size = args.containsKey("size") ? args.getIntValue("size") : 0;
        if (size <= 0 && initData != null) {
            size = initData.length;
        }
        if (size <= 0) {
            return errorResult("Size must be positive. Provide 'size' or 'data' (hex-encoded bytes to infer size from).");
        }
        if (initData != null && initData.length > size) {
            return errorResult("Data length (" + initData.length + " bytes) exceeds allocation size (" + size + " bytes).");
        }
        boolean isRunning = emulator.isRunning();
        Boolean runtimeParam = args.containsKey("runtime") ? args.getBoolean("runtime") : null;
        boolean runtime;
        if (isRunning) {
            if (runtimeParam != null && !runtimeParam) {
                return errorResult("Cannot use runtime=false (libc malloc) while emulator is running. " +
                        "Use runtime=true (mmap) or omit the parameter.");
            }
            runtime = true;
        } else {
            runtime = runtimeParam != null ? runtimeParam : false;
        }
        try {
            calling |= !runtime; // malloc is a call too: it can pause, and stop_execution must be able to end it
            final int allocationSize = size;
            final boolean mmap = runtime;
            MemoryBlock block = withoutDebugging(() -> emulator.getMemory().malloc(allocationSize, mmap));
            if (!runtime && server.isStopRequested()) {
                return stoppedResult();
            }
            UnidbgPointer pointer = block.getPointer();
            try { // LOCAL UB-08: a failed malloc returns an unusable address instead of an error
                emulator.getBackend().mem_read(pointer.peer + size - 1, 1);
            } catch (Exception e) {
                return errorResult("Failed to allocate " + size + " bytes");
            }
            allocatedBlocks.put(pointer.peer, new Allocation(block, runtime, size));
            if (initData != null) {
                pointer.write(0, initData, 0, initData.length);
            }
            StringBuilder sb = new StringBuilder();
            sb.append("0x").append(Long.toHexString(pointer.peer))
                    .append(" (").append(size).append(" bytes, ").append(runtime ? "mmap" : "malloc").append(')');
            if (initData != null) {
                sb.append(" +data");
            }
            return textResult(sb.toString());
        } catch (Deadlock e) {
            return server.isStopRequested() ? stoppedResult() :
                    errorResult("Failed to allocate memory: " + e.getMessage() + " runtime=true still works.");
        } catch (Exception e) {
            return !runtime && server.isStopRequested() ? stoppedResult() : errorResult("Failed to allocate memory: " + exMsg(e));
        } finally {
            if (!runtime) callEnded();
        }
    }

    private JSONObject freeMemory(JSONObject args) {
        long address = parseAddress(args.getString("address"));
        Allocation alloc = allocatedBlocks.get(address);
        if (alloc == null) {
            return errorResult("No tracked allocation at 0x" + Long.toHexString(address) +
                    ". Only blocks allocated via allocate_memory can be freed.");
        }
        if (!alloc.runtime && emulator.isRunning()) {
            return errorResult("Cannot free malloc-allocated memory at 0x" + Long.toHexString(address) +
                    " while emulator is running. malloc blocks require isRunning=false to call libc free()." +
                    " Wait until emulator stops first.");
        }
        try {
            calling |= !alloc.runtime;
            withoutDebugging(() -> {
                alloc.block.free();
                return null;
            });
            if (!alloc.runtime && server.isStopRequested()) {
                return stoppedResult();
            }
            allocatedBlocks.remove(address);
            return textResult("Freed 0x" + Long.toHexString(address));
        } catch (Exception e) {
            return !alloc.runtime && server.isStopRequested() ? stoppedResult() :
                    errorResult("Failed to free memory at 0x" + Long.toHexString(address) + ": " + exMsg(e));
        } finally {
            if (!alloc.runtime) callEnded();
        }
    }

    private Snapshot snapshot;
    private Map<Long, Allocation> snapshotBlocks;

    /** LOCAL EXTENSION, see {@link Snapshot}. */
    private JSONObject saveSnapshot() {
        if (emulator.isRunning()) {
            return errorResult("A call is paused. End it with continue_execution or stop_execution first.");
        }
        try {
            Snapshot saved = new Snapshot(emulator); // reads hide Dynarmic's breakpoints, and writes go under them
            if (snapshot != null) {
                snapshot.close();
            }
            snapshot = saved;
            snapshotBlocks = new LinkedHashMap<>(allocatedBlocks);
            return textResult("Saved " + (snapshot.size() >> 10) + " KiB in " + snapshot.count() + " mappings. restore_snapshot goes back to this point.");
        } catch (OutOfMemoryError e) {
            return errorResult("Failed to save a snapshot: not enough Java memory, start the server with a larger -Xmx. " + (snapshot == null ? "There is none." : "The previous one is still there."));
        } catch (RuntimeException e) {
            return errorResult("Failed to save a snapshot: " + exMsg(e) + ". " + (snapshot == null ? "There is none." : "The previous one is still there."));
        }
    }

    private JSONObject restoreSnapshot() {
        if (snapshot == null) {
            return errorResult("There is no snapshot. Take one with save_snapshot; reset_emulator and load_library discard it.");
        }
        if (emulator.isRunning()) {
            return errorResult("A call is paused. End it with continue_execution or stop_execution first.");
        }
        try {
            snapshot.checkRestorable();
        } catch (IllegalStateException e) {
            return errorResult("Cannot restore the snapshot: " + exMsg(e) + ". Nothing was changed.");
        }
        try {
            String undone = snapshot.restore(this::codeChanged);
            allocatedBlocks.clear();
            allocatedBlocks.putAll(snapshotBlocks);
            return textResult("Restored: " + undone + " undone. Breakpoints were kept.");
        } catch (RuntimeException e) {
            return errorResult("Restoring failed halfway: " + exMsg(e) + ". The state is unreliable now: use reset_emulator.");
        }
    }

    private JSONObject listAllocations() {
        if (allocatedBlocks.isEmpty()) {
            return textResult("No active allocations.");
        }
        StringBuilder sb = new StringBuilder();
        sb.append(String.format("%d active allocation(s):%n", allocatedBlocks.size()));
        for (Map.Entry<Long, Allocation> entry : allocatedBlocks.entrySet()) {
            long addr = entry.getKey();
            Allocation alloc = entry.getValue();
            String type = alloc.runtime ? "mmap (free anytime)" : "malloc (free requires isRunning=false)";
            sb.append(String.format("  0x%x  size=%d (0x%x)  type=%s%n", addr, alloc.size, alloc.size, type));
        }
        return textResult(sb.toString());
    }

    private JSONObject getObjcClassName(JSONObject args) {
        if (emulator.getFamily() != Family.iOS) {
            return errorResult("get_objc_class_name is only available on iOS emulators.");
        }
        long address = parseAddress(args.getString("address"));
        if (address == 0) {
            return errorResult("Address is null (0x0).");
        }
        try {
            String className = emulator.getObjcClassName(address);
            if (className != null) {
                return textResult("0x" + Long.toHexString(address) + " -> " + className);
            } else {
                return errorResult("Failed to resolve ObjC class name at 0x" + Long.toHexString(address));
            }
        } catch (Exception e) {
            return errorResult("Failed to read ObjC class at 0x" + Long.toHexString(address) + ": " + exMsg(e));
        }
    }

    private JSONObject inspectObjcMsg() {
        if (emulator.getFamily() != Family.iOS) {
            return errorResult("inspect_objc_msg is only available on iOS emulators.");
        }
        if (!emulator.is64Bit()) {
            return errorResult("inspect_objc_msg currently only supports ARM64.");
        }
        try {
            Backend backend = emulator.getBackend();
            long x0 = backend.reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
            long x1 = backend.reg_read(Arm64Const.UC_ARM64_REG_X1).longValue();

            StringBuilder sb = new StringBuilder();
            String className = null;
            if (x0 != 0) {
                try {
                    className = emulator.getObjcClassName(x0);
                } catch (Exception ignored) {
                }
            }

            String selector = null;
            if (x1 != 0) {
                try {
                    byte[] selData = backend.mem_read(x1, 256);
                    int len = 0;
                    while (len < selData.length && selData[len] != 0) len++;
                    selector = new String(selData, 0, len, java.nio.charset.StandardCharsets.UTF_8);
                } catch (Exception ignored) {
                }
            }

            if (className != null && selector != null) {
                sb.append(String.format("-[%s %s]%n", className, selector));
            }

            sb.append(String.format("X0 (receiver): 0x%x", x0));
            if (className != null) {
                sb.append("  class: ").append(className);
            } else if (x0 == 0) {
                sb.append("  (nil)");
            } else {
                sb.append("  (class name not resolved)");
            }
            sb.append('\n');

            sb.append(String.format("X1 (selector): 0x%x", x1));
            if (selector != null) {
                sb.append("  \"").append(selector).append('"');
            } else if (x1 == 0) {
                sb.append("  (nil)");
            }
            sb.append('\n');

            for (int i = 2; i <= 7; i++) {
                long val = backend.reg_read(Arm64Const.UC_ARM64_REG_X0 + i).longValue();
                if (val != 0) {
                    sb.append(String.format("X%d (arg%d):     0x%x", i, i - 2, val));
                    Module module = emulator.getMemory().findModuleByAddress(val);
                    if (module != null) {
                        sb.append("  (").append(module.name).append("+0x").append(Long.toHexString(val - module.base)).append(')');
                    } else if (val > 0x1000) {
                        try {
                            String s = tryPrintableString(backend.mem_read(val, 64));
                            if (s != null) {
                                sb.append("  \"").append(s).append('"');
                            }
                        } catch (Exception ignored) {
                        }
                    }
                    sb.append('\n');
                }
            }

            return textResult(sb.toString());
        } catch (Exception e) {
            return errorResult("Failed to inspect objc_msgSend: " + exMsg(e));
        }
    }

    private JSONObject dumpObjcClass(JSONObject args) {
        if (emulator.isRunning()) {
            return errorResult("Cannot call dump_objc_class while emulator is running. " +
                    "This tool calls ObjC runtime methods internally and requires the emulator to be stopped.");
        }
        if (emulator.getFamily() != Family.iOS) {
            return errorResult("dump_objc_class is only available on iOS emulators. Current family: " + emulator.getFamily());
        }
        String className = args.getString("class_name");
        if (className == null || className.isEmpty()) {
            return errorResult("class_name parameter is required.");
        }
        try {
            String classDef = emulator.dumpObjcClass(className);
            if (classDef == null || classDef.isEmpty()) {
                return errorResult("Class '" + className + "' not found or returned empty definition. " +
                        "Make sure the class exists in the ObjC runtime.");
            }
            return textResult(classDef);
        } catch (UnsupportedOperationException e) {
            return errorResult("ObjC class dump not supported: " + exMsg(e));
        } catch (Exception e) {
            return errorResult("Failed to dump ObjC class '" + className + "': " +
                    e.getClass().getSimpleName() + ": " + exMsg(e));
        }
    }

    private JSONObject dumpGpbProtobuf(JSONObject args) {
        if (emulator.isRunning()) {
            return errorResult("Cannot call dump_gpb_protobuf while emulator is running. " +
                    "This tool calls ObjC runtime methods internally and requires the emulator to be stopped.");
        }
        if (emulator.getFamily() != Family.iOS) {
            return errorResult("dump_gpb_protobuf is only available on iOS emulators. Current family: " + emulator.getFamily());
        }
        if (!emulator.is64Bit()) {
            return errorResult("dump_gpb_protobuf is only available on 64-bit iOS emulators.");
        }
        String className = args.getString("class_name");
        if (className == null || className.isEmpty()) {
            return errorResult("class_name parameter is required.");
        }
        try {
            String protoDef = emulator.dumpGPBProtobufDef(className);
            return textResult(protoDef);
        } catch (UnsupportedOperationException e) {
            return errorResult("GPB protobuf dump not supported: " + exMsg(e) +
                    ". Ensure the Google Protobuf Objective-C runtime (GPB) library is loaded and the class '" +
                    className + "' is a GPBMessage subclass that responds to 'descriptor'.");
        } catch (Exception e) {
            return errorResult("Failed to dump GPB protobuf for '" + className + "': " +
                    e.getClass().getSimpleName() + ": " + exMsg(e));
        }
    }

    private static int resolvePermission(String permission) {
        if (permission == null || permission.isEmpty() || "write".equalsIgnoreCase(permission)) {
            return UnicornConst.UC_PROT_WRITE;
        }
        if ("read".equalsIgnoreCase(permission)) {
            return UnicornConst.UC_PROT_READ;
        }
        if ("execute".equalsIgnoreCase(permission)) {
            return UnicornConst.UC_PROT_EXEC;
        }
        return UnicornConst.UC_PROT_WRITE;
    }

    /**
     * LOCAL UB-15: the CPU mode says nothing about code elsewhere, or about anything while no call is
     * active. An odd address means Thumb; an even one means the current mode while paused, else ARM.
     */
    private boolean isThumbAt(long address) {
        return emulator.is32Bit() && ((address & 1) != 0 || emulator.isRunning() && ARM.isThumb(emulator.getBackend()));
    }

    long codeAddress(long address) {
        if (emulator.is32Bit() && address >>> 32 != 0) { // LOCAL UB-33: would be cut to another address
            throw new IllegalArgumentException("0x" + Long.toHexString(address) + " is not a 32-bit address");
        }
        return emulator.is32Bit() ? address & 0xfffffffeL : address;
    }

    /**
     * Assembles code located at the address, which goes to ks_asm whole: Keystone.assemble takes it as an int, which
     * sign-extends one from 0x80000000 up, such as the stack, and there Keystone assembles Thumb code to no bytes.
     * Throws for no bytes, which Keystone reports as a success.
     */
    private byte[] assemble(String assembly, long address, boolean thumb) {
        KeystoneArchitecture architecture;
        KeystoneMode mode;
        if (emulator.is64Bit()) {
            architecture = KeystoneArchitecture.Arm64;
            mode = KeystoneMode.LittleEndian;
        } else {
            architecture = KeystoneArchitecture.Arm;
            mode = thumb ? KeystoneMode.ArmThumb : KeystoneMode.Arm;
        }
        PointerByReference engineReference = new PointerByReference();
        KeystoneError openResult = DirectMappingKeystoneNative.ks_open(architecture, mode, engineReference);
        if (openResult != KeystoneError.Ok) {
            throw new OpenFailedKeystoneException(openResult);
        }
        Pointer engine = engineReference.getValue();
        try {
            PointerByReference buffer = new PointerByReference();
            IntByReference size = new IntByReference();
            IntByReference statements = new IntByReference();
            if (DirectMappingKeystoneNative.ks_asm(engine, assembly, address, buffer, size, statements) != 0) {
                throw new AssembleFailedKeystoneException(DirectMappingKeystoneNative.ks_errno(engine), assembly);
            }
            Pointer code = buffer.getValue();
            byte[] machineCode = code.getByteArray(0, size.getValue());
            DirectMappingKeystoneNative.ks_free(code);
            if (machineCode.length == 0) { // Keystone gives no code and no error for a Thumb branch out of range
                throw new IllegalStateException("Assembled to no bytes at 0x" + Long.toHexString(address) + ": `" + assembly + "`");
            }
            return machineCode;
        } finally {
            DirectMappingKeystoneNative.ks_close(engine);
        }
    }

    private int resolveRegister(String name) {
        if (emulator.is64Bit()) {
            if (name.startsWith("X")) {
                int num = Integer.parseInt(name.substring(1));
                if (num >= 0 && num <= 28) {
                    return Arm64Const.UC_ARM64_REG_X0 + num;
                } else if (num == 29) {
                    return Arm64Const.UC_ARM64_REG_FP;
                } else if (num == 30) {
                    return Arm64Const.UC_ARM64_REG_LR;
                }
                throw new IllegalArgumentException("Invalid X register number: " + num);
            }
            if (name.startsWith("W")) {
                int num = Integer.parseInt(name.substring(1));
                if (num >= 0 && num <= 30) {
                    return Arm64Const.UC_ARM64_REG_W0 + num;
                }
                throw new IllegalArgumentException("Invalid W register number: " + num);
            }
            switch (name) {
                case "SP": return Arm64Const.UC_ARM64_REG_SP;
                case "PC": return Arm64Const.UC_ARM64_REG_PC;
                case "LR": return Arm64Const.UC_ARM64_REG_LR;
                case "FP": return Arm64Const.UC_ARM64_REG_FP;
                default: throw new IllegalArgumentException("Unknown ARM64 register: " + name);
            }
        } else {
            if (name.startsWith("R")) {
                int num = Integer.parseInt(name.substring(1));
                if (num >= 0 && num <= 12) {
                    return ArmConst.UC_ARM_REG_R0 + num;
                } else if (num == 13) {
                    return ArmConst.UC_ARM_REG_SP;
                } else if (num == 14) {
                    return ArmConst.UC_ARM_REG_LR;
                } else if (num == 15) {
                    return ArmConst.UC_ARM_REG_PC;
                }
                throw new IllegalArgumentException("Invalid R register number: " + num);
            }
            switch (name) {
                case "SP": return ArmConst.UC_ARM_REG_SP;
                case "PC": return ArmConst.UC_ARM_REG_PC;
                case "LR": return ArmConst.UC_ARM_REG_LR;
                case "FP": return ArmConst.UC_ARM_REG_FP;
                case "IP": return ArmConst.UC_ARM_REG_IP;
                default: throw new IllegalArgumentException("Unknown ARM register: " + name);
            }
        }
    }

    private static long parseAddress(String address) {
        if (address == null) return 0;
        String hex = address.trim();
        try {
            return Long.parseUnsignedLong(hex.startsWith("0x") || hex.startsWith("0X") ? hex.substring(2) : hex, 16);
        } catch (NumberFormatException e) {
            throw new NumberFormatException("'" + address + "' is not a hex number of up to 64 bits");
        }
    }

    private static String permString(int prot) {
        return ((prot & 1) != 0 ? "r" : "-") +
                ((prot & 2) != 0 ? "w" : "-") +
                ((prot & 4) != 0 ? "x" : "-");
    }

    static JSONObject textResult(String text) {
        JSONObject result = new JSONObject(true);
        JSONArray content = new JSONArray();
        JSONObject item = new JSONObject(true);
        item.put("type", "text");
        item.put("text", text);
        content.add(item);
        result.put("content", content);
        return result;
    }

    static JSONObject errorResult(String message) {
        JSONObject result = textResult(message);
        result.put("isError", true);
        return result;
    }

    private static String tryPrintableString(byte[] data) {
        int len = 0;
        while (len < data.length && data[len] != 0) {
            if (data[len] < 0x20 || data[len] > 0x7e) return null;
            len++;
        }
        return len > 0 ? new String(data, 0, len, java.nio.charset.StandardCharsets.UTF_8) : null;
    }

    private static String exMsg(Exception e) {
        String msg = e.getMessage();
        if (msg == null || msg.isEmpty()) {
            return e.getClass().getName();
        }
        return msg;
    }

    private static JSONObject toolSchema(String name, String description, JSONObject... params) {
        JSONObject schema = new JSONObject(true);
        schema.put("name", name);
        schema.put("description", description);
        JSONObject inputSchema = new JSONObject(true);
        inputSchema.put("type", "object");
        if (params.length > 0) {
            JSONObject properties = new JSONObject(true);
            JSONArray required = new JSONArray();
            for (JSONObject p : params) {
                if (!OPTIONAL_PARAM.matcher(p.getString("description")).find()) {
                    required.add(p.getString("_name"));
                }
                properties.put(p.getString("_name"), p);
                p.remove("_name");
            }
            inputSchema.put("properties", properties);
            if (!required.isEmpty()) {
                inputSchema.put("required", required);
            }
        }
        schema.put("inputSchema", inputSchema);
        return schema;
    }

    private static final Pattern OPTIONAL_PARAM = Pattern.compile("(?i)\\b(optional|default)\\b");

    private static void putModuleInfo(JSONObject event, Emulator<?> emu, long address) {
        Module module = emu.getMemory().findModuleByAddress(address);
        if (module != null) {
            event.put("module", module.name);
            event.put("offset", "0x" + Long.toHexString(address - module.base));
        }
    }

    private static JSONObject buildInputSchema(String... paramNames) {
        JSONObject inputSchema = new JSONObject(true);
        inputSchema.put("type", "object");
        if (paramNames.length > 0) {
            JSONObject properties = new JSONObject(true);
            JSONArray required = new JSONArray();
            for (String pn : paramNames) {
                JSONObject p = new JSONObject(true);
                p.put("type", "string");
                properties.put(pn, p);
                required.add(pn);
            }
            inputSchema.put("properties", properties);
            inputSchema.put("required", required);
        }
        return inputSchema;
    }

    private static JSONObject param(String name, String type, String description) {
        JSONObject p = new JSONObject(true);
        p.put("_name", name);
        p.put("type", type);
        p.put("description", description);
        return p;
    }

    private static JSONObject argsParam() {
        return listParam("args", "Optional. Args array, format in instructions.");
    }

    private static JSONObject listParam(String name, String description) {
        JSONObject p = new JSONObject(true);
        p.put("_name", name);
        p.put("type", "array");
        JSONObject items = new JSONObject(true);
        items.put("type", "string");
        p.put("items", items);
        p.put("description", description);
        return p;
    }

    private static class CustomTool {
        final String name;
        final String description;
        final String[] paramNames;

        CustomTool(String name, String description, String[] paramNames) {
            this.name = name;
            this.description = description;
            this.paramNames = paramNames != null ? paramNames : new String[0];
        }
    }
}
