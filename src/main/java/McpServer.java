import com.github.unidbg.Module;
import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.arm.AbstractARMDebugger;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.android.dvm.BaseVM;
import com.github.unidbg.linux.android.dvm.DalvikModule;
import com.github.unidbg.linux.android.dvm.VM;

import java.io.File;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Consumer;
import com.github.unidbg.linux.android.dvm.AbstractJni;
import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.StringObject;
import com.github.unidbg.linux.android.dvm.array.ByteArray;
import com.github.unidbg.pointer.UnidbgPointer;
import org.apache.commons.codec.DecoderException;
import org.apache.commons.codec.binary.Hex;
import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

public class McpServer {

    /** Checks the file, because unidbg loads one that is cut off or made for another processor without an error. */
    private static boolean is64Bit(File library) throws IOException {
        try (RandomAccessFile file = new RandomAccessFile(library, "r")) {
            byte[] bytes = new byte[64];
            int length = file.read(bytes);
            if (length < 5 || bytes[0] != 0x7f || bytes[1] != 'E' || bytes[2] != 'L' || bytes[3] != 'F') {
                throw new IOException("not an ELF file: " + library);
            }
            boolean is64Bit = bytes[4] == 2; // EI_CLASS: 1 = 32-bit, 2 = 64-bit
            if (length < bytes.length) {
                throw new IOException("the file is cut off: " + library);
            }
            ByteBuffer header = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
            int machine = header.getShort(18);
            if (machine != (is64Bit ? 183 : 40)) { // EM_AARCH64, EM_ARM
                throw new IOException("not an ARM library: " + library);
            }
            long table = is64Bit ? header.getLong(32) : header.getInt(28) & 0xffffffffL;
            int entrySize = header.getShort(is64Bit ? 54 : 42) & 0xffff, entries = header.getShort(is64Bit ? 56 : 44) & 0xffff;
            byte[] entry = new byte[is64Bit ? 56 : 32];
            for (int k = 0; k < entries; k++) {
                long at = table + (long) k * entrySize;
                if (at < 0 || at + entry.length > file.length()) {
                    throw new IOException("the file is cut off: " + library);
                }
                file.seek(at);
                file.readFully(entry);
                ByteBuffer segment = ByteBuffer.wrap(entry).order(ByteOrder.LITTLE_ENDIAN);
                long offset = is64Bit ? segment.getLong(8) : segment.getInt(4) & 0xffffffffL;
                long size = is64Bit ? segment.getLong(32) : segment.getInt(16) & 0xffffffffL;
                if (segment.getInt(0) == 1 && (offset < 0 || size < 0 || offset + size > file.length())) { // PT_LOAD
                    throw new IOException("the file is cut off: " + library);
                }
            }
            return is64Bit;
        }
    }

    private static AndroidEmulator boot(boolean is64Bit) {
        // UNIDBG_BACKEND: unicorn2 (default; breakpoints, stepping, tracing) or dynarmic (calls and breakpoints)
        String backendName = System.getenv().getOrDefault("UNIDBG_BACKEND", "unicorn2");
        BackendFactory backend;
        switch (backendName) {
            case "unicorn2": backend = new Unicorn2Factory(false); break;
            case "dynarmic": backend = new DynarmicFactory(false); break;
            default: throw new IllegalArgumentException("UNIDBG_BACKEND must be unicorn2 or dynarmic, not " + backendName);
        }
        AndroidEmulator emulator = (is64Bit ? AndroidEmulatorBuilder.for64Bit() : AndroidEmulatorBuilder.for32Bit())
                .addBackendFactory(backend)
                .build();
        emulator.getMemory().setLibraryResolver(new AndroidResolver(23));
        emulator.getSyscallHandler().setEnableThreadDispatcher(true); // otherwise pthread_create succeeds but the thread never runs
        return emulator;
    }

    private static Object jniArgument(VM vm, String arg) {
        if ("env".equals(arg)) {
            return ((UnidbgPointer) vm.getJNIEnv()).peer;
        }
        DvmObject<?> object;
        if (arg.startsWith("jclass:")) {
            object = vm.resolveClass(arg.substring(7).replace('.', '/'));
        } else if (arg.startsWith("js:")) {
            object = new StringObject(vm, arg.substring(3));
        } else if (arg.startsWith("jb:")) {
            try {
                object = new ByteArray(vm, Hex.decodeHex(arg.substring(3).toCharArray()));
            } catch (DecoderException e) {
                throw new IllegalArgumentException(e);
            }
        } else {
            return null;
        }
        return vm.addLocalObject(object);
    }

    /** Nothing else frees the objects of earlier calls. Keep those that the next call uses. */
    private static void releaseLocalRefs(VM vm, List<Long> arguments) {
        List<DvmObject<?>> used = new ArrayList<>();
        for (long argument : arguments) {
            DvmObject<?> object = vm.getObject((int) argument);
            if (object != null) {
                used.add(object);
            }
        }
        try {
            Method release = BaseVM.class.getDeclaredMethod("deleteLocalRefs");
            release.setAccessible(true);
            release.invoke(vm);
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(e);
        }
        used.forEach(vm::addLocalObject); // same handle as before: it is the object's hash code
    }

    private static String describeJniObject(VM vm, long value) {
        DvmObject<?> object = (int) value == 0 ? null : vm.getObject((int) value);
        if (object == null) {
            return null;
        }
        Object content = object.getValue();
        return "jobject " + object.getObjectType() + ": " + (content instanceof byte[] ? Hex.encodeHexString((byte[]) content) : content);
    }

    private static final int MAX_LISTED_NATIVES = 500;

    /** unidbg keeps what RegisterNatives bound, but offers no way to list it. */
    private static String listJniNatives(AndroidEmulator emulator, VM vm, String filter) {
        String wanted = filter == null ? "" : filter.replace('.', '/').toLowerCase(Locale.ROOT);
        TreeMap<Long, List<String>> found = new TreeMap<>(Long::compareUnsigned);
        int registered = 0, matching = 0;
        try {
            Field classMap = BaseVM.class.getDeclaredField("classMap");
            Field nativesMap = DvmClass.class.getDeclaredField("nativesMap");
            classMap.setAccessible(true);
            nativesMap.setAccessible(true);
            for (Object dvmClass : ((Map<?, ?>) classMap.get(vm)).values()) {
                for (Map.Entry<?, ?> method : ((Map<?, ?>) nativesMap.get(dvmClass)).entrySet()) {
                    registered++;
                    String name = ((DvmClass) dvmClass).getClassName() + "." + method.getKey();
                    if (name.replace('.', '/').toLowerCase(Locale.ROOT).contains(wanted)) {
                        matching++;
                        found.computeIfAbsent(((UnidbgPointer) method.getValue()).peer, key -> new ArrayList<>()).add(name);
                    }
                }
            }
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(e);
        }
        if (matching == 0) {
            return (registered == 0 ? "No native methods registered." : "None of the " + registered + " registered native methods matches.") +
                    " Methods bound by name instead are exports: list_exports with filter Java_\n";
        }
        StringBuilder sb = new StringBuilder(matching + " registered native method(s):\n");
        int listed = 0;
        for (Map.Entry<Long, List<String>> entry : found.entrySet()) {
            Module module = emulator.getMemory().findModuleByAddress(entry.getKey());
            String location = module == null ? "" : "  " + module.name + "+0x" + Long.toHexString(entry.getKey() - module.base);
            Collections.sort(entry.getValue());
            for (String name : entry.getValue()) {
                if (listed++ < MAX_LISTED_NATIVES) {
                    sb.append("0x").append(Long.toHexString(entry.getKey())).append(location).append("  ").append(name).append('\n');
                }
            }
        }
        if (listed > MAX_LISTED_NATIVES) {
            sb.append(listed - MAX_LISTED_NATIVES).append(" more. Use filter.\n");
        }
        return sb.toString();
    }

    /**
     * At an undefined instruction or a brk, unidbg waits for debugger commands. While a library is loading, it would get the server's,
     * or without any, run into the same instruction forever. Stop the function that got there instead.
     */
    private static final class NoCommands extends InputStream {
        final Emulator<?> emulator;
        boolean asked;

        NoCommands(Emulator<?> emulator) {
            this.emulator = emulator;
        }

        @Override
        public int read() {
            asked = true;
            emulator.getBackend().emu_stop();
            return -1;
        }
    }

    /** An emulator with the library in it. */
    private static final class Target {
        final File library;
        final AndroidEmulator emulator;
        final VM vm;
        final String description;
        /** Empty, or a line about what went wrong. */
        final String warning;

        /** @param created is told about the emulator before any code of the library runs */
        Target(File library, Consumer<Emulator<?>> created) throws IOException {
            this.library = library;
            boolean is64Bit = library == null || is64Bit(library);
            emulator = boot(is64Bit);
            created.accept(emulator);
            vm = emulator.createDalvikVM();
            vm.setJni(new AbstractJni() {});
            if (library == null) {
                description = "empty emulator, no library";
                warning = "";
                return;
            }
            InputStream commands = System.in;
            NoCommands noCommands = new NoCommands(emulator);
            System.setIn(noCommands);
            DalvikModule dm;
            String problem = "";
            try {
                dm = vm.loadLibrary(library, false);
                try {
                    dm.callJNI_OnLoad(emulator);
                } catch (RuntimeException e) { // usually a Java method that AbstractJni does not implement
                    problem = "WARNING: JNI_OnLoad failed (" + e.getMessage() + "), so functions it registers or prepares may not work.\n";
                }
            } finally {
                System.setIn(commands);
            }
            if (noCommands.asked) {
                problem = "WARNING: loading was cut short, because the library ran an undefined instruction or a breakpoint of its own. The server log shows where. " +
                        "Functions it registers or prepares may not work.\n";
            }
            warning = problem;
            description = "loaded " + library + " at 0x" + Long.toHexString(dm.getModule().base)
                    + " (size 0x" + Long.toHexString(dm.getModule().size) + ")";
        }

        void log() {
            if (!warning.isEmpty()) {
                System.err.println("[McpServer] " + warning.trim());
            }
            (library == null ? System.err : System.out).println("[McpServer] " + description);
        }

        /**
         * unidbg's debugger only reports breakpoints to its own mcpServer field, which is normally set by the console "mcp"
         * command. That command silently moves to another port when the requested one is busy, so set the field directly instead.
         */
        void reportTo(com.github.unidbg.mcp.McpServer server) {
            try {
                Field field = AbstractARMDebugger.class.getDeclaredField("mcpServer");
                field.setAccessible(true);
                field.set(emulator.attach(), server);
            } catch (ReflectiveOperationException e) {
                throw new IllegalStateException(e);
            }
        }
    }

    /** Replaced by reset_emulator and load_library, on the main thread. */
    private static Target current;

    private static void describeArguments(com.github.unidbg.mcp.McpServer server) {
        server.setCallExtension(
                "- JNIEnv*: \"env\". For Java_* and RegisterNatives functions: [\"env\", \"jclass:com/example/Foo\", ...]\n" +
                "- jclass: \"jclass:com/example/Foo\", jstring: \"js:text\", jbyteArray: \"jb:48656c6c6f\"\n" + current.warning,
                numbers -> releaseLocalRefs(current.vm, numbers), arg -> jniArgument(current.vm, arg), value -> describeJniObject(current.vm, value));
    }

    private static com.github.unidbg.mcp.McpServer.Target replace(com.github.unidbg.mcp.McpServer server, String path, Consumer<Emulator<?>> created) throws IOException {
        File library = path == null ? current.library : new File(path);
        if (path != null && !library.isAbsolute()) {
            throw new IOException("path must be absolute, not " + path);
        }
        if (library != null && !library.isFile()) {
            throw new IOException("no such file: " + library);
        }
        Target next = new Target(library, created);
        String text = next.description + '\n' + next.warning +
                "This is a new emulator: breakpoints, patches, allocations and Java objects are gone, and addresses may differ.\n" +
                (path == null ? "" : "A restart of the server loads the library it was started with again.\n");
        return new com.github.unidbg.mcp.McpServer.Target(text, () -> {
            next.reportTo(server);
            current.reportTo(null); // closing its emulator would stop the server
            current = next;
            next.log();
        });
    }

    public static void main(String[] args) throws Exception {
        // --- Resolve configuration ---
        // Priority: CLI arg[0] > UNIDBG_LIB env var
        // Everything up to the server start depends only on the configuration, so a failure would repeat
        // on every restart. Exit code 2 tells systemd not to retry.
        String libPath = args.length > 0 ? args[0] : System.getenv("UNIDBG_LIB");
        int port = 0;
        try {
            // Priority: CLI arg[1] > UNIDBG_PORT env var > default 9239
            port = Integer.parseInt(args.length > 1 ? args[1] : System.getenv().getOrDefault("UNIDBG_PORT", "9239"));
            if (port < 1 || port > 65535) {
                throw new IllegalArgumentException("port must be between 1 and 65535, not " + port);
            }
            current = new Target(libPath == null || libPath.isEmpty() ? null : new File(libPath), emulator -> {});
            current.log();
        } catch (Throwable t) {
            System.err.println("[McpServer] cannot start with this configuration: " + t);
            t.printStackTrace();
            System.exit(2);
        }

        // --- Start MCP server ---
        com.github.unidbg.mcp.McpServer server =
                new com.github.unidbg.mcp.McpServer(current.emulator, port);
        describeArguments(server);
        server.addHostTool("list_jni_natives", "List the native methods the library bound with RegisterNatives: address, offset, Java class, method and signature. " +
                        "Call one with call_function: [\"env\", \"jclass:the/Class\", ...].",
                Map.of("filter", "Optional. Part of the class, method or signature, ignoring case"),
                toolArgs -> listJniNatives(current.emulator, current.vm, toolArgs.getString("filter")));
        server.setTargetLoader((path, created) -> replace(server, path, created));
        current.reportTo(server);

        server.start();

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            System.out.println("[McpServer] shutting down...");
            try { server.stop(); } catch (Throwable ignored) {}
        }));

        System.out.println("[McpServer] listening on http://localhost:" + port + "/mcp");
        System.out.println("[McpServer] press Ctrl+C to stop");

        // --- Service tool calls forever from the debugger's command loop ---
        while (true) {
            try {
                current.emulator.attach().run(ignored -> null);
            } catch (com.github.unidbg.mcp.McpServer.TargetSwitched e) {
                describeArguments(server); // for clients that connect from now on
            } catch (Throwable t) {
                System.err.println("[McpServer] debugger loop error: " + t);
                Thread.sleep(50);
            }
        }
    }
}
