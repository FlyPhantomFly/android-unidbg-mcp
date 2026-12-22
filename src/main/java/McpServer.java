import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.arm.AbstractARMDebugger;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.debugger.Debugger;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.android.dvm.BaseVM;
import com.github.unidbg.linux.android.dvm.DalvikModule;
import com.github.unidbg.linux.android.dvm.VM;

import java.io.File;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;
import com.github.unidbg.linux.android.dvm.AbstractJni;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.StringObject;
import com.github.unidbg.linux.android.dvm.array.ByteArray;
import com.github.unidbg.pointer.UnidbgPointer;
import org.apache.commons.codec.DecoderException;
import org.apache.commons.codec.binary.Hex;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;

public class McpServer {

    private static boolean is64Bit(File library) throws IOException {
        try (InputStream in = new FileInputStream(library)) {
            byte[] ident = new byte[5];
            if (in.read(ident) != ident.length || ident[0] != 0x7f || ident[1] != 'E' || ident[2] != 'L' || ident[3] != 'F') {
                throw new IOException("not an ELF file: " + library);
            }
            return ident[4] == 2; // EI_CLASS: 1 = 32-bit, 2 = 64-bit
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

    public static void main(String[] args) throws Exception {
        // --- Resolve configuration ---
        // Priority: CLI arg[0] > UNIDBG_LIB env var
        // Everything up to the server start depends only on the configuration, so a failure would repeat
        // on every restart. Exit code 2 tells systemd not to retry.
        String libPath = args.length > 0 ? args[0] : System.getenv("UNIDBG_LIB");
        int port = 0;
        AndroidEmulator emulator = null;
        VM vm = null;
        String warning = "";
        try {
            // Priority: CLI arg[1] > UNIDBG_PORT env var > default 9239
            port = Integer.parseInt(args.length > 1 ? args[1] : System.getenv().getOrDefault("UNIDBG_PORT", "9239"));
            if (port < 1 || port > 65535) {
                throw new IllegalArgumentException("port must be between 1 and 65535, not " + port);
            }
            File library = libPath == null || libPath.isEmpty() ? null : new File(libPath);
            emulator = boot(library == null || is64Bit(library));
            vm = emulator.createDalvikVM();
            vm.setJni(new AbstractJni() {});
            if (library != null) {
                DalvikModule dm = vm.loadLibrary(library, false);
                try {
                    dm.callJNI_OnLoad(emulator);
                } catch (RuntimeException e) { // usually a Java method that AbstractJni does not implement
                    warning = "WARNING: JNI_OnLoad failed (" + e.getMessage() + "), so functions it registers or prepares may not work.\n";
                    System.err.println("[McpServer] " + warning.trim());
                }
                System.out.println("[McpServer] loaded " + libPath
                        + " at 0x" + Long.toHexString(dm.getModule().base)
                        + " (size 0x" + Long.toHexString(dm.getModule().size) + ")");
            } else {
                System.err.println("[McpServer] no library path provided — starting with empty emulator");
            }
        } catch (Throwable t) {
            System.err.println("[McpServer] cannot start with this configuration: " + t);
            t.printStackTrace();
            System.exit(2);
        }

        // --- Start MCP server ---
        com.github.unidbg.mcp.McpServer server =
                new com.github.unidbg.mcp.McpServer(emulator, port);

        VM jvm = vm;
        String jniWarning = warning;
        server.setCallExtension(
                "- JNIEnv*: \"env\". For Java_* and RegisterNatives functions: [\"env\", \"jclass:com/example/Foo\", ...]\n" +
                "- jclass: \"jclass:com/example/Foo\", jstring: \"js:text\", jbyteArray: \"jb:48656c6c6f\"\n" + jniWarning,
                numbers -> releaseLocalRefs(jvm, numbers), arg -> jniArgument(jvm, arg), value -> describeJniObject(jvm, value));

        // unidbg's debugger only reports breakpoints to its own mcpServer field, which is normally
        // set by the console "mcp" command. That command silently moves to another port when the
        // requested one is busy, so set the field directly instead.
        Debugger debugger = emulator.attach();
        Field field = AbstractARMDebugger.class.getDeclaredField("mcpServer");
        field.setAccessible(true);
        field.set(debugger, server);

        server.start();

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            System.out.println("[McpServer] shutting down...");
            try { server.stop(); } catch (Throwable ignored) {}
        }));

        System.out.println("[McpServer] listening on http://localhost:" + port + "/sse");
        System.out.println("[McpServer] press Ctrl+C to stop");

        // --- Service tool calls forever from the debugger's command loop ---
        while (true) {
            try {
                debugger.run(ignored -> null);
            } catch (Throwable t) {
                System.err.println("[McpServer] debugger loop error: " + t);
                Thread.sleep(50);
            }
        }
    }
}
