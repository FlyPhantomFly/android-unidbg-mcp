import com.github.unidbg.Module;
import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.arm.AbstractARMDebugger;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.android.ElfLibraryFile;
import com.github.unidbg.linux.android.dvm.BaseVM;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.linux.android.dvm.apk.ApkFactory;

import java.io.File;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import com.alibaba.fastjson.JSONObject;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Consumer;
import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.StringObject;
import com.github.unidbg.linux.android.dvm.array.ByteArray;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.spi.LibraryFile;
import org.apache.commons.codec.DecoderException;
import org.apache.commons.io.IOUtils;
import org.apache.commons.codec.binary.Hex;
import java.io.IOException;
import java.io.InputStream;
import java.nio.channels.FileChannel;
import java.nio.file.StandardOpenOption;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.concurrent.TimeUnit;

public class McpServer {

    /** Checks the file, because unidbg loads one that is cut off or made for another processor without an error. */
    private static boolean is64Bit(File library) throws IOException {
        try (FileChannel channel = FileChannel.open(library.toPath(), StandardOpenOption.READ)) {
            return is64Bit(channel.map(FileChannel.MapMode.READ_ONLY, 0, channel.size()), library.toString());
        }
    }

    /** The same check for a library that is not a file of its own, such as one inside an APK. */
    static boolean is64Bit(ByteBuffer elf, String name) throws IOException {
        ByteBuffer file = elf.duplicate().order(ByteOrder.LITTLE_ENDIAN);
        long length = file.limit();
        if (length < 5 || file.get(0) != 0x7f || file.get(1) != 'E' || file.get(2) != 'L' || file.get(3) != 'F') {
            throw new IOException("not an ELF file: " + name);
        }
        boolean is64Bit = file.get(4) == 2; // EI_CLASS: 1 = 32-bit, 2 = 64-bit
        if (length < 64) {
            throw new IOException("the file is cut off: " + name);
        }
        int machine = file.getShort(18);
        if (machine != (is64Bit ? 183 : 40)) { // EM_AARCH64, EM_ARM
            throw new IOException("not an ARM library: " + name);
        }
        long table = is64Bit ? file.getLong(32) : file.getInt(28) & 0xffffffffL;
        int entrySize = file.getShort(is64Bit ? 54 : 42) & 0xffff, entries = file.getShort(is64Bit ? 56 : 44) & 0xffff;
        int entryLength = is64Bit ? 56 : 32;
        for (int k = 0; k < entries; k++) {
            long at = table + (long) k * entrySize;
            if (at < 0 || at + entryLength > length) {
                throw new IOException("the file is cut off: " + name);
            }
            int base = (int) at;
            long offset = is64Bit ? file.getLong(base + 8) : file.getInt(base + 4) & 0xffffffffL;
            long size = is64Bit ? file.getLong(base + 32) : file.getInt(base + 16) & 0xffffffffL;
            if (file.getInt(base) == 1 && (offset < 0 || size < 0 || offset + size > length)) { // PT_LOAD
                throw new IOException("the file is cut off: " + name);
            }
        }
        return is64Bit;
    }

    /** @param processName the package name, as /proc/self/cmdline gives it on a device; null for unidbg's default */
    private static AndroidEmulator boot(boolean is64Bit, String processName) {
        // UNIDBG_BACKEND: unicorn2 (default; breakpoints, stepping, tracing) or dynarmic (calls and breakpoints)
        String backendName = System.getenv().getOrDefault("UNIDBG_BACKEND", "unicorn2");
        BackendFactory backend;
        switch (backendName) {
            case "unicorn2": backend = new Unicorn2Factory(false); break;
            case "dynarmic": backend = new DynarmicFactory(false); break;
            default: throw new IllegalArgumentException("UNIDBG_BACKEND must be unicorn2 or dynarmic, not " + backendName);
        }
        int sdk = parseSdk(System.getenv("UNIDBG_SDK"));
        if (sdk != 23 && !is64Bit) {
            throw new IllegalArgumentException("UNIDBG_SDK=" + sdk + " needs a 64-bit library: the system libraries of SDK " + sdk + " are for 64-bit code only");
        }
        AndroidEmulatorBuilder builder = is64Bit ? AndroidEmulatorBuilder.for64Bit() : AndroidEmulatorBuilder.for32Bit();
        if (processName != null) {
            builder.setProcessName(processName);
        }
        AndroidEmulator emulator = builder.addBackendFactory(backend).build();
        emulator.getMemory().setLibraryResolver(new AndroidResolver(sdk));
        emulator.getThreadDispatcher().setTimeSlice(parseTimeSliceMillis(System.getenv("UNIDBG_TIME_SLICE_MS")), TimeUnit.MILLISECONDS);
        return emulator;
    }

    /** @return 23 unless UNIDBG_SDK selects 36 */
    static int parseSdk(String value) {
        if (value == null || value.trim().isEmpty()) {
            return 23;
        }
        switch (value.trim()) {
            case "23": return 23;
            case "36": return 36;
            default: throw new IllegalArgumentException("UNIDBG_SDK must be 23 or 36, not " + value);
        }
    }

    /** @return the time slice of a thread in milliseconds, 1 unless UNIDBG_TIME_SLICE_MS overrides it, 0 to disable */
    static long parseTimeSliceMillis(String value) {
        if (value == null || value.trim().isEmpty()) {
            return 1;
        }
        try {
            long millis = Long.parseLong(value.trim());
            if (millis < 0) {
                throw new NumberFormatException();
            }
            return millis;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("UNIDBG_TIME_SLICE_MS must be a non-negative whole number of milliseconds, not " + value);
        }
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

    /**
     * Nothing else frees the objects of earlier calls: unidbg ends the local references of the main thread when its own
     * outermost JNI call returns (LocalRefs.call), which call_function does not go through. Do the same before each call,
     * and keep the objects that the next call uses.
     */
    private static void releaseLocalRefs(VM vm, List<Long> arguments) {
        List<DvmObject<?>> used = new ArrayList<>();
        for (long argument : arguments) {
            DvmObject<?> object = (int) argument == 0 ? null : vm.getObject((int) argument);
            if (object != null) {
                used.add(object);
            }
        }
        try {
            Field refsField = BaseVM.class.getDeclaredField("localRefs");
            refsField.setAccessible(true);
            Object refs = refsField.get(vm);
            Field threadField = refs.getClass().getDeclaredField("mainThread");
            threadField.setAccessible(true);
            Object thread = threadField.get(refs);
            Method end = refs.getClass().getDeclaredMethod("end", thread.getClass(), int.class);
            end.setAccessible(true);
            end.invoke(refs, thread, 0);
            Method firstFrames = thread.getClass().getDeclaredMethod("pushFirstFrames");
            firstFrames.setAccessible(true);
            firstFrames.invoke(thread);
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(e);
        }
        used.forEach(vm::addLocalObject); // same reference as before: its entry number belongs to the object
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

    /**
     * What to load: a library file, or the name of a library inside an APK. With an APK, unidbg answers package name,
     * version and signatures from it, serves its assets and finds the app's other libraries in it.
     */
    static final class Spec {
        final File file; // null: none, or a library of the APK
        final String name; // a library of the APK, without lib and .so
        final File apk;

        Spec(File file, String name, File apk) {
            this.file = file;
            this.name = name;
            this.apk = apk;
        }

        /**
         * @param library an absolute path, or with an APK also a name such as libfoo.so or foo; null or empty for none
         */
        static Spec of(String library, String apk) throws IOException {
            File apkFile = null;
            if (apk != null && !apk.isEmpty()) {
                apkFile = new File(apk);
                if (!apkFile.isAbsolute()) {
                    throw new IOException("apk must be an absolute path, not " + apk);
                }
                if (!apkFile.isFile()) {
                    throw new IOException("no such file: " + apkFile);
                }
                try (ZipFile zip = new ZipFile(apkFile)) {
                    if (zip.getEntry("AndroidManifest.xml") == null) {
                        throw new IOException("not an APK, as it has no AndroidManifest.xml: " + apkFile);
                    }
                } catch (java.util.zip.ZipException e) {
                    throw new IOException("not an APK, as it is no zip file: " + apkFile);
                }
            }
            if (library == null || library.isEmpty()) {
                if (apkFile != null) {
                    throw new IOException("with an APK, name the library to load from it, such as libfoo.so");
                }
                return new Spec(null, null, null);
            }
            File file = new File(library);
            if (file.isAbsolute() || apkFile == null) {
                if (!file.isAbsolute()) {
                    throw new IOException("path must be absolute, not " + library + " (a library inside an APK needs apk as well)");
                }
                if (!file.isFile()) {
                    throw new IOException("no such file: " + file);
                }
                return new Spec(file, null, apkFile);
            }
            String name = library.substring(library.lastIndexOf('/') + 1);
            if (name.startsWith("lib") && name.endsWith(".so")) {
                name = name.substring(3, name.length() - 3);
            }
            if (name.isEmpty() || name.endsWith(".so")) {
                throw new IOException("give the library as libfoo.so or foo, not " + library);
            }
            return new Spec(null, name, apkFile);
        }

        String label() {
            String library = file != null ? file.toString() : name != null ? "lib" + name + ".so" : "no library";
            return apk == null ? library : library + " with " + apk;
        }
    }

    private static final String[] ABIS = {"arm64-v8a", "armeabi-v7a"};

    /**
     * Whether the library of an APK is 64-bit, from the APK or its split for the ABI, as unidbg looks there first. Its
     * other splits are left to unidbg: there the library is tried as 64-bit, then as 32-bit.
     * @return null when neither the APK nor the split for the ABI has the library
     */
    private static Boolean apkLibraryIs64Bit(File apk, String name) throws IOException {
        String soName = "lib" + name + ".so";
        for (String abi : ABIS) {
            File split = new File(apk.getParentFile(), "config." + abi.replace('-', '_') + ".apk");
            for (File file : new File[]{apk, split}) {
                if (!file.canRead()) {
                    continue;
                }
                try (ZipFile zip = new ZipFile(file)) {
                    ZipEntry entry = zip.getEntry("lib/" + abi + "/" + soName);
                    if (entry == null) {
                        continue;
                    }
                    byte[] bytes;
                    try (InputStream in = zip.getInputStream(entry)) {
                        bytes = IOUtils.toByteArray(in);
                    }
                    boolean is64Bit = is64Bit(ByteBuffer.wrap(bytes), file + "!lib/" + abi + "/" + soName);
                    if (is64Bit != abi.equals(ABIS[0])) {
                        throw new IOException("lib/" + abi + "/" + soName + " in " + file + " is a library for the other ABI");
                    }
                    return is64Bit;
                }
            }
        }
        return null;
    }

    /** An emulator with the library in it. */
    private static final class Target {
        final Spec spec;
        final AndroidEmulator emulator;
        final VM vm;
        final String description;
        /** Empty, or a line about what went wrong. */
        final String warning;

        /** @param created is told about the emulator before any code of the library runs */
        Target(Spec spec, Consumer<Emulator<?>> created) throws IOException {
            this.spec = spec;
            Boolean is64Bit;
            if (spec.file != null) {
                is64Bit = is64Bit(spec.file);
            } else if (spec.name != null) {
                is64Bit = apkLibraryIs64Bit(spec.apk, spec.name);
            } else {
                is64Bit = true;
            }
            String packageName = null;
            if (spec.apk != null) {
                try {
                    packageName = ApkFactory.createApk(spec.apk).getPackageName();
                } catch (RuntimeException e) {
                    throw new IOException("unidbg cannot read the APK " + spec.apk + ": " + e, e);
                }
            }
            AndroidEmulator emulator = null;
            VM vm = null;
            for (boolean bits : is64Bit != null ? new boolean[]{is64Bit} : new boolean[]{true, false}) {
                emulator = boot(bits, packageName);
                try {
                    vm = spec.apk == null ? emulator.createDalvikVM() : emulator.createDalvikVM(spec.apk);
                } catch (RuntimeException e) {
                    emulator.close();
                    throw new IOException("unidbg cannot read the APK " + spec.apk + ": " + e, e);
                }
                if (is64Bit != null || vm.findLibrary("lib" + spec.name + ".so") != null) {
                    break;
                }
                emulator.close();
                emulator = null;
            }
            if (emulator == null) {
                throw new IOException("lib" + spec.name + ".so is in neither lib/arm64-v8a nor lib/armeabi-v7a of " + spec.apk + " or its splits");
            }
            this.emulator = emulator;
            this.vm = vm;
            created.accept(emulator);
            vm.setJni(answers.jni());
            if (spec.file == null && spec.name == null) {
                description = "empty emulator, no library";
                warning = "";
                return;
            }
            InputStream commands = System.in;
            NoCommands noCommands = new NoCommands(emulator);
            System.setIn(noCommands);
            Module module;
            int sdk = parseSdk(System.getenv("UNIDBG_SDK"));
            Set<String> unused = new TreeSet<>();
            String problem = "";
            try {
                LibraryFile target = spec.file != null ? new ElfLibraryFile(spec.file, emulator.is64Bit()) : vm.findLibrary("lib" + spec.name + ".so");
                module = emulator.getMemory().load(target, false); // libc, libm and libdl come from the resolver (upstream #807)
                if (spec.file != null) { // report system libraries beside the library that were not used
                    File directory = spec.file.getAbsoluteFile().getParentFile();
                    for (String name : new String[]{"libc.so", "libm.so", "libdl.so"}) {
                        if (!name.equals(spec.file.getName()) && new File(directory, name).isFile()) {
                            unused.add(name);
                        }
                    }
                }
                try {
                    vm.callJNI_OnLoad(emulator, module);
                } catch (RuntimeException e) { // usually a Java method that AbstractJni does not implement
                    Throwable cause = e.getCause() != null ? e.getCause() : e;
                    String hint = answers.hint(String.valueOf(cause.getMessage()));
                    problem = "WARNING: JNI_OnLoad failed (" + e.getMessage() + "), so functions it registers or prepares may not work." +
                            (hint == null ? "" : " " + hint + " Then reset_emulator runs JNI_OnLoad again.") + '\n';
                }
            } catch (RuntimeException e) { // the caller closes the emulator
                throw new IOException("loading " + spec.label() + " failed: " + e, e);
            } finally {
                System.setIn(commands);
            }
            if (noCommands.asked) {
                problem = "WARNING: loading was cut short, because the library ran an undefined instruction or a breakpoint of its own. The server log shows where. " +
                        "Functions it registers or prepares may not work.\n";
            }
            String apk = "";
            if (spec.apk != null) {
                String version;
                try {
                    version = vm.getVersionName() == null ? "" : ", version " + vm.getVersionName();
                } catch (RuntimeException e) { // its parser fails on resource tables made to break such tools
                    version = "";
                    problem += "WARNING: unidbg cannot read the version from the manifest of the APK (" + e.getMessage() + "), " +
                            "so a JNI call that asks for it, such as PackageManager.getPackageInfo, will fail. set_java_answer can supply it.\n";
                }
                apk = " from APK " + spec.apk + " (package " + vm.getPackageName() + version + ")";
            }
            if (spec.file != null && spec.file.getName().equals("libc.so")) {
                problem += "NOTE: this libc.so runs in place of that of SDK " + sdk + ". If it is of another Android version, functions such as malloc can fail or wait forever.\n";
            }
            if (!unused.isEmpty()) {
                problem += "NOTE: " + String.join(", ", unused) + (spec.apk == null ? " beside the library" : " in the APK") + " not used: they are always those of the chosen Android version, now SDK " + sdk +
                        (sdk == 23 && emulator.is64Bit() ? ". If the library comes from a newer Android, UNIDBG_SDK=36 may suit it better" : "") + ".\n";
            }
            warning = problem;
            description = "loaded " + (spec.file != null ? spec.file.toString() : module.name) + apk + " at 0x" + Long.toHexString(module.base)
                    + " (size 0x" + Long.toHexString(module.size) + ")";
        }

        void log() {
            if (!warning.isEmpty()) {
                System.err.println("[McpServer] " + warning.trim());
            }
            (spec.file == null && spec.name == null ? System.err : System.out).println("[McpServer] " + description);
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

    /** The answers to Java calls, for every emulator. */
    private static final JavaAnswers answers = new JavaAnswers();

    private static void describeArguments(com.github.unidbg.mcp.McpServer server) {
        server.setCallExtension(
                "- JNIEnv*: \"env\". For Java_* and RegisterNatives functions: [\"env\", \"jclass:com/example/Foo\", ...]\n" +
                "- jclass: \"jclass:com/example/Foo\", jstring: \"js:text\", jbyteArray: \"jb:48656c6c6f\"\n" + current.warning,
                numbers -> releaseLocalRefs(current.vm, numbers), arg -> jniArgument(current.vm, arg), value -> describeJniObject(current.vm, value));
    }

    private static com.github.unidbg.mcp.McpServer.Target replace(com.github.unidbg.mcp.McpServer server, String path, String apk, Consumer<Emulator<?>> created) throws IOException {
        Spec spec = path == null ? current.spec : Spec.of(path, apk);
        Target next = new Target(spec, created);
        String text = next.description + '\n' + next.warning +
                "This is a new emulator: breakpoints, patches, allocations and Java objects are gone, and addresses may differ. Answers set with set_java_answer stay.\n" +
                (path == null ? "" : "A restart of the server loads the library it was started with again.\n");
        return new com.github.unidbg.mcp.McpServer.Target(text, () -> {
            next.reportTo(server);
            current.reportTo(null); // closing its emulator would stop the server
            current = next;
            answers.keepMisses();
            next.log();
        });
    }

    private static String javaAnswerTool(JSONObject args, boolean set) {
        String signature = args.getString("signature"), firstArg = args.getString("first_arg");
        try {
            if (set) {
                return answers.set(signature, args.getString("value"), firstArg);
            }
            String removed = answers.remove(signature, firstArg);
            return removed != null ? removed : "No such answer" + (firstArg == null ? "" : " for that first argument") + ". list_java_calls shows them.\n";
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(e.getMessage() + ". " + JavaAnswers.typeHelp() + '.');
        }
    }

    /** Parameter names and descriptions, in this order. */
    private static Map<String, String> orderedParams(String... namesAndDescriptions) {
        Map<String, String> params = new LinkedHashMap<>();
        for (int i = 0; i < namesAndDescriptions.length; i += 2) {
            params.put(namesAndDescriptions[i], namesAndDescriptions[i + 1]);
        }
        return params;
    }

    public static void main(String[] args) throws Exception {
        // --- Resolve configuration ---
        // Priority: CLI arg[0] > UNIDBG_LIB env var
        // Everything up to the server start depends only on the configuration, so a failure would repeat
        // on every restart. Exit code 2 tells systemd not to retry.
        String libPath = args.length > 0 ? args[0] : System.getenv("UNIDBG_LIB");
        // UNIDBG_APK: the app's APK. UNIDBG_LIB can then also name a library inside it, such as libfoo.so
        String apkPath = System.getenv("UNIDBG_APK");
        int port = 0;
        try {
            // Priority: CLI arg[1] > UNIDBG_PORT env var > default 9239
            port = Integer.parseInt(args.length > 1 ? args[1] : System.getenv().getOrDefault("UNIDBG_PORT", "9239"));
            if (port < 1 || port > 65535) {
                throw new IllegalArgumentException("port must be between 1 and 65535, not " + port);
            }
            current = new Target(Spec.of(libPath, apkPath), emulator -> {});
            answers.keepMisses();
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
                Collections.singletonMap("filter", "Optional. Part of the class, method or signature, ignoring case"),
                toolArgs -> listJniNatives(current.emulator, current.vm, toolArgs.getString("filter")));
        server.addHostTool("set_java_answer", "Give the value that a Java method or field returns when the native code calls it through JNI and unidbg has none, " +
                        "which fails the call with the signature: the error and list_java_calls show it. Take the value from the device (Frida, adb), not a guess. " +
                        "Answers stay until removed, also after reset_emulator and load_library. " + JavaAnswers.typeHelp() + '.',
                orderedParams("signature", "As in the error: class->method(arguments)return, such as android/content/Context->getPackageName()Ljava/lang/String;, " +
                                "or class->field:type, such as com/example/Config->DEBUG:Z",
                        "value", "The value, by the type the signature returns: see the description",
                        "first_arg", "Optional. Answer only when the first argument is this: its text for a String, a decimal number, true or false, hex for a byte[], or null. " +
                                "Without it, the answer is for any call to the method that has no more specific one."),
                toolArgs -> javaAnswerTool(toolArgs, true));
        server.addHostTool("remove_java_answer", "Remove an answer set with set_java_answer.",
                orderedParams("signature", "The signature as it was set, or 'all' to remove every answer",
                        "first_arg", "Optional. The first_arg it was set with"),
                toolArgs -> javaAnswerTool(toolArgs, false));
        server.addHostTool("list_java_calls", "List the Java methods and fields that the native code called through JNI and that had no answer since this emulator started " +
                        "(each failed its call), with how often and the last first argument; and the answers set with set_java_answer, with how often each was used.",
                Collections.emptyMap(), toolArgs -> answers.list());
        server.setFailureHint(answers::hint);
        server.setTargetLoader((path, apk, created) -> replace(server, path, apk, created));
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
