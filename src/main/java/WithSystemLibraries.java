import com.github.unidbg.Emulator;
import com.github.unidbg.LibraryResolver;
import com.github.unidbg.spi.LibraryFile;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * A library whose libc.so, libm.so and libdl.so always come from the chosen Android version, as on a device, where a process
 * has only one of each. unidbg looks beside the library first. In a directory copied from a phone that finds the libc.so of
 * another Android version, which starts but was not set up: malloc, for one, waits for a lock forever.
 * Other libraries, such as libcrypto.so or libc++_shared.so, still come from beside the library.
 */
final class WithSystemLibraries implements LibraryFile {

    private static final Set<String> SYSTEM = new HashSet<>(Arrays.asList("libc.so", "libm.so", "libdl.so", "ld-android.so"));

    private final LibraryFile file;
    private final LibraryResolver system;
    /** Names of files that were there but not used. */
    private final Set<String> unused;

    WithSystemLibraries(LibraryFile file, LibraryResolver system, Set<String> unused) {
        this.file = file;
        this.system = system;
        this.unused = unused;
    }

    @Override
    public LibraryFile resolveLibrary(Emulator<?> emulator, String soName) throws IOException {
        LibraryFile beside = file.resolveLibrary(emulator, soName);
        if (SYSTEM.contains(soName)) {
            LibraryFile own = system.resolveLibrary(emulator, soName);
            if (own != null) {
                if (beside != null) {
                    unused.add(soName);
                }
                return own;
            }
        }
        return beside == null ? null : new WithSystemLibraries(beside, system, unused);
    }

    @Override
    public String getName() {
        return file.getName();
    }

    @Override
    public String getMapRegionName() {
        return file.getMapRegionName();
    }

    @Override
    public ByteBuffer mapBuffer() throws IOException {
        return file.mapBuffer();
    }

    @Override
    public String getPath() {
        return file.getPath();
    }

    @Override
    public long getFileSize() {
        return file.getFileSize();
    }
}
