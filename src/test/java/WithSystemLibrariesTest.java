import com.github.unidbg.Emulator;
import com.github.unidbg.LibraryResolver;
import com.github.unidbg.spi.LibraryFile;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class WithSystemLibrariesTest {

    /** A file in a directory with these others. The path says where it came from. */
    private static final class Stub implements LibraryFile {
        final String directory, name;
        final List<String> others;

        Stub(String directory, String name, String... others) {
            this.directory = directory;
            this.name = name;
            this.others = Arrays.asList(others);
        }

        @Override
        public LibraryFile resolveLibrary(Emulator<?> emulator, String soName) {
            return others.contains(soName) ? new Stub(directory, soName, others.toArray(new String[0])) : null;
        }

        @Override
        public String getName() {
            return name;
        }

        @Override
        public String getMapRegionName() {
            return getPath();
        }

        @Override
        public ByteBuffer mapBuffer() {
            return ByteBuffer.allocate(0);
        }

        @Override
        public String getPath() {
            return directory + '/' + name;
        }

        @Override
        public long getFileSize() {
            return 0;
        }
    }

    @Test
    void onlyLibcAndItsCompanionsComeFromTheSystem() throws IOException {
        LibraryResolver system = new LibraryResolver() {
            @Override
            public LibraryFile resolveLibrary(Emulator<?> emulator, String name) {
                return name.equals("ld-android.so") ? null : new Stub("system", name);
            }

            @Override
            public void onSetToLoader(Emulator<?> emulator) {
            }
        };
        Set<String> unused = new TreeSet<>();
        LibraryFile file = new WithSystemLibraries(new Stub("phone", "libssl.so", "libcrypto.so", "libc.so", "ld-android.so"), system, unused);
        assertEquals("phone/libssl.so", file.getPath());
        assertEquals("system/libm.so", file.resolveLibrary(null, "libm.so").getPath());
        assertEquals(Collections.emptySet(), unused);
        LibraryFile crypto = file.resolveLibrary(null, "libcrypto.so");
        assertEquals("phone/libcrypto.so", crypto.getPath());
        assertEquals("system/libc.so", crypto.resolveLibrary(null, "libc.so").getPath(), "also for a library that another needs");
        assertEquals(Collections.singleton("libc.so"), unused);
        assertEquals("phone/ld-android.so", file.resolveLibrary(null, "ld-android.so").getPath(), "the system has none");
        assertNull(file.resolveLibrary(null, "libz.so"), "the loader asks the system itself");
    }
}
