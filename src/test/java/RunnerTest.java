import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The checks of the runner that need no emulator. */
class RunnerTest {

    /** An ELF header with one program header right after it: PT_LOAD of [offset, offset + size). */
    private static ByteBuffer elf(boolean is64Bit, int machine, long offset, long size, int length) {
        ByteBuffer b = ByteBuffer.allocate(length).order(ByteOrder.LITTLE_ENDIAN);
        b.put(new byte[]{0x7f, 'E', 'L', 'F', (byte) (is64Bit ? 2 : 1), 1, 1});
        b.putShort(18, (short) machine);
        if (is64Bit) {
            b.putLong(32, 64).putShort(54, (short) 56).putShort(56, (short) 1);
            if (length >= 64 + 56) {
                b.putInt(64, 1).putLong(64 + 8, offset).putLong(64 + 32, size);
            }
        } else {
            b.putInt(28, 64).putShort(42, (short) 32).putShort(44, (short) 1);
            if (length >= 64 + 32) {
                b.putInt(64, 1).putInt(64 + 4, (int) offset).putInt(64 + 16, (int) size);
            }
        }
        return b;
    }

    private static String refusal(ByteBuffer elf) {
        return assertThrows(IOException.class, () -> McpServer.is64Bit(elf, "x")).getMessage();
    }

    @Test
    void elfChecks() throws IOException {
        assertTrue(McpServer.is64Bit(elf(true, 183, 0, 120, 120), "x"));
        assertFalse(McpServer.is64Bit(elf(false, 40, 0, 96, 96), "x"));
        assertTrue(refusal(ByteBuffer.wrap("not an elf file at all, but long enough to have a header....................".getBytes())).startsWith("not an ELF"));
        assertTrue(refusal(ByteBuffer.wrap(new byte[]{0x7f, 'E', 'L', 'F', 2, 1})).startsWith("the file is cut off"));
        assertTrue(refusal(elf(true, 62, 0, 120, 120)).startsWith("not an ARM library"), "x86-64");
        assertTrue(refusal(elf(false, 183, 0, 96, 96)).startsWith("not an ARM library"), "32-bit class with the 64-bit machine");
        assertTrue(refusal(elf(true, 183, 0, 4096, 120)).startsWith("the file is cut off"), "a segment beyond the end");
        assertTrue(refusal(elf(true, 183, 0, 120, 100)).startsWith("the file is cut off"), "the program headers beyond the end");
        assertTrue(refusal(elf(false, 40, -1L & 0xffffffffL, 16, 96)).startsWith("the file is cut off"), "an offset past 4 GiB");
    }

    @Test
    void elfCheckLeavesTheBufferAlone() throws IOException {
        ByteBuffer elf = elf(true, 183, 0, 120, 120);
        elf.position(7);
        McpServer.is64Bit(elf, "x");
        assertEquals(7, elf.position());
    }

    private static File apk(Path dir, String name, boolean manifest) throws IOException {
        File file = dir.resolve(name).toFile();
        try (ZipOutputStream zip = new ZipOutputStream(new FileOutputStream(file))) {
            zip.putNextEntry(new ZipEntry(manifest ? "AndroidManifest.xml" : "classes.dex"));
            zip.write(new byte[8]);
        }
        return file;
    }

    @Test
    void librarySpecs(@TempDir Path dir) throws IOException {
        File lib = Files.write(dir.resolve("libfoo.so"), new byte[8]).toFile();
        File apk = apk(dir, "app.apk", true);

        McpServer.Spec none = McpServer.Spec.of(null, null);
        assertNull(none.file);
        assertNull(none.name);
        assertEquals("no library", McpServer.Spec.of("", "").label());

        McpServer.Spec file = McpServer.Spec.of(lib.toString(), null);
        assertEquals(lib, file.file);
        assertNull(file.apk);
        assertEquals(lib.toString(), file.label());

        McpServer.Spec withApk = McpServer.Spec.of(lib.toString(), apk.toString());
        assertEquals(lib, withApk.file);
        assertEquals(apk, withApk.apk);

        for (String name : new String[]{"libfoo.so", "foo", "lib/arm64-v8a/libfoo.so"}) {
            McpServer.Spec inApk = McpServer.Spec.of(name, apk.toString());
            assertNull(inApk.file, name);
            assertEquals("foo", inApk.name, name);
            assertEquals("libfoo.so with " + apk, inApk.label());
        }
    }

    @Test
    void settings() {
        assertEquals(23, McpServer.parseSdk(null));
        assertEquals(23, McpServer.parseSdk(" "));
        assertEquals(23, McpServer.parseSdk(" 23 "));
        assertEquals(36, McpServer.parseSdk("36"));
        for (String bad : new String[]{"0", "24", "36x", "arm64"}) {
            assertThrows(IllegalArgumentException.class, () -> McpServer.parseSdk(bad), bad);
        }
        assertEquals(1, McpServer.parseTimeSliceMillis(null));
        assertEquals(1, McpServer.parseTimeSliceMillis(" "));
        assertEquals(0, McpServer.parseTimeSliceMillis("0"));
        assertEquals(5, McpServer.parseTimeSliceMillis(" 5 "));
        for (String bad : new String[]{"-1", "1.5", "abc", "99999999999999999999999999"}) {
            assertThrows(IllegalArgumentException.class, () -> McpServer.parseTimeSliceMillis(bad), bad);
        }
    }

    @Test
    void librarySpecRefusals(@TempDir Path dir) throws IOException {
        File lib = Files.write(dir.resolve("libfoo.so"), new byte[8]).toFile();
        File apk = apk(dir, "app.apk", true);
        File notApk = apk(dir, "app.jar", false);
        File notZip = lib;
        String[][] refused = {
                {"libfoo.so", null, "path must be absolute"},
                {dir.resolve("missing.so").toString(), null, "no such file"},
                {"libfoo.so", "relative.apk", "apk must be an absolute path"},
                {"libfoo.so", dir.resolve("missing.apk").toString(), "no such file"},
                {"libfoo.so", notApk.toString(), "no AndroidManifest.xml"},
                {"libfoo.so", notZip.toString(), "no zip file"},
                {null, apk.toString(), "name the library"},
                {"lib.so", apk.toString(), "give the library as"},
                {"foo.so", apk.toString(), "give the library as"},
                {dir.resolve("missing.so").toString(), apk.toString(), "no such file"},
        };
        for (String[] r : refused) {
            String message = assertThrows(IOException.class, () -> McpServer.Spec.of(r[0], r[1]), r[0] + " " + r[1]).getMessage();
            assertTrue(message.contains(r[2]), message);
        }
    }
}
