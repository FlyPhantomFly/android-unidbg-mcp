package com.github.unidbg.mcp;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.zip.CRC32;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Works on traces that the server recorded, of the functions in src/test/resources/traces/functions.c. */
class TraceAnalysisTest {

    @TempDir
    Path dir;

    private static final TraceSummary.Target NOTHING_KNOWN = target(0, null);

    /** Names no symbols, and has some memory. */
    private static TraceSummary.Target target(long at, byte[] data) {
        return new TraceSummary.Target() {
            @Override
            public String describe(long address) {
                return "0x" + Long.toHexString(address);
            }

            @Override
            public byte[] read(long address, int size) {
                return data != null && address == at ? data : null;
            }
        };
    }

    private static Path trace(String name) {
        try {
            return Paths.get(TraceAnalysisTest.class.getResource("/traces/" + name + ".txt").toURI());
        } catch (java.net.URISyntaxException e) {
            throw new IllegalStateException(e);
        }
    }

    private static TraceLog open(Path file) throws IOException {
        return new TraceLog(file, System.nanoTime() + 60_000_000_000L);
    }

    private static String summary(String name, TraceSummary.Target target) throws IOException {
        try (TraceLog log = open(trace(name))) {
            return TraceSummary.of(log, target);
        }
    }

    private static String compare(String a, String b) throws IOException {
        try (TraceLog x = open(trace(a)); TraceLog y = open(trace(b))) {
            return TraceCompare.of(x, y, NOTHING_KNOWN);
        }
    }

    private static String origin(Path file, String register, long line) throws IOException {
        try (TraceLog log = open(file)) {
            return TraceOrigin.of(log, NOTHING_KNOWN, register, 0, 0, line, false, 1000);
        }
    }

    private static void assertHas(String text, String... parts) {
        for (String part : parts) {
            assertTrue(text.contains(part), () -> "no \"" + part + "\" in:\n" + text);
        }
    }

    private static byte[] crcTable() {
        ByteBuffer table = ByteBuffer.allocate(1024).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < 256; i++) {
            int value = i;
            for (int bit = 0; bit < 8; bit++) {
                value = (value & 1) != 0 ? value >>> 1 ^ 0xedb88320 : value >>> 1;
            }
            table.putInt(value);
        }
        return table.array();
    }

    @Test
    void readsTheSameInBothDirections() throws IOException {
        for (String name : new String[]{"crc-hello", "misc", "vm-32"}) {
            List<String> forwards = new ArrayList<>(), backwards = new ArrayList<>();
            try (TraceLog log = open(trace(name)); TraceLog back = open(trace(name))) {
                for (TraceLine line = log.next(); line != null; line = log.next()) {
                    forwards.add(line.number + line.code.text + line.before + line.after);
                }
                back.seekEnd(0);
                for (TraceLine line = back.previous(); line != null; line = back.previous()) {
                    backwards.add(line.number + line.code.text + line.before + line.after);
                }
                assertEquals(0, log.skipped());
            }
            Collections.reverse(backwards);
            assertEquals(Files.readAllLines(trace(name)).size() - 1, forwards.size(), "the first line is empty");
            assertEquals(forwards, backwards);
        }
    }

    /** Longer than what is read at a time, so that lines are cut in every place. */
    @Test
    void readsAcrossChunks() throws IOException {
        byte[] once = Files.readAllBytes(trace("misc"));
        Path file = dir.resolve("long.txt");
        ByteBuffer data = ByteBuffer.allocate(once.length * 160);
        while (data.hasRemaining()) {
            data.put(once);
        }
        Files.write(file, data.array());
        long forwards = 0, backwards = 0, sum = 0;
        try (TraceLog log = open(file); TraceLog back = open(file)) {
            for (TraceLine line = log.next(); line != null; line = log.next(), forwards++) {
                sum += line.address * line.number;
            }
            back.seekEnd(0);
            for (TraceLine line = back.previous(); line != null; line = back.previous(), backwards++) {
                sum -= line.address * line.number;
            }
            assertEquals(0, log.skipped() + back.skipped());
        }
        assertEquals(207 * 160, forwards);
        assertEquals(forwards, backwards);
        assertEquals(0, sum);
    }

    @Test
    void refusesOtherFiles() throws IOException {
        Path file = dir.resolve("x.txt");
        Files.write(file, new byte[0]);
        assertHas(assertThrows(IOException.class, () -> open(file)).getMessage(), "is empty");
        Files.write(file, "KTRF....".getBytes(StandardCharsets.UTF_8));
        assertHas(assertThrows(IOException.class, () -> open(file)).getMessage(), "ktr file");
        Files.write(file, "just: \"text\"".getBytes(StandardCharsets.UTF_8));
        try (TraceLog log = open(file)) {
            assertHas(assertThrows(IOException.class, () -> TraceSummary.of(log, NOTHING_KNOWN)).getMessage(), "no instructions");
        }
        Files.write(file, "nothing".getBytes(StandardCharsets.UTF_8));
        assertHas(assertThrows(IOException.class, () -> open(file)).getMessage(), "not a text trace");
    }

    @Test
    void lineCutAtTheEnd() throws IOException {
        byte[] whole = Files.readAllBytes(trace("crc-hello"));
        Path file = dir.resolve("cut.txt");
        Files.write(file, Arrays.copyOf(whole, whole.length - 10));
        try (TraceLog log = open(file)) {
            assertHas(TraceSummary.of(log, NOTHING_KNOWN), "37 instructions", "1 line(s) could not be read");
        }
    }

    @Test
    void loops() throws IOException {
        // while (*p) c = table[(c ^ *p++) & 255] ^ (c >> 8), for "hello"
        assertHas(summary("crc-hello", NOTHING_KNOWN), "38 instructions at 14 addresses, 64-bit", "0x120005bc to 0x120005d0: 5 rounds, 6 instructions long, 30 executed", "Calls: none");
        assertHas(summary("crc-hello-32", NOTHING_KNOWN), "32-bit", ": 5 rounds, 7 instructions long, 35 executed");
    }

    @Test
    void knownTable() throws IOException {
        assertHas(summary("crc-hello", target(0x12008910L, crcTable())), "0x12008910: CRC-32 table, polynomial 0xedb88320. 5 reads at 5 places from 0x12008960 to 0x12008b6c, 4 byte(s)");
        // unidbg notes the addresses without the shift here
        assertHas(summary("crc-hello-32", target(0x120026c4L, crcTable())), "0x120026c4: CRC-32 table, polynomial 0xedb88320. 5 reads at 5 places from 0x12002714 to 0x12002920, 4 byte(s)");
        assertFalse(summary("crc-hello", target(0x12008910L, new byte[1024])).contains("Memory read"));
    }

    /** The compiler gave each handler its own jump, so that no single instruction looks like a dispatcher. */
    @Test
    void dispatcher() throws IOException {
        for (String name : new String[]{"vm", "vm-32"}) {
            String text = summary(name, NOTHING_KNOWN);
            // push 7, push 3, then 4 times: add, push 5, xor, mul, dec, jnz; the last one goes on to halt
            assertHas(text, "Dispatchers", " to 7 places, from ", " and 6 more instruction(s)", "Loops: none");
            String order = text.substring(text.indexOf("Order: ") + 7).split("\n")[0];
            assertEquals(30, order.split(" ").length);
            assertEquals(1, text.split("jumps to").length - 1, "one dispatcher");
        }
        assertFalse(summary("misc", NOTHING_KNOWN).contains("Dispatchers"));
        assertFalse(summary("sort", NOTHING_KNOWN).contains("Dispatchers"));
    }

    @Test
    void callsThroughStubs() throws IOException {
        String text = summary("misc", NOTHING_KNOWN);
        // strlen twice and memcpy, snprintf, getpid once, by the address in x17. ldsw is in the library
        assertHas(text, "0x1204cbe4: 2 call(s), not in the trace", "0x1204c148: 1 call(s), not in the trace", "0x12000b90: 1 call(s), 18 instructions");
        assertFalse(text.contains("0x12001640"), "the stub itself");
    }

    @Test
    void callbackIsNotTheCallee() throws IOException {
        String text = summary("sort", NOTHING_KNOWN);
        assertHas(text, "0x1206db80: 1 call(s), not in the trace");
        assertFalse(text.contains("0x12001260: "), "qsort calls cmp, not srt");
    }

    @Test
    void originOfChecksum() throws IOException {
        String text = origin(trace("crc-hello"), "x0", 0);
        assertHas(text, "0xe4fff700, 5 byte(s) = 68656c6c6f \"hello\": not written in the trace", "0x12008b6c, 4 byte(s) = e7066b6e", "1 instruction(s) with a constant",
                "38 0x120005d4 \"mvn w0, w8\"");
        assertFalse(text.contains("INCOMPLETE") || text.contains("UNSURE") || text.contains("outside"), text);
        // After line 9 only the first character is in w10
        text = origin(trace("crc-hello"), "w10", 9);
        assertHas(text, "0xe4fff700, 1 byte(s) = 68");
        assertFalse(text.contains("0xe4fff701"), text);
    }

    @Test
    void originOutsideOfTheTrace() throws IOException {
        // qsort wrote what srt reads afterwards
        assertHas(origin(trace("sort"), "x0", 0), "0xe4fff6c0 = 11: written outside of the trace, after line 141", "0xe4fff69c = 06: written outside", "x0 = 0x5: before the trace",
                "0x1206db80, last at line 148");
        String text = origin(trace("misc"), "x0", 0);
        assertHas(text, "x0 = 0xe: returned by 0x1204cbe4, which is not in the trace, at line 199", "returned by 0x1204fe6c", "0x120098f8, 16 byte(s) = ffffffff02000000fdffffff04000000");
    }

    @Test
    void originNeedsSensibleInput() throws IOException {
        assertHas(assertThrows(IOException.class, () -> origin(trace("crc-hello-32"), "r0", 0)).getMessage(), "64-bit");
        for (String register : new String[]{"r0", "x31", "pc", "", "cpsr", "eax", "x-1"}) {
            assertHas(assertThrows(IOException.class, () -> origin(trace("crc-hello"), register, 0), register).getMessage(), "there is no register");
        }
        assertHas(assertThrows(IOException.class, () -> origin(trace("crc-hello"), "x0", 1000)).getMessage(), "has only 39 lines");
        assertHas(assertThrows(IOException.class, () -> origin(trace("crc-hello"), "x0", 1)).getMessage(), "no instruction");
    }

    private Path lines(String... instructions) throws IOException {
        return linesIn("lines.txt", instructions);
    }

    private Path linesIn(String name, String... instructions) throws IOException {
        StringBuilder sb = new StringBuilder();
        long address = 0x1000;
        for (String instruction : instructions) {
            sb.append("\n[10:00:00 000][a.so 0x").append(Long.toHexString(address)).append("] [00000000] 0x").append(Long.toHexString(0x10000000 + address)).append(": ").append(instruction);
            address += 4;
        }
        return Files.write(dir.resolve(name), sb.toString().getBytes(StandardCharsets.UTF_8));
    }

    /** unidbg does not tell what this form loads. The lines are from strcpy-like code in a real trace. */
    @Test
    void valueThatTheTraceLeavesOut() throws IOException {
        Path file = lines("\"ldr x3, [x1], #8\" (r 0xe4fff700 8) x3=0x646c72 x1=0xe4fff700 => x1=0xe4fff708",
                "\"str x3, [x6], #8\" (w 0xe4fff590 8) x3=0x6f77206f6c6c6568 x6=0xe4fff590 => x3=0x6f77206f6c6c6568 x6=0xe4fff598");
        try (TraceLog log = open(file)) {
            assertHas(TraceOrigin.of(log, NOTHING_KNOWN, null, 0xe4fff590L, 8, 0, false, 10), "0xe4fff700, 8 byte(s) = 68656c6c6f20776f \"hello wo\": not written");
        }
    }

    @Test
    void unsureAboutSimd() throws IOException {
        // The vector's value is not in the trace, so nothing shows that memcpy (0x20000000) has replaced the zeros
        Path file = lines("\"str xzr, [x0]\" (w 0x5000 8) x0=0x5000", "\"blr x9\" x9=0x20000000", "\"ldr d0, [x0]\" (r 0x5000 8) x0=0x5000", "\"fmov x1, d0\" => x1=0x41");
        assertHas(origin(file, "x1", 0), "0x5000, 8 byte(s): UNSURE. Line 2 wrote this", "0x20000000, last at line 3");
        // Not so if the call came before
        file = lines("\"blr x9\" x9=0x20000000", "\"str x2, [x0]\" (w 0x5000 8) x2=0x41 x0=0x5000", "\"ldr d0, [x0]\" (r 0x5000 8) x0=0x5000", "\"fmov x1, d0\" => x1=0x41");
        String text = origin(file, "x1", 0);
        assertHas(text, "x2 = 0x41: before the trace");
        assertFalse(text.contains("UNSURE"), text);
    }

    @Test
    void registerSetOutsideOfTheTrace() throws IOException {
        Path file = lines("\"mov w0, #1\" => w0=0x1", "\"nop\"", "\"mov w1, w0\" w0=0x5 => w1=0x5");
        assertHas(origin(file, "w1", 0), "x0 = 0x5: set outside of the trace, after line 2 left 0x1");
    }

    /** At 0x120004c0, ldr r1, [pc, #0x118] reads 0x120005e0. unidbg notes 0x120005d8. */
    @Test
    void pcRelative32() throws IOException {
        try (TraceLog log = open(trace("vm-32"))) {
            TraceLine line = log.next();
            while (line.address != 0x120004c0L) {
                line = log.next();
            }
            assertHas(line.before, "(r 0x120005d8 4)");
            assertEquals(0x120005e0L, line.accesses(false).get(0).address);
        }
    }

    @Test
    void constantsOfAlgorithms() throws IOException {
        String[] numbers = {"6a09e667", "bb67ae85", "3c6ef372", "f3bcc908", "84caa73b", "fe94f82b"};
        for (char kind : new char[]{'r', 'w'}) { // SHA-512 on 32 bits, and the same numbers in 64-bit code
            String[] code = new String[numbers.length];
            for (int i = 0; i < code.length; i++) {
                code[i] = "\"ldr " + kind + i + ", [" + (kind == 'r' ? "r9" : "x9") + "]\" => " + kind + i + "=0x" + numbers[i];
            }
            try (TraceLog log = open(lines(code))) {
                String text = TraceSummary.of(log, NOTHING_KNOWN);
                assertEquals(kind == 'r', text.contains("SHA-512, in halves of 32 bits: 3 different"), text);
                assertEquals(kind == 'w', text.contains("SHA-256 initial values: 3 different"), text);
            }
        }
        // The value shows only where it is used
        Path file = lines("\"ldr x3, [x1], #8\" (r 0x5000 8) x3=0x0 x1=0x5000 => x1=0x5008", "\"eor x0, x0, x3\" x0=0x0 x3=0xcbf29ce484222325 => x0=0xcbf29ce484222325");
        try (TraceLog log = open(file)) {
            assertHas(TraceSummary.of(log, NOTHING_KNOWN), "FNV hash: 1 different, first at line 2");
        }
        file = lines("\"sha1h s3, s0\"", "\"nop\"", "\"sha1h s2, s0\"");
        try (TraceLog log = open(file)) {
            assertHas(TraceSummary.of(log, NOTHING_KNOWN), "Crypto instructions: sha1h x2");
        }
    }

    private String compareLines(String[] a, String[] b) throws IOException {
        try (TraceLog x = open(linesIn("a.txt", a)); TraceLog y = open(linesIn("b.txt", b))) {
            return TraceCompare.of(x, y, NOTHING_KNOWN);
        }
    }

    @Test
    void comparesThroughMemory() throws IOException {
        String text = compareLines(new String[]{"\"str w1, [x0]\" (w 0x5000 4) w1=0x1 x0=0x5000", "\"ldr w2, [x0]\" (r 0x5000 4) x0=0x5000 => w2=0x1"},
                new String[]{"\"str w1, [x0]\" (w 0x5000 4) w1=0x2 x0=0x5000", "\"ldr w2, [x0]\" (r 0x5000 4) x0=0x5000 => w2=0x2"});
        assertHas(text, "w1 was set outside of the traces, or before: w1=0x1 in A, w1=0x2 in B");
        assertFalse(text.contains("different memory"), "it was stored just before:\n" + text);
        String load = "\"ldr x3, [x1], #8\" (r 0x5000 8) x3=0x0 x1=0x5000 => x1=0x5008";
        text = compareLines(new String[]{load, "\"str x3, [x6]\" (w 0x6000 8) x3=0x1 x6=0x6000"}, new String[]{load, "\"str x3, [x6]\" (w 0x6000 8) x3=0x2 x6=0x6000"});
        assertHas(text, "\"ldr x3, [x1], #8\", line 2 in A, 2 in B: different memory: x3=0x1 in A, x3=0x2 in B");
        assertFalse(text.contains("set outside"), text);
    }

    @Test
    void selectFollowsTheChosenSide() throws IOException {
        Path file = lines("\"csel w5, w1, w4, eq\" nzcv: N=0, Z=1, C=1, V=0 w1=0x7 w4=0x2000 => w5=0x7");
        assertHas(origin(file, "x5", 0), "x1 = 0x7: before the trace");
        assertFalse(origin(file, "x5", 0).contains("0x2000:"));
        file = lines("\"csel w5, wzr, w4, eq\" nzcv: N=0, Z=0, C=1, V=0 w4=0x2000 => w5=0x2000");
        assertHas(origin(file, "x5", 0), "x4 = 0x2000: before the trace");
    }

    @Test
    void comparesValues() throws IOException {
        assertHas(compare("crc-hello", "crc-hello"), "Both take the same path.\nAll values are the same.");
        String text = compare("crc-hello", "crc-hallo");
        assertHas(text, "Both take the same path.", "0x120005c8 \"ldrb w10, [x9], #1\"", "different memory: w10=0x65 x9=0xe4fff702 in A, w10=0x61 x9=0xe4fff702 in B");
        assertEquals(1, text.substring(text.indexOf("comes in at:")).trim().split("\n").length - 1, "the rest follows from this one:\n" + text);
    }

    @Test
    void comparesPaths() throws IOException {
        String text = compare("crc-hello", "crc-hell");
        assertHas(text, "A has 38 instructions, B has 32. 32 are on the same path", "\"cbnz w10, #0x120005bc\"",
                "A goes on at 0x120005bc, B at 0x120005d4. They meet again after 6 instruction(s) in A and 0 in B");
        assertHas(compare("crc-hell", "crc-hello"), "They meet again after 0 instruction(s) in A and 6 in B");
        assertHas(compare("crc-hello", "vm"), "0 are on the same path", "They do not meet again: A ends after 38 instruction(s), B after 300");
        assertFalse(compare("crc-hello", "vm").contains("All values are the same"));
        assertThrows(IOException.class, () -> compare("vm", "vm-32"));
    }

    private static TraceCode code(String text) {
        return new TraceCode(text, 4, true, false);
    }

    @Test
    void whatInstructionsRead() {
        assertEquals(Arrays.asList("w1", "w2"), code("add w0, w1, w2, lsl #3").sources(null));
        assertEquals(Arrays.asList("w1"), code("movk w1, #0x8000, lsl #16").sources(null));
        assertEquals(Arrays.asList("w13", "w0"), code("bfi w13, w0, #3, #0x1d").sources(null));
        assertEquals(Arrays.asList("nzcv"), code("cset w0, eq").sources(null));
        assertEquals(Arrays.asList("v5", "v18", "v19"), code("umlal v5.4s, v18.4h, v19.4h").sources(null));
        assertEquals(Arrays.asList("q0", "s1", "v20"), code("sha1c q0, s1, v20.4s").sources(null));
        assertEquals(Arrays.asList("v0", "w1"), code("mov v0.s[1], w1").sources(null));
        assertEquals(Collections.emptyList(), code("mov w0, #1").sources(null));
        assertEquals(Collections.emptyList(), code("mrs x7, tpidr_el0").sources(null));
    }

    @Test
    void whatInstructionsChange() {
        assertEquals(Arrays.asList("x2", "x3"), code("ldp x2, x3, [x1], #0x10").results());
        assertEquals(Arrays.asList("w15"), code("stlxr w15, w17, [x1]").results());
        assertEquals(Collections.emptyList(), code("stp x29, x30, [sp, #-0xe0]!").results());
        assertEquals(Collections.emptyList(), code("cmp w0, #1").results());
        assertEquals(Arrays.asList("v16", "v17", "v18", "v19"), code("ld1 {v16.4s, v17.4s, v18.4s, v19.4s}, [x4]").results());
        assertEquals(Arrays.asList("v31", "v0", "v1"), code("ld1 {v31.16b - v1.16b}, [x4]").results());
        assertTrue(code("subs w0, w1, #1").setsFlags());
        assertFalse(code("sub w0, w1, #1").setsFlags());
    }

    private static String access(String instruction, String before) {
        StringBuilder sb = new StringBuilder();
        for (TraceLine.Access access : new TraceLine(1, 0x1000, code(instruction), null, before, "").accesses(true)) {
            sb.append(access.write ? 'w' : 'r').append(Long.toHexString(access.address)).append('/').append(access.size).append(' ');
        }
        return sb.toString().trim();
    }

    /** Also of instructions that unidbg notes nothing about, or a wrong size. */
    @Test
    void whatMemoryInstructionsUse() {
        assertEquals("r1000/4", access("ldrsw x11, [x0, w8, uxtw #2]", " x0=0xff8 w8=0x2"));
        assertEquals("rff8/1", access("ldrb w1, [x0, w8, sxtw]", " x0=0x1000 w8=0xfffffff8"));
        assertEquals("rf20/8 rf28/8", access("ldp x4, x5, [sp, #-0xe0]!", " sp=0x1000"));
        assertEquals("r1000/16", access("ldr q18, [x9], #0x10", " x9=0x1000"));
        assertEquals("w1000/4", access("stlxr w15, w17, [x1]", " w17=0x10 x1=0x1000"));
        assertEquals("r1000/16 r1010/16", access("ld1 {v4.16b, v5.16b}, [x1], #32", " x1=0x1000"));
        assertEquals("r1000/4", access("ld1 {v1.s}[0], [x0]", " x0=0x1000"));
        assertEquals("r1000/4 w1000/4", access("ldaddal w0, w2, [x1]", " x1=0x1000"));
        assertEquals("w1000/64", access("dc zva, x3", " x3=0x1008"));
        assertEquals("", access("prfm pldl1keep, [x1]", " x1=0x1000"));
    }

    @Test
    void jumps32() {
        String[][] expected = {{"b #0x10", "JUMP"}, {"bls #0x10", "CONDITIONAL"}, {"blt.w #0x10", "CONDITIONAL"}, {"bleq #0x10", "CALL"}, {"blx r3", "CALL"}, {"bic r0, r1, #1", "PLAIN"},
                {"bx lr", "RETURN"}, {"bxeq lr", "RETURN"}, {"bx r4", "INDIRECT"}, {"pop {r4, pc}", "RETURN"}, {"pop {r4, r5}", "PLAIN"}, {"tbh [pc, ip, lsl #1]", "INDIRECT"},
                {"ldr pc, [ip, #0x10]!", "INDIRECT"}, {"mov pc, lr", "RETURN"}, {"bfi r0, r1, #0, #8", "PLAIN"}, {"cbz r1, #0x10", "CONDITIONAL"}};
        for (String[] pair : expected) {
            assertEquals(pair[1], new TraceCode(pair[0], 4, false, false).kind.name(), pair[0]);
        }
    }

    @Test
    void tablesOfAlgorithms() {
        assertEquals("AES S-box", TraceConstants.table(TraceConstants.aesSbox(false)));
        assertEquals("inverse AES S-box", TraceConstants.table(TraceConstants.aesSbox(true)));
        assertEquals("CRC-32 table, polynomial 0xedb88320", TraceConstants.table(crcTable()));
        CRC32 crc = new CRC32();
        crc.update('a');
        int index = 'a' ^ 0xff;
        assertEquals(crc.getValue(), ~(ByteBuffer.wrap(crcTable()).order(ByteOrder.LITTLE_ENDIAN).getInt(index * 4) ^ 0xffffff) & 0xffffffffL, "the table of this test");
        assertNull(TraceConstants.table(new byte[1024]));
        assertNull(TraceConstants.table(new byte[10]));
        assertNull(TraceConstants.table(null));
        assertEquals("SHA-256 round constants", TraceConstants.find(0x428a2f98L).algorithm);
        assertEquals("SHA-256 initial values", TraceConstants.find(0x6a09e667L).algorithm);
        assertEquals("SHA-512 round constants", TraceConstants.find(0x6c44198c4a475817L).algorithm);
        assertEquals("MD5 round constants", TraceConstants.find(0xd76aa478L).algorithm);
        assertNull(TraceConstants.find(0));
    }
}
