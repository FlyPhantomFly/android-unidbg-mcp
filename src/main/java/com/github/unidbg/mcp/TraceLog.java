package com.github.unidbg.mcp;

import java.io.Closeable;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.AbstractMap;
import java.util.HashMap;
import java.util.Map;

/** LOCAL EXTENSION: reads a text trace of {@link TraceFile} forwards or backwards. */
final class TraceLog implements Closeable {

    private static final int CHUNK = 1 << 20;
    private static final int MAX_LINE = 1 << 16;

    private final FileChannel channel;
    private final Path file;
    private final long deadline;
    final boolean is64Bit;
    private final Map<Long, TraceCode> codes = new HashMap<>();
    private final Map<Long, String> places = new HashMap<>();

    private byte[] chunk = new byte[0];
    /** The part of the chunk that is still to be read. */
    private int from, to;
    /** Where the chunk begins in the file. */
    private long position;
    private long number;
    private long skipped;
    private boolean late;

    /** @param deadline of System.nanoTime(), when reading stops */
    TraceLog(Path file, long deadline) throws IOException {
        this.file = file;
        this.deadline = deadline;
        channel = FileChannel.open(file, StandardOpenOption.READ);
        try {
            is64Bit = detect();
        } catch (IOException | RuntimeException e) {
            channel.close();
            throw e;
        }
    }

    private boolean detect() throws IOException {
        byte[] start = read(0, (int) Math.min(channel.size(), CHUNK));
        String text = new String(start, StandardCharsets.UTF_8);
        if (text.startsWith("KTRF")) {
            throw new IOException(file.getFileName() + " is a ktr file. Record the call again with format 'text'");
        }
        int checked = 0, x = 0, r = 0;
        for (String line : text.split("\n")) {
            int quote = line.indexOf(": \""), end = line.lastIndexOf('"');
            if (quote < 0 || end <= quote + 2 || ++checked > 2000) {
                continue;
            }
            int bytes = line.lastIndexOf('[', quote);
            String place = bytes < 1 || firstPlace != null ? null : place(line, bytes);
            if (place != null) {
                firstPlace = new AbstractMap.SimpleEntry<>(TraceCode.immediate(line.substring(line.lastIndexOf(' ', quote) + 1, quote)), place);
            }
            for (String operand : new TraceCode(line.substring(quote + 3, end), 4, true, false).operands) {
                for (String name : TraceCode.names(operand)) {
                    char kind = name.charAt(0);
                    x += kind == 'x' || kind == 'w' ? 1 : 0;
                    r += kind == 'r' ? 1 : 0;
                }
            }
        }
        if (start.length == 0) {
            throw new IOException(file.getFileName() + " is empty: nothing has been recorded yet");
        }
        if (checked == 0) {
            throw new IOException(file.getFileName() + " is not a text trace of trace_to_file");
        }
        return x >= r;
    }

    private byte[] read(long at, int size) throws IOException {
        ByteBuffer buffer = ByteBuffer.allocate(size);
        while (buffer.hasRemaining()) {
            if (channel.read(buffer, at + buffer.position()) < 0) {
                throw new IOException(file.getFileName() + " became shorter meanwhile");
            }
        }
        return buffer.array();
    }

    /** Lines that are no instructions, apart from empty ones: the last one, if the server was killed while it wrote. */
    long skipped() {
        return skipped;
    }

    /** It took too long to read on. */
    boolean isLate() {
        return late;
    }

    /** The line that was read last. */
    long number() {
        return number;
    }

    /** The place of an instruction that was read before, as the trace has it, or null. */
    String place(long address) {
        return places.get(address);
    }

    private Map.Entry<Long, String> firstPlace;

    /** An address in a module and its place there, or null if none was found at the beginning. */
    Map.Entry<Long, String> firstPlace() {
        return firstPlace;
    }

    boolean isTimeOver() {
        if (System.nanoTime() - deadline > 0) {
            late = true;
        }
        return late;
    }

    /** The next instruction, or null at the end. */
    TraceLine next() throws IOException {
        while (true) {
            int end = from;
            while (end < to && chunk[end] != '\n') {
                end++;
            }
            if (end == to && position + to < channel.size()) { // the line goes on in the next chunk
                if (isTimeOver()) {
                    return null;
                }
                long at = position + from;
                if (to - from > MAX_LINE) {
                    throw new IOException(file.getFileName() + " is not a text trace of trace_to_file");
                }
                chunk = read(at, (int) Math.min(CHUNK, channel.size() - at));
                position = at;
                from = 0;
                to = chunk.length;
                continue;
            }
            if (from >= to) {
                return null;
            }
            number++;
            TraceLine line = parse(from, end);
            from = end + 1;
            if (line != null) {
                return line;
            }
        }
    }

    /** Continues behind this line, so that previous() returns it, or behind the last one if it is 0. Returns the line's number. */
    long seekEnd(long line) throws IOException {
        long size = channel.size(), at = 0;
        long lines = 0;
        byte last = '\n';
        while (at < size && !isTimeOver()) {
            byte[] part = read(at, (int) Math.min(CHUNK, size - at));
            for (int i = 0; i < part.length; i++) {
                if (part[i] == '\n' && ++lines == line) {
                    return startBackwards(at + i, line);
                }
            }
            last = part[part.length - 1];
            at += part.length;
        }
        if (late) {
            throw new IOException("the file is too large to find the line in time");
        }
        if (last != '\n') {
            lines++;
        }
        if (line > lines) {
            throw new IOException(file.getFileName() + " has only " + lines + " lines");
        }
        return startBackwards(last == '\n' ? size - 1 : size, lines);
    }

    private long startBackwards(long end, long line) {
        chunk = new byte[0];
        position = end;
        from = to = 0;
        number = line + 1;
        return line;
    }

    /** After seekEnd: the instruction before, or null at the start. */
    TraceLine previous() throws IOException {
        while (number > 1) {
            int start = to;
            while (start > 0 && chunk[start - 1] != '\n') {
                start--;
            }
            if (start == 0 && position > 0) { // the line begins in the chunk before
                if (isTimeOver()) {
                    return null;
                }
                if (to > MAX_LINE) {
                    throw new IOException(file.getFileName() + " is not a text trace of trace_to_file");
                }
                long end = position + to;
                position = Math.max(0, end - CHUNK);
                chunk = read(position, (int) (end - position));
                to = chunk.length;
                continue;
            }
            number--;
            TraceLine line = parse(start, to);
            to = Math.max(0, start - 1);
            if (line != null) {
                return line;
            }
        }
        return null;
    }

    /** [time][libc.so 0x65200] [42018052] 0x12095200: "mov w2, #0xa" w2=0x1210b270 => w2=0xa */
    private TraceLine parse(int start, int end) {
        if (start >= end) {
            return null;
        }
        String line = new String(chunk, start, end - start, StandardCharsets.UTF_8);
        int colon = line.indexOf(": \""), quote = line.indexOf('"', colon + 3);
        int bytesEnd = line.lastIndexOf(']', colon), bytes = line.lastIndexOf('[', bytesEnd);
        if (colon < 0 || quote < 0 || bytes < 1 || !line.startsWith(" 0x", bytesEnd + 1)) {
            skipped++;
            return null;
        }
        long address;
        try {
            address = Long.parseUnsignedLong(line.substring(bytesEnd + 4, colon), 16);
        } catch (NumberFormatException e) {
            skipped++;
            return null;
        }
        TraceCode code = codes.get(address);
        if (code == null || code.text.length() != quote - colon - 3 || !line.startsWith(code.text, colon + 3)) { // new, or the code has changed
            int size = line.substring(bytes + 1, bytesEnd).trim().length() / 2;
            code = new TraceCode(line.substring(colon + 3, quote), size, is64Bit, isThumb(line, bytes));
            codes.put(address, code);
            places.put(address, place(line, bytes));
        }
        int arrow = line.indexOf(" =>", quote);
        String before = arrow < 0 ? line.substring(quote + 1) : line.substring(quote + 1, arrow);
        return new TraceLine(number, address, code, places.get(address), before, arrow < 0 ? "" : line.substring(arrow + 3));
    }

    /** Modules begin at even addresses, and unidbg adds 1 to the offset of Thumb code. */
    private static boolean isThumb(String line, int bytes) {
        int end = line.lastIndexOf(']', bytes);
        return end > 0 && Character.digit(line.charAt(end - 1), 16) % 2 == 1;
    }

    private static String place(String line, int bytes) {
        int end = line.lastIndexOf(']', bytes), start = line.lastIndexOf('[', end);
        if (start < 0) {
            return null;
        }
        String label = line.substring(start + 1, end).trim();
        int offset = label.lastIndexOf(" 0x");
        if (offset <= 0) {
            return null;
        }
        return label.substring(0, offset).trim() + "+0x" + Long.toHexString(Long.parseUnsignedLong(label.substring(offset + 3), 16) & -2);
    }

    @Override
    public void close() throws IOException {
        channel.close();
    }
}
