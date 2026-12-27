package com.github.unidbg.mcp;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * LOCAL EXTENSION: follows a value in a 64-bit text trace back to where it came from, through registers and memory.
 * The trace has the value of every general-purpose register that is read, so each step can be checked: if a value is not
 * the one that was written last, something outside of the trace has changed it. The idea comes from AndroidDecryptHub (MIT).
 */
final class TraceOrigin {

    private static final int MAX_MEMORY = 1 << 20;
    private static final int MAX_ROWS = 40;
    /** Parts of a table are not further apart than this. */
    private static final int TABLE_GAP = 256;

    /** A value that is still to be explained. */
    private static final class Need {
        /** What it has to be, or null if the trace does not tell. */
        final Long value;
        final int bits;
        /** The line that uses it. */
        final long line;
        /** How often the trace was left between its end and this line. */
        final long left;

        Need(Long value, int bits, long line, long left) {
            this.value = value;
            this.bits = bits;
            this.line = line;
            this.left = left;
        }
    }

    private final TraceLog log;
    private final TraceSummary.Target target;
    private final boolean followAddresses;
    private final int maxSteps;

    private final Map<Integer, Need> registers = new TreeMap<>();
    /** By address. The value is the byte, or null. */
    private final TreeMap<Long, Need> memory = new TreeMap<>(Long::compareUnsigned);
    private final List<String> steps = new ArrayList<>();
    private final List<String> origins = new ArrayList<>();
    private final Set<String> constants = new HashSet<>();
    private final Map<String, Long> outside = new LinkedHashMap<>();
    /** Memory whose value is not known, where the trace has a write but was left after it. By address, with the line. */
    private final TreeMap<Long, Long> unsure = new TreeMap<>(Long::compareUnsigned);
    private long left;
    private long stepCount, originCount, firstLine;
    private String stopped;

    private TraceOrigin(TraceLog log, TraceSummary.Target target, boolean followAddresses, int maxSteps) {
        this.log = log;
        this.target = target;
        this.followAddresses = followAddresses;
        this.maxSteps = maxSteps;
    }

    /**
     * @param register or null for memory
     * @param line in the file, 0 for the last one. The value is the one after this instruction
     */
    static String of(TraceLog log, TraceSummary.Target target, String register, long address, int size, long line, boolean followAddresses,
                     int maxSteps) throws IOException {
        if (!log.is64Bit) {
            throw new IOException("this needs a trace of 64-bit code");
        }
        TraceOrigin origin = new TraceOrigin(log, target, followAddresses, maxSteps);
        log.seekEnd(line);
        String what;
        if (register != null) {
            String name = register.toLowerCase(java.util.Locale.ROOT);
            int number = TraceCode.register(name);
            if (number == TraceCode.NONE || name.charAt(0) == 'r' || name.equals("cpsr") || name.equals("ip") || name.equals("sb") || name.equals("sl")) {
                throw new IOException("there is no register " + register + ", give one such as x0, w8, sp, nzcv or v0");
            }
            origin.registers.put(number, new Need(null, name.charAt(0) == 'w' ? 32 : 64, 0, 0));
            what = name;
        } else {
            for (int i = 0; i < size; i++) {
                origin.memory.put(address + i, new Need(null, 8, 0, 0));
            }
            what = size + " byte(s) at 0x" + Long.toHexString(address);
        }
        return origin.run(what);
    }

    private String run(String what) throws IOException {
        TraceLine line = log.previous(), next = null;
        if (line == null) {
            throw new IOException("there is no instruction up to that line");
        }
        long start = line.number;
        while (line != null && (!registers.isEmpty() || !memory.isEmpty())) {
            firstLine = line.number;
            leaving(line, next);
            step(line);
            if (memory.size() > MAX_MEMORY) {
                stopped = "it depends on more than " + MAX_MEMORY + " bytes of memory";
                break;
            }
            next = line;
            line = log.previous();
        }
        if (log.isLate()) {
            stopped = "reading took too long";
        }
        String end = stopped == null ? "before the trace, or changed outside of it" : "not followed further than line " + firstLine;
        for (Map.Entry<Integer, Need> need : registers.entrySet()) {
            origin(name(need.getKey()) + show(need.getValue().value) + ": " + end + used(need.getValue()));
        }
        registers.clear();
        printMemory(stopped == null ? "not written in the trace" : end);
        printUnsure();

        StringBuilder sb = new StringBuilder();
        sb.append(what).append(" after line ").append(start).append(" comes from:\n");
        for (String origin : origins) {
            sb.append("  ").append(origin).append('\n');
        }
        if (originCount > origins.size()) {
            sb.append("  and ").append(originCount - origins.size()).append(" more\n");
        }
        if (!constants.isEmpty()) {
            sb.append("  ").append(constants.size()).append(" instruction(s) with a constant\n");
        }
        if (originCount == 0 && constants.isEmpty()) {
            sb.append("  nothing: all of it is zero\n");
        }
        if (stopped != null) {
            sb.append("INCOMPLETE: ").append(stopped).append(".\n");
        }
        if (!outside.isEmpty()) {
            sb.append("Code outside of the trace ran in between and may have written the memory above:\n");
            int shown = 0;
            for (Map.Entry<String, Long> call : outside.entrySet()) {
                if (++shown > 10) {
                    sb.append("  and ").append(outside.size() - 10).append(" more\n");
                    break;
                }
                sb.append("  ").append(call.getKey()).append(", last at line ").append(call.getValue()).append('\n');
            }
        }
        sb.append(stepCount).append(" step(s)").append(stepCount > steps.size() ? ", the last " + steps.size() + " of them" : "").append(", latest first:\n");
        for (String step : steps) {
            sb.append("  ").append(step).append('\n');
        }
        return sb.toString();
    }

    private static String name(int register) {
        return register == TraceCode.FLAGS ? "nzcv" : register == TraceCode.SP ? "sp" : register >= TraceCode.SIMD ? "v" + (register - TraceCode.SIMD) : "x" + register;
    }

    private static String show(Long value) {
        return value == null ? "" : " = 0x" + Long.toHexString(value);
    }

    private static String used(Need need) {
        return need.line == 0 ? "" : " (used in line " + need.line + ")";
    }

    private void origin(String text) {
        originCount++;
        if (origins.size() < MAX_ROWS) {
            origins.add(text);
        }
    }

    private void need(String register, TraceLine line) {
        int number = TraceCode.register(register);
        if (number == TraceCode.NONE || registers.containsKey(number)) { // two uses after the same write have the same value
            return;
        }
        if (number == TraceCode.FLAGS) {
            Integer flags = TraceLine.flags(line.before);
            registers.put(number, new Need(flags == null ? null : Long.valueOf(flags), 4, line.number, left));
        } else {
            registers.put(number, new Need(number >= TraceCode.SIMD ? null : TraceLine.value(line.before, register), register.charAt(0) == 'w' ? 32 : 64, line.number, left));
        }
    }

    /** Whether the value is the needed one. If not, the need is met by something that the trace does not show. */
    private boolean check(int register, Need need, Long written, TraceLine line) {
        if (need.value == null || written == null) {
            return true;
        }
        long mask = need.bits == 64 ? -1 : (1L << need.bits) - 1;
        if (((need.value ^ written) & mask) == 0) {
            return true;
        }
        origin(name(register) + show(need.value) + ": set outside of the trace, after line " + line.number + " left 0x" + Long.toHexString(written) + used(need));
        return false;
    }

    /** The code that follows a jump is not the one it leads to: what ran in between is not in the trace. */
    private void leaving(TraceLine line, TraceLine next) {
        TraceCode code = line.code;
        boolean system = "svc".equals(code.mnemonic);
        if (code.kind == TraceCode.Kind.PLAIN && !system || code.kind == TraceCode.Kind.CONDITIONAL || code.kind == TraceCode.Kind.RETURN) {
            return;
        }
        Long to = code.target != -1 ? Long.valueOf(code.target) : code.operands.isEmpty() ? null : TraceLine.value(line.before, code.operands.get(0));
        if (!system && (next == null || to == null || next.address == to)) {
            return;
        }
        String callee = system ? "the kernel (svc)" : target.describe(to);
        outside.putIfAbsent(callee, line.number);
        left++;
        for (int register : system ? new int[]{0} : new int[]{0, 1}) {
            Need need = registers.remove(register);
            if (need != null) {
                origin(name(register) + show(need.value) + ": returned by " + callee + ", which is not in the trace, at line " + line.number + used(need));
            }
        }
        for (int i = 0; i < 32 && !system; i++) {
            Need need = i >= 8 && i < 16 ? null : registers.remove(TraceCode.SIMD + i); // callees keep v8 to v15
            if (need != null) {
                origin(name(TraceCode.SIMD + i) + ": returned or changed by " + callee + ", which is not in the trace, at line " + line.number + used(need));
            }
        }
    }

    private void step(TraceLine line) {
        TraceCode code = line.code;
        boolean moves = code.memory != null && (code.isLoad() || code.isStore() || code.isAtomic());
        boolean used = false;
        List<String> sources = new ArrayList<>();

        String base = moves && code.writesBack() ? code.memoryParts().get(0) : null;
        List<String> results = code.results();
        // A value that is loaded over its own base register wins, as [x0], #8 cannot be combined with that
        for (int i = 0; i < results.size(); i++) {
            int register = TraceCode.register(results.get(i));
            Need need = registers.remove(register);
            if (need == null) {
                continue;
            }
            Long written = register >= TraceCode.SIMD ? null : TraceLine.value(line.after, results.get(i));
            if (!check(register, need, written, line)) {
                continue;
            }
            used = true;
            if (moves && !code.isExclusiveStore()) {
                // the trace leaves out what ldr x3, [x1], #8 loads
                load(line, i, written != null ? written : need.value, written != null ? 64 : need.bits);
            } else if (!code.isExclusiveStore()) {
                Integer flags = TraceLine.flags(line.before);
                sources.addAll(code.sources(flags == null ? null : code.condition(flags)));
            }
        }
        if (base != null) {
            Need need = registers.remove(TraceCode.register(base));
            if (need != null && check(TraceCode.register(base), need, TraceLine.value(line.after, base), line)) {
                used = true;
                sources.add(base);
                sources.addAll(TraceCode.names(code.operands.get(code.operands.size() - 1).equals(code.memory) ? "" : code.operands.get(code.operands.size() - 1)));
            }
        }
        if (code.setsFlags()) {
            Need need = registers.remove(TraceCode.FLAGS);
            Integer flags = TraceLine.flags(line.after);
            if (need != null && check(TraceCode.FLAGS, need, flags == null ? null : Long.valueOf(flags), line)) {
                used = true;
                sources.addAll(code.sources(null));
            }
        }
        if (code.kind == TraceCode.Kind.CALL && registers.containsKey(30)) {
            Need need = registers.remove(30);
            used = check(30, need, line.next(), line);
        }
        boolean stored = !memory.isEmpty() && (code.isStore() || code.isAtomic() || "dc".equals(code.mnemonic)) && store(line, sources);
        used |= stored;
        if (!used) {
            return;
        }
        if (moves) {
            if (code.indexRegister() != null) { // the position in a table says more than the table
                sources.add(code.indexRegister());
            }
            if (followAddresses) {
                sources.add(code.memoryParts().get(0));
            }
        }
        for (String source : sources) {
            need(source, line);
        }
        if (sources.isEmpty() && (!moves || stored)) {
            constants.add(line.address + " " + code.text);
        }
        stepCount++;
        if (steps.size() < maxSteps) {
            steps.add(line.number + " " + target.describe(line.address) + " \"" + code.text + "\"" + line.before + (line.after.isEmpty() ? "" : " =>" + line.after));
        }
    }

    /** The register number i of a load was needed: its memory is needed now. */
    private void load(TraceLine line, int i, Long loaded, int bits) {
        List<TraceLine.Access> accesses = new ArrayList<>();
        for (TraceLine.Access access : line.accesses(true)) {
            if (!access.write) {
                accesses.add(access);
            }
        }
        if (accesses.isEmpty()) {
            origin(line.code.operands.get(0) + show(loaded) + ": loaded in line " + line.number + " from an address that the trace does not tell");
            return;
        }
        boolean mixed = line.code.mnemonic.matches("ld[2-4]r?"); // each register gets a part of every element
        for (int n = 0; n < accesses.size(); n++) {
            if (n != Math.min(i, accesses.size() - 1) && !mixed) {
                continue;
            }
            TraceLine.Access access = accesses.get(n);
            for (int b = 0; b < access.size; b++) {
                Long value = loaded == null || b >= bits / 8 ? null : Long.valueOf(loaded >>> 8 * b & 255);
                memory.putIfAbsent(access.address + b, new Need(value, 8, line.number, left));
            }
        }
    }

    /** Whether the instruction wrote any of the needed memory. */
    private boolean store(TraceLine line, List<String> sources) {
        TraceCode code = line.code;
        List<TraceLine.Access> writes = new ArrayList<>();
        for (TraceLine.Access access : line.accesses(true)) {
            if (access.write) {
                writes.add(access);
            }
        }
        List<String> data = "dc".equals(code.mnemonic) ? new ArrayList<>() : code.dataRegisters();
        boolean used = false, plain = !code.isAtomic() && !code.mnemonic.matches("st[2-4]");
        for (int n = 0; n < writes.size(); n++) {
            TraceLine.Access access = writes.get(n);
            String register = plain && n < data.size() ? data.get(n) : null;
            boolean known = register != null && TraceCode.register(register) < TraceCode.SIMD;
            Long value = data.isEmpty() ? Long.valueOf(0) : known ? TraceLine.value(line.before, register) : null;
            boolean needed = false;
            StringBuilder changed = new StringBuilder();
            long changedAt = 0;
            for (int b = 0; b < access.size; b++) {
                Need need = memory.remove(access.address + b);
                if (need == null) {
                    continue;
                }
                if (value != null && need.value != null && need.value != (value >>> 8 * (b & 7) & 255)) {
                    changedAt = changed.length() == 0 ? access.address + b : changedAt;
                    changed.append(String.format("%02x", need.value));
                } else {
                    needed = true;
                    if (need.left != left && (value == null || need.value == null)) {
                        unsure.put(access.address + b, line.number);
                    }
                    if (code.isAtomic() && !code.mnemonic.startsWith("swp")) { // the new value depends on the old one
                        Long old = TraceLine.value(line.after, code.results().get(0));
                        memory.put(access.address + b, new Need(old == null ? null : Long.valueOf(old >>> 8 * b & 255), 8, line.number, left));
                    }
                }
            }
            if (changed.length() > 0) {
                origin("0x" + Long.toHexString(changedAt) + " = " + changed + text(changed) + ": written outside of the trace, after line " + line.number);
            }
            if (needed) {
                used = true;
                if (register != null) {
                    sources.add(register);
                } else {
                    sources.addAll(data);
                }
            }
        }
        return used;
    }

    /** " \"abc\"" if the bytes are text, or nothing. */
    private static String text(CharSequence hex) {
        StringBuilder text = new StringBuilder(" \"");
        for (int i = 0; i + 1 < hex.length(); i += 2) {
            char c = (char) (hex.charAt(i) == '?' ? 0 : Integer.parseInt(hex.subSequence(i, i + 2).toString(), 16));
            if (c < 32 || c >= 127 || hex.length() < 4) {
                return "";
            }
            text.append(c);
        }
        return text.append('"').toString();
    }

    private void printUnsure() {
        long begin = 0, last = 0, from = 0, to = 0;
        for (Map.Entry<Long, Long> entry : unsure.entrySet()) {
            long address = entry.getKey(), line = entry.getValue();
            if (from != 0 && address != last + 1) {
                unsure(begin, last, from, to);
                from = 0;
            }
            if (from == 0) {
                begin = address;
                from = to = line;
            }
            from = Math.min(from, line);
            to = Math.max(to, line);
            last = address;
        }
        if (from != 0) {
            unsure(begin, last, from, to);
        }
    }

    private void unsure(long begin, long last, long from, long to) {
        origin("0x" + Long.toHexString(begin) + ", " + (last - begin + 1) + " byte(s): UNSURE. Line " + from + (from == to ? "" : " to " + to) +
                " wrote this, but code outside of the trace ran after that and may have changed it");
    }

    /** What is left, in ranges. Scattered parts of a table in a module are one entry. */
    private void printMemory(String reason) {
        List<Long> group = new ArrayList<>();
        for (Long address : new ArrayList<>(memory.keySet())) {
            if (!group.isEmpty() && address - group.get(group.size() - 1) > TABLE_GAP) {
                printTable(group, reason);
                group.clear();
            }
            if (target.describe(address).contains("+0x")) {
                group.add(address);
            }
        }
        printTable(group, reason);
        long begin = 0, last = 0;
        List<Need> bytes = new ArrayList<>();
        for (Map.Entry<Long, Need> entry : memory.entrySet()) {
            if (!bytes.isEmpty() && entry.getKey() != last + 1) {
                printRange(begin, bytes, reason);
                bytes.clear();
            }
            begin = bytes.isEmpty() ? entry.getKey() : begin;
            last = entry.getKey();
            bytes.add(entry.getValue());
        }
        if (!bytes.isEmpty()) {
            printRange(begin, bytes, reason);
        }
        memory.clear();
    }

    private void printTable(List<Long> addresses, String reason) {
        int parts = 1;
        for (int i = 1; i < addresses.size(); i++) {
            parts += addresses.get(i) == addresses.get(i - 1) + 1 ? 0 : 1;
        }
        if (parts > 3) {
            long first = addresses.get(0), last = addresses.get(addresses.size() - 1);
            origin(addresses.size() + " byte(s) in " + parts + " places from 0x" + Long.toHexString(first) + " " + target.describe(first) +
                    " to 0x" + Long.toHexString(last) + ": " + reason);
            addresses.forEach(memory::remove);
        }
    }

    private void printRange(long begin, List<Need> bytes, String reason) {
        StringBuilder hex = new StringBuilder();
        for (Need need : bytes.subList(0, Math.min(32, bytes.size()))) {
            hex.append(need.value == null ? "??" : String.format("%02x", need.value));
        }
        String name = target.describe(begin), address = "0x" + Long.toHexString(begin);
        origin(address + (name.equals(address) ? "" : " " + name) + ", " + bytes.size() + " byte(s) = " + hex + (bytes.size() > 32 ? "..." : "") +
                text(hex) + ": " + reason + used(bytes.get(0)));
    }
}
