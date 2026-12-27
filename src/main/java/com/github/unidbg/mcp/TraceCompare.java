package com.github.unidbg.mcp;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * LOCAL EXTENSION: finds where two text traces of the same code take different paths, and where different data comes in.
 * The idea comes from AndroidDecryptHub (MIT).
 */
final class TraceCompare {

    /** How far to look ahead for the place where the paths meet again. */
    private static final int WINDOW = 20_000;
    /** So many equal instructions in a row count as the same path. */
    private static final int MATCH = 6;
    private static final int MAX_ROWS = 10;
    private static final int MAX_MEMORY = 1 << 22;

    /** One of the traces, with the lines that were read ahead. */
    private final class Side {
        final TraceLog log;
        final List<TraceLine> ahead = new ArrayList<>();
        int at;
        long count;
        boolean ended;

        Side(TraceLog log) {
            this.log = log;
        }

        TraceLine peek(int n) throws IOException {
            if (at > WINDOW) {
                ahead.subList(0, at).clear();
                at = 0;
            }
            while (!ended && ahead.size() <= at + n) {
                TraceLine line = log.next();
                if (line == null) {
                    ended = true;
                } else {
                    ahead.add(line);
                }
            }
            return at + n < ahead.size() ? ahead.get(at + n) : null;
        }

        void advance(int n) {
            at += n;
            count += n;
        }

        /** The addresses of the lines from n on. Behind the end they are 0, so that two ends match. */
        List<Long> path(int n) throws IOException {
            List<Long> path = new ArrayList<>(MATCH);
            for (int i = 0; i < MATCH; i++) {
                TraceLine line = peek(n + i);
                path.add(line == null ? 0 : line.address);
            }
            return path;
        }
    }

    private static final class Row {
        String text;
        long count = 1;
    }

    private final TraceSummary.Target target;
    private final Side a, b;
    private final boolean is64Bit;
    /** What holds different values by now. */
    private final Set<Integer> registers = new HashSet<>();
    private final Set<Long> memory = new HashSet<>();
    /** Registers that were loaded from the same memory, but whose value only shows when they are used. */
    private final Map<Integer, TraceLine[]> untold = new HashMap<>();
    private final Map<Long, Row> paths = new LinkedHashMap<>(), entries = new LinkedHashMap<>();
    private long same, changed;
    private boolean lost;

    private TraceCompare(TraceLog a, TraceLog b, TraceSummary.Target target) {
        this.a = new Side(a);
        this.b = new Side(b);
        this.target = target;
        is64Bit = a.is64Bit;
    }

    static String of(TraceLog a, TraceLog b, TraceSummary.Target target) throws IOException {
        if (a.is64Bit != b.is64Bit) {
            throw new IOException("one trace is of 64-bit code, the other of 32-bit code");
        }
        return new TraceCompare(a, b, target).run();
    }

    private String run() throws IOException {
        TraceLine last = null, otherLast = null;
        while (true) {
            TraceLine x = a.peek(0), y = b.peek(0);
            if (x == null && y == null) {
                break;
            }
            if (x != null && y != null && x.address == y.address) {
                data(x, y);
                last = x;
                otherLast = y;
                same++;
                a.advance(1);
                b.advance(1);
                continue;
            }
            if (a.log.isTimeOver()) { // both have the same deadline
                break;
            }
            int[] skip = meet();
            Row row = paths.get(last == null ? 0L : last.address);
            if (row != null) {
                row.count++;
            } else {
                row = new Row();
                row.text = describe(last, otherLast, x, y, skip);
                paths.put(last == null ? 0L : last.address, row);
            }
            if (skip == null) {
                lost = true;
                break;
            }
            skip(a, skip[0]);
            skip(b, skip[1]);
        }
        while (a.peek(0) != null) { // only to count them
            a.advance(1);
        }
        while (b.peek(0) != null) {
            b.advance(1);
        }
        return print();
    }

    /** How many instructions each side runs until they are together again, or null. */
    private int[] meet() throws IOException {
        for (int window = 100; window < WINDOW; window *= 10) { // mostly it is near
            int[] near = meet(window);
            if (near != null) {
                return near;
            }
        }
        return meet(WINDOW);
    }

    private int[] meet(int window) throws IOException {
        Map<List<Long>, Integer> places = new HashMap<>();
        for (int n = 0; n <= window; n++) {
            places.putIfAbsent(b.path(n), n);
            if (b.peek(n) == null) {
                break;
            }
        }
        int[] best = null;
        for (int n = 0; n <= window && (best == null || n < best[0] + best[1]); n++) {
            Integer other = places.get(a.path(n));
            if (other != null && (best == null || n + other < best[0] + best[1])) {
                best = new int[]{n, other};
            }
            if (a.peek(n) == null) {
                break;
            }
        }
        return best;
    }

    private String place(TraceLine line) {
        return line == null ? "the end" : target.describe(line.address);
    }

    private String describe(TraceLine last, TraceLine otherLast, TraceLine x, TraceLine y, int[] skip) throws IOException {
        StringBuilder sb = new StringBuilder();
        if (last == null) {
            sb.append("at the start");
        } else {
            sb.append("after ").append(place(last)).append(" \"").append(last.code.text).append('"');
            sb.append(", line ").append(last.number).append(" in A with").append(values(last.before)).append(", line ").append(otherLast.number)
                    .append(" in B with").append(values(otherLast.before));
        }
        sb.append(": A goes on at ").append(place(x)).append(", B at ").append(place(y));
        if (skip == null) {
            return sb.append(". They do not meet again within ").append(WINDOW).append(" instructions").toString();
        }
        if (a.peek(skip[0]) == null && b.peek(skip[1]) == null) {
            return sb.append(". They do not meet again: A ends after ").append(skip[0]).append(" instruction(s), B after ").append(skip[1]).toString();
        }
        return sb.append(". They meet again after ").append(skip[0]).append(" instruction(s) in A and ").append(skip[1]).append(" in B").toString();
    }

    private static String values(String list) {
        return list.isEmpty() ? " no registers read" : list;
    }

    /** Whatever only one side did makes a difference. */
    private void skip(Side side, int count) throws IOException {
        for (int i = 0; i < count; i++) {
            TraceLine line = side.peek(i);
            mark(line, true);
            for (TraceLine.Access access : line.accesses(is64Bit)) {
                mark(access, access.write);
            }
        }
        side.advance(count);
    }

    private void mark(TraceLine line, boolean differs) {
        if (is64Bit) {
            for (String register : line.code.results()) {
                mark(register, differs);
            }
            if (line.code.setsFlags()) {
                mark("nzcv", differs);
            }
        }
        if (line.after.contains("N=")) {
            mark("nzcv", differs);
        }
        for (String register : TraceLine.registers(line.after)) {
            mark(register.substring(0, register.indexOf('=')), differs);
        }
    }

    private void mark(String register, boolean differs) {
        int number = TraceCode.register(register);
        if (differs) {
            registers.add(number);
        } else {
            registers.remove(number);
        }
    }

    private void mark(TraceLine.Access access, boolean differs) {
        if (!differs && memory.isEmpty() || !access.write) {
            return;
        }
        for (int i = 0; i < access.size && memory.size() < MAX_MEMORY; i++) {
            if (differs) {
                memory.add(access.address + i);
            } else {
                memory.remove(access.address + i);
            }
        }
    }

    /** The same instruction on both sides. */
    private void data(TraceLine x, TraceLine y) {
        boolean sameBefore = x.before.equals(y.before), sameAfter = x.after.equals(y.after);
        if (sameBefore && sameAfter && registers.isEmpty() && memory.isEmpty() && !x.code.writesBack()) {
            return;
        }
        if (!sameBefore || !sameAfter) {
            changed++;
        }
        if (!sameBefore) {
            List<String> of = TraceLine.registers(x.before), other = TraceLine.registers(y.before);
            for (int i = 0; i < Math.min(of.size(), other.size()); i++) {
                String register = of.get(i).substring(0, of.get(i).indexOf('='));
                // Capstone says of some instructions that they read the register they set
                if (!of.get(i).equals(other.get(i)) && !registers.contains(TraceCode.register(register)) && isRead(x.code, register)) {
                    TraceLine[] loads = untold.remove(TraceCode.register(register));
                    if (loads != null) {
                        entry(loads[0], loads[1], "different memory: " + of.get(i) + " in A, " + other.get(i) + " in B, with" + loads[0].before + " in both");
                    } else {
                        entry(x, y, register + " was set outside of the traces, or before: " + of.get(i) + " in A, " + other.get(i) + " in B");
                    }
                    mark(register, true);
                }
            }
        }
        boolean load = x.code.isLoad();
        boolean known = load && readsDifferentMemory(x);
        if (sameBefore && !sameAfter) {
            if (!known && load) {
                entry(x, y, "different memory:" + x.after + " in A," + y.after + " in B" + (x.before.isEmpty() ? "" : ", with" + x.before + " in both"));
            } else if (!known && !readsDifference(x.code)) {
                entry(x, y, "different result:" + x.after + " in A," + y.after + " in B, with" + values(x.before) + " in both");
            }
        }
        boolean stores = x.code.isStore();
        if (stores) {
            boolean differs = !sameBefore || readsDifference(x.code);
            for (TraceLine.Access access : x.accesses(is64Bit)) {
                mark(access, differs);
            }
            if (!sameBefore) {
                for (TraceLine.Access access : y.accesses(is64Bit)) {
                    mark(access, true);
                }
            }
        }
        // SIMD registers have no values in the trace: they differ if what they are made of does.
        boolean differs = !sameAfter;
        if (is64Bit && !differs && !x.code.results().isEmpty() && TraceCode.register(x.code.results().get(0)) >= TraceCode.SIMD) {
            differs = !sameBefore || readsDifference(x.code);
            differs |= readsDifferentMemory(x);
        }
        if (!x.after.isEmpty() || differs || is64Bit) {
            mark(x, differs);
        }
        if (is64Bit) {
            for (String register : x.code.results()) {
                untold.remove(TraceCode.register(register));
            }
            for (String register : x.untold()) {
                if (known || !sameBefore) {
                    mark(register, true);
                } else {
                    untold.put(TraceCode.register(register), new TraceLine[]{x, y});
                }
            }
        }
    }

    private boolean readsDifferentMemory(TraceLine line) {
        for (TraceLine.Access access : memory.isEmpty() ? new ArrayList<TraceLine.Access>() : line.accesses(is64Bit)) {
            for (int i = 0; i < access.size; i++) {
                if (!access.write && memory.contains(access.address + i)) {
                    return true;
                }
            }
        }
        return false;
    }

    private boolean isRead(TraceCode code, String register) {
        if (is64Bit) {
            List<String> read = new ArrayList<>(code.isLoad() ? new ArrayList<>() : code.isStore() ? code.dataRegisters() : code.sources(null));
            if (code.memory != null) {
                read.addAll(TraceCode.names(code.memory));
            }
            if (code.kind != TraceCode.Kind.PLAIN) {
                for (String operand : code.operands) {
                    read.addAll(TraceCode.names(operand));
                }
            }
            int number = TraceCode.register(register);
            return read.stream().anyMatch(name -> TraceCode.register(name) == number);
        }
        return !register.equals(code.operands.isEmpty() ? "" : code.operands.get(0)) || !code.mnemonic.matches("mov[^tk]*|ldr.*|mvn.*|adr.*");
    }

    /** SIMD registers and flags among the operands, whose values the trace does not have. */
    private boolean readsDifference(TraceCode code) {
        for (String operand : code.operands) {
            for (String name : TraceCode.names(operand)) {
                if (TraceCode.register(name) >= TraceCode.SIMD && (registers.contains(TraceCode.register(name)) || !code.isStore())) {
                    return true;
                }
            }
        }
        return false;
    }

    private void entry(TraceLine x, TraceLine y, String text) {
        Row row = entries.get(x.address);
        if (row != null) {
            row.count++;
            return;
        }
        row = new Row();
        row.text = place(x) + " \"" + x.code.text + "\", line " + x.number + " in A, " + y.number + " in B: " + text;
        entries.put(x.address, row);
    }

    private static void print(StringBuilder sb, String title, Map<Long, Row> rows) {
        sb.append(title).append('\n');
        int shown = 0;
        for (Row row : rows.values()) {
            if (++shown > MAX_ROWS) {
                sb.append("  and at ").append(rows.size() - MAX_ROWS).append(" more instructions\n");
                break;
            }
            sb.append("  ").append(row.text).append(row.count > 1 ? ". " + row.count + " times in all, this is the first" : "").append('\n');
        }
    }

    private String print() {
        StringBuilder sb = new StringBuilder();
        sb.append("A has ").append(a.count).append(" instructions, B has ").append(b.count).append(". ").append(same).append(" are on the same path, ")
                .append(changed).append(" of these with different values.\n");
        if (a.log.isLate() || b.log.isLate()) {
            sb.append("INCOMPLETE: reading took too long, the rest is left out.\n");
        }
        if (paths.isEmpty()) {
            sb.append("Both take the same path.\n");
        } else {
            print(sb, "Different paths:", paths);
        }
        if (lost) {
            sb.append("INCOMPLETE: nothing after that was compared.\n");
        }
        if (entries.isEmpty()) {
            sb.append(same == 0 ? "" : changed == 0 ? "All values are the same.\n" : "All different values follow from the different paths.\n");
        } else {
            print(sb, "Different data comes in at:", entries);
        }
        return sb.toString();
    }
}
