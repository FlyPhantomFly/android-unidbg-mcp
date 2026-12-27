package com.github.unidbg.mcp;

import java.io.IOException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * LOCAL EXTENSION: finds the structure in a text trace: loops, calls, dispatchers, lookup tables and known constants.
 * The idea of the last three comes from AndroidDecryptHub (MIT).
 */
final class TraceSummary {

    /** What the emulator knows about an address. */
    interface Target {
        /** Its name, such as libc.so+0x1234 &lt;strlen&gt;. */
        String describe(long address);

        /** Up to size bytes from there, or fewer. */
        byte[] read(long address, int size);
    }

    private static final int MAX_ROWS = 10;
    private static final int MAX_DISTINCT = 4096;
    private static final int MAX_DEPTH = 100_000;
    private static final int SEQUENCE = 48;
    private static final int MAX_TABLES = 1 << 16;

    /** Counts for one instruction. */
    private static final class Stat {
        final long address;
        final TraceCode code;
        long count, last;
        Reads reads;
        Map<Long, Long> jumps;
        /** Indirect jumps that came next, with no other jump in between. */
        final Set<Long> chained = new HashSet<>();

        Stat(long address, TraceCode code) {
            this.address = address;
            this.code = code;
        }
    }

    /** What a load read. */
    private static final class Reads {
        long count, min, max, last, stride, sameStride;
        int size;
        /** Of a load with an index register. */
        Long base;
        Stat reader;
        final Set<Stat> readers = new HashSet<>();
        final Set<Long> distinct = new HashSet<>();
    }

    private static final class Loop {
        /** Its last instruction, which jumps back. */
        long last;
        long jumps;
    }

    private static final class Function {
        long count, instructions, outside;
        int active;
    }

    private static final class Frame {
        final long returnAddress, line;
        final long first;
        Function function;
        boolean begins = true;

        Frame(long returnAddress, long line, long first, Function function) {
            this.returnAddress = returnAddress;
            this.line = line;
            this.first = first;
            this.function = function;
        }
    }

    private static final class Constant {
        final Set<Long> numbers = new HashSet<>();
        long line;
        String place;
    }

    private final Target target;
    private final Map<Long, Stat> stats = new TreeMap<>(Long::compareUnsigned);
    private final Map<Long, Loop> loops = new HashMap<>();
    private final Map<Long, Function> functions = new LinkedHashMap<>();
    private final ArrayDeque<Frame> frames = new ArrayDeque<>();
    private final Map<TraceConstants.Name, Constant> constants = new LinkedHashMap<>();
    private final Map<String, Long> cryptoInstructions = new TreeMap<>();
    /** Pairs of jump and destination, in order, as long as there is room. */
    private final List<long[]> sequence = new ArrayList<>();
    /** What was read with an index register, by the base. */
    private final Map<Long, Reads> tables = new HashMap<>();
    private final Set<Long> written = new HashSet<>();
    /** Registers that were loaded, but their value only shows when they are used. */
    private final Map<String, TraceLine> untold = new HashMap<>();
    private boolean is64Bit;
    private long count;
    /** The indirect jump that led here, if there was no other jump since. */
    private Stat chosen;

    private TraceSummary(Target target) {
        this.target = target;
    }

    static String of(TraceLog log, Target target) throws IOException {
        return new TraceSummary(target).run(log);
    }

    private String run(TraceLog log) throws IOException {
        is64Bit = log.is64Bit;
        TraceLine line = log.next(), first = line, last = null;
        if (line == null) {
            throw new IOException("the trace holds no instructions");
        }
        while (line != null) {
            TraceLine next = log.next();
            add(line, next);
            last = line;
            line = next;
        }
        StringBuilder sb = new StringBuilder();
        sb.append(count).append(" instructions at ").append(stats.size()).append(" addresses, ").append(is64Bit ? 64 : 32).append("-bit, from ")
                .append(target.describe(first.address)).append(" (line ").append(first.number).append(") to ")
                .append(target.describe(last.address)).append(" (line ").append(last.number).append(")\n");
        if (log.isLate()) {
            sb.append("INCOMPLETE: reading took too long, the rest of the file is left out.\n");
        }
        if (log.skipped() > 0) {
            sb.append(log.skipped()).append(" line(s) could not be read and were left out.\n");
        }
        printLoops(sb);
        printFunctions(sb);
        printDispatchers(sb);
        printTables(sb);
        printConstants(sb);
        return sb.toString();
    }

    private void add(TraceLine line, TraceLine next) {
        count++;
        TraceCode code = line.code;
        Stat stat = (Stat) code.note;
        if (stat == null) { // also when code has changed: count that together
            stat = stats.computeIfAbsent(line.address, address -> new Stat(address, code));
            code.note = stat;
            if (code.mnemonic.matches("(aes|sha\\d|sm[34]|v?pmull|crc32).*")) {
                cryptoInstructions.putIfAbsent(code.mnemonic, 0L);
            }
        }
        stat.count++;
        if (!cryptoInstructions.isEmpty()) {
            cryptoInstructions.computeIfPresent(code.mnemonic, (name, n) -> n + 1);
        }
        if (code.isLoad() || code.isStore() || "dc".equals(code.mnemonic)) {
            access(stat, line);
        }
        if (!untold.isEmpty()) {
            for (String register : TraceLine.registers(line.before)) {
                TraceLine loaded = untold.remove(register.substring(0, register.indexOf('=')));
                if (loaded != null) {
                    constant(loaded, register);
                }
            }
        }
        if (code.isLoad() || code.mnemonic.startsWith("mov")) {
            for (String register : TraceLine.registers(line.after)) {
                constant(line, register);
            }
            if (is64Bit) {
                for (String register : line.untold()) {
                    untold.put(register, line);
                }
            }
        }
        if (code.kind != TraceCode.Kind.PLAIN) {
            transfer(stat, line, next);
        }
        stat.last = line.number;
    }

    private void access(Stat stat, TraceLine line) {
        List<TraceLine.Access> accesses = line.accesses(is64Bit);
        for (TraceLine.Access access : accesses) {
            if (access.write && written.size() < 1 << 20) {
                for (long part = access.address >> 4; part <= access.address + access.size - 1 >> 4; part++) {
                    written.add(part);
                }
            }
        }
        if (accesses.size() != 1 || accesses.get(0).write || stat.code.memory == null) {
            return;
        }
        long at = accesses.get(0).address;
        // Unrolled code reads one table with many instructions, so the base says more than the instruction
        Long base = stat.code.indexRegister() == null ? null : TraceLine.value(line.before, stat.code.memoryParts().get(0));
        Reads reads = base == null || !tables.containsKey(base) && tables.size() >= MAX_TABLES ? stat.reads : tables.get(base);
        if (reads == null) {
            reads = new Reads();
            if (base != null && tables.size() < MAX_TABLES) {
                tables.put(base, reads);
                reads.base = base;
            } else {
                stat.reads = reads;
            }
            reads.reader = stat;
            reads.min = reads.max = at;
            reads.size = accesses.get(0).size;
        } else {
            reads.sameStride += at - reads.last == reads.stride ? 1 : 0;
            reads.stride = at - reads.last;
        }
        reads.count++;
        reads.last = at;
        reads.min = Math.min(reads.min, at);
        reads.max = Math.max(reads.max, at);
        if (reads.distinct.size() < MAX_DISTINCT) {
            reads.distinct.add(at);
        }
        reads.readers.add(stat);
        reads.size = Math.max(reads.size, accesses.get(0).size);
    }

    private void constant(TraceLine line, String register) {
        long value = Long.parseUnsignedLong(register.substring(register.indexOf("=0x") + 3), 16);
        TraceConstants.Name name = TraceConstants.find(value);
        if (name != null) {
            Constant constant = constants.computeIfAbsent(name, key -> new Constant());
            if (constant.numbers.isEmpty()) {
                constant.line = line.number;
                constant.place = target.describe(line.address);
            }
            constant.numbers.add(value);
        }
    }

    private void transfer(Stat stat, TraceLine line, TraceLine next) {
        TraceCode code = line.code;
        Frame frame = frames.peek();
        Stat handlerOf = chosen;
        chosen = null;
        long to = next == null ? -1 : next.address;
        boolean returned = next != null && frame != null && to == frame.returnAddress;
        // The jump of a stub in the PLT: the function behind it is the one that was called
        if (frame != null && frame.begins && code.kind == TraceCode.Kind.INDIRECT && line.number - frame.line <= 5 && isStub(code)) {
            Long real = destination(line, returned ? -1 : to);
            if (real != null) {
                Function function = functions.computeIfAbsent(real, key -> new Function());
                move(frame, function, real != to); // what comes next may be a callback
            } else if (returned) {
                frame.function.outside++;
            }
        } else if (code.kind == TraceCode.Kind.INDIRECT && next != null && !returned &&
                (to != line.next() || Long.valueOf(to).equals(destination(line, -1)))) { // else a condition did not hold
            choice(stat, to);
            if (handlerOf != null) {
                handlerOf.chained.add(stat.address);
            }
            chosen = stat;
        }
        if (frame != null && code.kind != TraceCode.Kind.CONDITIONAL) {
            frame.begins = false;
        }
        if (returned) {
            frames.pop();
            leave(frame, line.number);
            return;
        }
        if (next == null) {
            return;
        }
        if (code.kind == TraceCode.Kind.CALL) {
            Long callee = destination(line, to == line.next() ? -1 : to);
            if (callee == null) {
                return;
            }
            Function function = functions.computeIfAbsent(callee, key -> new Function());
            function.count++;
            function.outside += callee != to ? 1 : 0;
            if (to != line.next() && frames.size() < MAX_DEPTH) {
                function.active++;
                frames.push(new Frame(line.next(), line.number, line.number + 1, function));
                if (code.target == -1) {
                    choice(stat, to);
                }
            }
            return;
        }
        if ((code.kind == TraceCode.Kind.JUMP || code.kind == TraceCode.Kind.CONDITIONAL) && to == code.target && to <= line.address) {
            Stat head = stats.get(to);
            if (head != null && (to == line.address || head.last >= (frame == null ? 0 : frame.first))) { // else a jump to a function further up
                Loop loop = loops.computeIfAbsent(to, key -> new Loop());
                loop.jumps++;
                loop.last = Math.max(loop.last, line.address);
            }
        }
    }

    private boolean isStub(TraceCode code) {
        String register = code.operands.isEmpty() ? "" : code.operands.get(0);
        return is64Bit ? "x16".equals(register) || "x17".equals(register) : "ip".equals(register) || "pc".equals(register);
    }

    /** The code that was called has turned out to be a stub. */
    private void move(Frame frame, Function real, boolean outside) {
        Function stub = frame.function;
        stub.count--;
        stub.active--;
        real.count++;
        real.active++;
        real.outside += outside ? 1 : 0;
        frame.function = real;
    }

    private void leave(Frame frame, long line) {
        if (--frame.function.active == 0) { // only the outermost of recursive calls
            frame.function.instructions += line - frame.line;
        }
    }

    /** Where it leads: not always to the instruction that comes next in the trace, which is used if nothing else is known. */
    private Long destination(TraceLine line, long next) {
        TraceCode code = line.code;
        if (code.target != -1) {
            return code.target;
        }
        Long value = code.operands.isEmpty() ? null : TraceLine.value(line.before, code.operands.get(0));
        return value != null ? Long.valueOf(is64Bit ? value : value & ~1L) : next == -1 ? null : Long.valueOf(next);
    }

    private void choice(Stat stat, long to) {
        if (stat.jumps == null) {
            stat.jumps = new HashMap<>();
        }
        if (stat.jumps.size() < MAX_DISTINCT || stat.jumps.containsKey(to)) {
            stat.jumps.merge(to, 1L, Long::sum);
        }
        if (sequence.size() < 1 << 16) {
            sequence.add(new long[]{stat.address, to});
        }
    }

    private static <T> List<T> top(Collection<T> all, java.util.function.ToLongFunction<T> weight) {
        List<T> sorted = new ArrayList<>(all);
        sorted.sort((a, b) -> Long.compare(weight.applyAsLong(b), weight.applyAsLong(a)));
        return sorted.subList(0, Math.min(MAX_ROWS, sorted.size()));
    }

    private static void more(StringBuilder sb, int all) {
        if (all > MAX_ROWS) {
            sb.append("  and ").append(all - MAX_ROWS).append(" more\n");
        }
    }

    private void printLoops(StringBuilder sb) {
        if (loops.isEmpty()) {
            sb.append("Loops: none\n");
            return;
        }
        Map<Long, Long> instructions = new HashMap<>();
        Map<Long, Integer> sizes = new HashMap<>();
        for (Map.Entry<Long, Loop> loop : loops.entrySet()) {
            long sum = 0;
            int size = 0;
            for (Stat stat : ((TreeMap<Long, Stat>) stats).subMap(loop.getKey(), true, loop.getValue().last, true).values()) {
                sum += stat.count;
                size++;
            }
            instructions.put(loop.getKey(), sum);
            sizes.put(loop.getKey(), size);
        }
        sb.append("Loops, by the instructions executed in them (without calls):\n");
        for (Map.Entry<Long, Loop> loop : top(loops.entrySet(), entry -> instructions.get(entry.getKey()))) {
            long rounds = stats.get(loop.getKey()).count, entries = rounds - loop.getValue().jumps;
            sb.append("  ").append(target.describe(loop.getKey())).append(" to 0x").append(Long.toHexString(loop.getValue().last)).append(": ")
                    .append(rounds).append(" rounds");
            if (entries > 1) {
                sb.append(" in ").append(entries).append(" runs");
            }
            sb.append(", ").append(sizes.get(loop.getKey())).append(" instructions long, ").append(instructions.get(loop.getKey())).append(" executed\n");
        }
        more(sb, loops.size());
    }

    private void printFunctions(StringBuilder sb) {
        for (Frame frame : frames) { // still active at the end
            if (--frame.function.active == 0) {
                frame.function.instructions += count - frame.line + 1;
            }
        }
        functions.values().removeIf(function -> function.count <= 0);
        if (functions.isEmpty()) {
            sb.append("Calls: none\n");
            return;
        }
        sb.append("Calls, by the instructions executed until they returned:\n");
        for (Map.Entry<Long, Function> entry : top(functions.entrySet(), entry -> entry.getValue().instructions)) {
            Function function = entry.getValue();
            sb.append("  ").append(target.describe(entry.getKey())).append(": ").append(function.count).append(" call(s), ");
            if (function.outside == function.count) {
                sb.append("not in the trace\n");
            } else {
                sb.append(function.instructions).append(" instructions\n");
            }
        }
        more(sb, functions.size());
    }

    private static Long root(Map<Long, Long> parents, Long key) {
        while (!parents.get(key).equals(key)) {
            key = parents.get(key);
        }
        return key;
    }

    /**
     * Compilers copy the dispatcher of an interpreter into every handler. Jumps belong together that have a destination in
     * common, or lead straight from one to the other.
     */
    private void printDispatchers(StringBuilder sb) {
        Map<Long, Long> parents = new HashMap<>(), byDestination = new HashMap<>();
        for (Stat stat : stats.values()) {
            if (stat.jumps == null) {
                continue;
            }
            parents.put(stat.address, stat.address);
            for (Long to : stat.jumps.keySet()) {
                Long other = byDestination.putIfAbsent(to, stat.address);
                if (other != null) {
                    parents.put(root(parents, stat.address), root(parents, other));
                }
            }
        }
        for (Stat stat : stats.values()) {
            for (Long next : stat.chained) {
                parents.put(root(parents, stat.address), root(parents, next));
            }
        }
        Map<Long, List<Stat>> groups = new HashMap<>();
        for (Long address : parents.keySet()) {
            groups.computeIfAbsent(root(parents, address), key -> new ArrayList<>()).add(stats.get(address));
        }
        Map<Long, Map<Long, Long>> dispatchers = new HashMap<>();
        Map<Long, Long> jumps = new HashMap<>();
        for (Map.Entry<Long, List<Stat>> group : groups.entrySet()) {
            Map<Long, Long> destinations = new HashMap<>();
            long sum = 0;
            for (Stat stat : group.getValue()) {
                for (Map.Entry<Long, Long> jump : stat.jumps.entrySet()) {
                    destinations.merge(jump.getKey(), jump.getValue(), Long::sum);
                    sum += jump.getValue();
                }
            }
            if (destinations.size() >= 3 && sum >= 2L * destinations.size()) {
                dispatchers.put(group.getKey(), destinations);
                jumps.put(group.getKey(), sum);
            }
        }
        if (dispatchers.isEmpty()) {
            return;
        }
        sb.append("Dispatchers, which keep choosing between several places (an interpreter, flattened code or a switch in a loop):\n");
        for (Map.Entry<Long, Map<Long, Long>> dispatcher : top(dispatchers.entrySet(), entry -> jumps.get(entry.getKey()))) {
            List<Stat> sites = groups.get(dispatcher.getKey());
            sites.sort((a, b) -> Long.compare(b.count, a.count));
            sb.append("  ").append(jumps.get(dispatcher.getKey())).append(" jumps to ").append(dispatcher.getValue().size()).append(" places, from ")
                    .append(target.describe(sites.get(0).address)).append(" \"").append(sites.get(0).code.text).append('"');
            if (sites.size() > 1) {
                sb.append(" and ").append(sites.size() - 1).append(" more instruction(s)");
            }
            sb.append('\n');
            Map<Long, Integer> numbers = new HashMap<>();
            for (Map.Entry<Long, Long> to : top(dispatcher.getValue().entrySet(), Map.Entry::getValue)) {
                numbers.put(to.getKey(), numbers.size() + 1);
                sb.append("    ").append(numbers.size()).append(": ").append(target.describe(to.getKey())).append(", ").append(to.getValue()).append(" time(s)\n");
            }
            if (dispatcher.getValue().size() > MAX_ROWS) {
                sb.append("    and ").append(dispatcher.getValue().size() - MAX_ROWS).append(" more, ? below\n");
            }
            sb.append("    Order:");
            int shown = 0;
            for (long[] step : sequence) {
                if (parents.containsKey(step[0]) && root(parents, step[0]).equals(dispatcher.getKey())) {
                    if (++shown > SEQUENCE) {
                        sb.append(" ...");
                        break;
                    }
                    Integer number = numbers.get(step[1]);
                    sb.append(' ').append(number == null ? "?" : number.toString());
                }
            }
            sb.append('\n');
        }
        more(sb, dispatchers.size());
    }

    private boolean isWritten(Reads reads) {
        for (long part = reads.min >> 4; part <= reads.max + reads.size - 1 >> 4; part++) {
            if (written.contains(part)) {
                return true;
            }
        }
        return false;
    }

    private void printTables(StringBuilder sb) {
        List<Reads> all = new ArrayList<>(tables.values());
        for (Stat stat : stats.values()) {
            if (stat.reads != null) {
                all.add(stat.reads);
            }
        }
        Map<Reads, String> known = new HashMap<>();
        all.removeIf(reads -> {
            String contents = reads.base == null || reads.distinct.size() < 4 ? null : TraceConstants.table(target.read(reads.base, 1024));
            if (contents != null) {
                known.put(reads, contents);
                return false;
            }
            return reads.count < 16 || reads.distinct.size() < 8 || reads.sameStride * 5 >= reads.count * 4 || reads.max - reads.min > 1 << 16;
        });
        if (all.isEmpty()) {
            return;
        }
        sb.append("Memory read in no regular order, such as lookup tables:\n");
        for (Reads reads : top(all, reads -> known.containsKey(reads) ? Long.MAX_VALUE : reads.count)) {
            long begin = reads.base == null ? reads.min : reads.base;
            String name = target.describe(begin), address = "0x" + Long.toHexString(begin);
            sb.append("  ").append(address).append(name.equals(address) ? "" : " " + name).append(": ");
            if (known.containsKey(reads)) {
                sb.append(known.get(reads)).append(". ");
            }
            sb.append(reads.count).append(" reads at ").append(reads.distinct.size()).append(" places from 0x").append(Long.toHexString(reads.min))
                    .append(" to 0x").append(Long.toHexString(reads.max)).append(", ").append(reads.size).append(" byte(s) each, by ")
                    .append(target.describe(reads.reader.address)).append(" \"").append(reads.reader.code.text).append('"');
            if (reads.readers.size() > 1) {
                sb.append(" and ").append(reads.readers.size() - 1).append(" more");
            }
            sb.append(isWritten(reads) ? ". Also written in this trace, so it may be working memory\n" : "\n");
        }
        more(sb, all.size());
    }

    private void printConstants(StringBuilder sb) {
        boolean headline = false;
        boolean halves = !is64Bit && constants.entrySet().stream().anyMatch(entry -> entry.getKey().algorithm.equals(TraceConstants.SHA512_HALVES) &&
                entry.getValue().numbers.size() >= entry.getKey().needed);
        for (Map.Entry<TraceConstants.Name, Constant> entry : constants.entrySet()) {
            Constant constant = entry.getValue();
            if (constant.numbers.size() >= entry.getKey().needed && 
                    !(entry.getKey().algorithm.equals(TraceConstants.SHA512_HALVES) ? is64Bit : halves && entry.getKey().algorithm.startsWith("SHA-256"))) {
                sb.append(headline ? "" : "Known constants:\n").append("  ").append(entry.getKey().algorithm).append(": ").append(constant.numbers.size())
                        .append(" different, first at line ").append(constant.line).append(", ").append(constant.place).append('\n');
                headline = true;
            }
        }
        if (!cryptoInstructions.isEmpty()) {
            sb.append("Crypto instructions:");
            for (Map.Entry<String, Long> entry : cryptoInstructions.entrySet()) {
                sb.append(' ').append(entry.getKey()).append(" x").append(entry.getValue());
            }
            sb.append('\n');
        }
    }
}
