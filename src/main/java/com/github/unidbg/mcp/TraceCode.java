package com.github.unidbg.mcp;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * LOCAL EXTENSION: what an instruction in a text trace does, from its text. The registers that the trace lists with it
 * are not enough: Capstone also names some that the instruction leaves alone, and SIMD registers are missing.
 */
final class TraceCode {

    enum Kind {
        /** Goes on with the next instruction. */
        PLAIN,
        JUMP, CONDITIONAL, CALL,
        /** To an address in a register or from memory. */
        INDIRECT,
        RETURN
    }

    /** Registers by number: x0-x30, or r0-r15, then these. */
    static final int SP = 31, FLAGS = 32, SIMD = 40;
    static final int NONE = -1;

    final String text;
    final String mnemonic;
    final List<String> operands;
    final int size;
    final Kind kind;
    /** Of a direct jump or call, or -1. */
    final long target;
    /** The operand in square brackets, or null. */
    final String memory;
    final boolean thumb;
    /** Whatever an analysis keeps for this instruction. */
    Object note;

    private static final Set<String> CONDITIONS = new HashSet<>(Arrays.asList("eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc",
            "hi", "ls", "ge", "lt", "gt", "le", "al"));

    // Found when first asked for, as a trace repeats the same instructions
    private List<String> data, parts, results;
    private Boolean atomic, flags;
    private int elementSize;

    TraceCode(String text, int size, boolean is64Bit, boolean thumb) {
        this.text = text;
        this.thumb = thumb;
        this.size = size;
        int space = text.indexOf(' ');
        mnemonic = space < 0 ? text : text.substring(0, space);
        operands = space < 0 ? new ArrayList<>() : split(text.substring(space + 1));
        String memory = null;
        for (String operand : operands) {
            if (operand.startsWith("[")) {
                memory = operand;
            }
        }
        this.memory = memory;
        kind = is64Bit ? kind64() : kind32();
        String last = operands.isEmpty() ? "" : operands.get(operands.size() - 1);
        target = kind != Kind.PLAIN && last.startsWith("#") ? immediate(last) : -1;
    }

    /** At the commas outside of brackets. */
    private static List<String> split(String text) {
        List<String> parts = new ArrayList<>();
        int depth = 0, start = 0;
        for (int i = 0; i <= text.length(); i++) {
            char c = i == text.length() ? ',' : text.charAt(i);
            if (c == '[' || c == '{') {
                depth++;
            } else if (c == ']' || c == '}') {
                depth--;
            } else if (c == ',' && (depth == 0 || i == text.length())) {
                parts.add(text.substring(start, i).trim());
                start = i + 1;
            }
        }
        return parts;
    }

    private Kind kind64() {
        String m = mnemonic;
        if (m.equals("b")) return Kind.JUMP;
        if (m.startsWith("b.") || m.equals("cbz") || m.equals("cbnz") || m.equals("tbz") || m.equals("tbnz")) return Kind.CONDITIONAL;
        if (m.equals("bl") || m.startsWith("blr")) return Kind.CALL; // and blraa, ...
        if (m.equals("br") || m.startsWith("bra")) return Kind.INDIRECT;
        return m.equals("ret") || m.startsWith("reta") ? Kind.RETURN : Kind.PLAIN;
    }

    private Kind kind32() {
        String m = mnemonic.endsWith(".w") || mnemonic.endsWith(".n") ? mnemonic.substring(0, mnemonic.length() - 2) : mnemonic;
        String first = operands.isEmpty() ? "" : operands.get(0);
        if (m.equals("b")) return Kind.JUMP;
        if (m.equals("cbz") || m.equals("cbnz") || m.length() == 3 && m.startsWith("b") && CONDITIONS.contains(m.substring(1))) return Kind.CONDITIONAL;
        for (String name : new String[]{"blx", "bl", "bx"}) {
            if (m.startsWith(name) && (m.length() == name.length() || CONDITIONS.contains(m.substring(name.length())))) {
                return !name.equals("bx") ? Kind.CALL : first.equals("lr") ? Kind.RETURN : Kind.INDIRECT;
            }
        }
        if (m.equals("tbb") || m.equals("tbh")) return Kind.INDIRECT;
        if ((m.startsWith("pop") || m.startsWith("ldm")) && operands.get(operands.size() - 1).matches(".*\\bpc\\b.*")) return Kind.RETURN;
        if (first.equals("pc") && !m.startsWith("cmp") && !m.startsWith("st") && !m.startsWith("pld")) {
            return operands.size() == 2 && operands.get(1).equals("lr") ? Kind.RETURN : Kind.INDIRECT;
        }
        return Kind.PLAIN;
    }

    /** Such as #-0x10, #3 or 0x1234; 0 for anything else. */
    static long immediate(String operand) {
        String s = operand.startsWith("#") ? operand.substring(1) : operand;
        boolean negative = s.startsWith("-");
        if (negative) {
            s = s.substring(1);
        }
        try {
            long value = s.startsWith("0x") ? Long.parseUnsignedLong(s.substring(2), 16) : Long.parseLong(s);
            return negative ? -value : value;
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    boolean isLoad() {
        return mnemonic.startsWith("ld") || mnemonic.startsWith("pop") || mnemonic.startsWith("vld");
    }

    boolean isStore() {
        return mnemonic.startsWith("st") || mnemonic.startsWith("push") || mnemonic.startsWith("vst");
    }

    /** The number of a register, for either architecture, or NONE for anything else and for the zero register. */
    static int register(String name) {
        switch (name) {
            case "sp":
            case "wsp":
                return SP;
            case "fp":
                return 29;
            case "lr":
                return 30;
            case "ip":
                return 12;
            case "sb":
                return 9;
            case "sl":
                return 10;
            case "nzcv":
            case "cpsr":
                return FLAGS;
            default:
        }
        if (name.length() < 2 || name.length() > 3) {
            return NONE;
        }
        int number = 0;
        for (int i = 1; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c < '0' || c > '9') {
                return NONE;
            }
            number = number * 10 + c - '0';
        }
        char kind = name.charAt(0);
        if (kind == 'x' || kind == 'w' || kind == 'r') {
            return number <= 30 ? number : NONE;
        }
        return number <= 31 && "vqdshb".indexOf(kind) >= 0 ? SIMD + number : NONE;
    }

    /** All registers of an operand, as they are written there without a lane or arrangement. */
    static List<String> names(String operand) {
        List<String> names = new ArrayList<>();
        int start = -1;
        for (int i = 0; i <= operand.length(); i++) {
            char c = i == operand.length() ? ' ' : operand.charAt(i);
            if (Character.isLetterOrDigit(c) || c == '#' || c == '_') {
                if (start < 0) {
                    start = i;
                }
                continue;
            }
            if (start >= 0) {
                String name = operand.substring(start, i);
                if (register(name) != NONE) {
                    names.add(name);
                }
                start = -1;
            }
        }
        // {v0.16b - v3.16b}
        if (names.size() == 2 && operand.startsWith("{") && operand.contains("-")) {
            int first = register(names.get(0)) - SIMD, last = register(names.get(1)) - SIMD;
            names.clear();
            for (int i = first; ; i = i + 1 & 31) {
                names.add("v" + i);
                if (i == last) break;
            }
        }
        return names;
    }

    // From here on for 64-bit code only.

    /** Atomic operations that read and write memory in one instruction. */
    boolean isAtomic() {
        if (atomic == null) {
            atomic = mnemonic.matches("(ldadd|ldclr|ldeor|ldset|ldsmax|ldsmin|ldumax|ldumin|swp|cas).*");
        }
        return atomic;
    }

    /** stxr and its variants begin with a register that tells whether they succeeded. */
    boolean isExclusiveStore() {
        return mnemonic.matches("stl?x[rp][bh]?");
    }

    /** The registers that a load fills or a store takes its data from. */
    List<String> dataRegisters() {
        if (data != null) {
            return data;
        }
        List<String> names = new ArrayList<>();
        for (int i = isExclusiveStore() ? 1 : 0; i < operands.size() && !operands.get(i).startsWith("["); i++) {
            names.addAll(names(operands.get(i)));
            if (names(operands.get(i)).isEmpty() && operands.get(i).matches("[xw]zr")) {
                names.add(operands.get(i));
            }
        }
        data = names;
        return names;
    }

    /** How many bytes a load or store moves for each of its data registers. */
    int elementSize() {
        if (elementSize == 0) {
            elementSize = findElementSize();
        }
        return elementSize;
    }

    private int findElementSize() {
        String m = mnemonic;
        String first = operands.isEmpty() ? "" : operands.get(isExclusiveStore() ? 1 : 0);
        if (first.startsWith("{")) {
            int dot = first.indexOf('.');
            String arrangement = first.substring(dot + 1).split("[^0-9a-z]")[0];
            char unit = arrangement.isEmpty() ? 'd' : arrangement.charAt(arrangement.length() - 1);
            int bytes = unit == 'b' ? 1 : unit == 'h' ? 2 : unit == 's' ? 4 : 8;
            boolean one = first.endsWith("]") || m.matches("ld[1-4]r");
            return one || arrangement.length() < 2 ? bytes : bytes * Integer.parseInt(arrangement.substring(0, arrangement.length() - 1));
        }
        char kind = first.isEmpty() ? 'x' : first.charAt(0);
        if (kind == 'q') return 16;
        if (kind == 'd') return 8;
        if (kind == 's' && !first.equals("sp")) return 4;
        if (kind == 'h') return 2;
        if (kind == 'b') return 1;
        if (m.endsWith("sw")) return 4;
        if (m.endsWith("b")) return 1;
        if (m.endsWith("h")) return 2;
        return kind == 'w' ? 4 : 8;
    }

    /** The parts of [base, index, extend #shift]. */
    List<String> memoryParts() {
        if (parts != null) {
            return parts;
        }
        String inner = memory.substring(1, memory.indexOf(']'));
        parts = new ArrayList<>();
        for (String part : inner.split(",")) {
            parts.add(part.trim());
        }
        return parts;
    }

    /** The register that is added to the base, or null. */
    String indexRegister() {
        if (memory == null) {
            return null;
        }
        List<String> parts = memoryParts();
        return parts.size() > 1 && register(parts.get(1)) != NONE ? parts.get(1) : null;
    }

    /** The base register is changed too: [x0, #8]! or [x0], #8. */
    boolean writesBack() {
        return memory != null && (memory.endsWith("!") || !operands.get(operands.size() - 1).equals(memory));
    }

    /** The first operand is also read, although it looks like a result only. */
    private boolean keepsPart() {
        return operands.get(0).endsWith("]") || mnemonic.matches("movk|bf.*|ins|f?ml[as]|fml[as]l.*|[us]ml[as]l2?|sqdml[as]l2?|[us]?dot|usdot|sudot|[us]mmla|" +
                "bsl|bit|bif|sri|sli|[us]r?sra|[us]abal?2?|[us]adalp|tbx|.*n2|aes[ed]|sha1(c|p|m|su.)|sha256.*|sha512.*|sm3(part|ss|tt).*|sm4e|suqadd|usqadd|" +
                "pac[id].*|aut[id].*|xpac[id]");
    }

    /** Sets no register, or none that this knows of. */
    private boolean hasNoResult() {
        return kind != Kind.PLAIN || operands.isEmpty() || mnemonic.matches("svc|nop|hint|bti|dmb|dsb|isb|prfm|prfum|dc|ic|msr|clrex|brk|yield|sys|tlbi|at");
    }

    boolean setsFlags() {
        if (flags == null) {
            flags = findSetsFlags();
        }
        return flags;
    }

    private boolean findSetsFlags() {
        return mnemonic.matches("cmp|cmn|tst|ccmp|ccmn|f?cmpe?|fccmpe?|adds|subs|ands|bics|adcs|sbcs|negs|ngcs");
    }

    private boolean onlySetsFlags() {
        return mnemonic.matches("cmp|cmn|tst|ccmp|ccmn|fcmpe?|fccmpe?");
    }

    /** The registers it changes, except the base of a load or store that writes back, and the flags. */
    List<String> results() {
        if (results == null) {
            results = findResults();
        }
        return results;
    }

    private List<String> findResults() {
        if (isExclusiveStore()) {
            return names(operands.get(0));
        }
        if (isStore() || hasNoResult() || onlySetsFlags()) {
            return new ArrayList<>();
        }
        if (isAtomic()) {
            return names(operands.get(mnemonic.startsWith("cas") ? 0 : 1));
        }
        return isLoad() ? dataRegisters() : names(operands.get(0));
    }

    /**
     * What the results of anything but a load or store are computed from.
     * @param condition whether the instruction's condition holds, or null if unknown
     */
    List<String> sources(Boolean condition) {
        List<String> names = new ArrayList<>();
        if (mnemonic.equals("mrs") || hasNoResult()) {
            return names;
        }
        boolean select = mnemonic.matches("f?csel|csinc|csinv|csneg");
        if (select && condition != null) {
            return names(operands.get(condition ? 1 : 2));
        }
        for (int i = onlySetsFlags() || keepsPart() ? 0 : 1; i < operands.size(); i++) {
            names.addAll(names(operands.get(i)));
        }
        if (select || mnemonic.matches("csetm?|adcs?|sbcs?|ngcs?|f?ccm[pn]e?|c(inc|inv|neg)")) {
            names.add("nzcv");
        }
        return names;
    }

    /** Whether the last operand, a condition, holds with these flags (N, Z, C, V from bit 3 down). */
    Boolean condition(int flags) {
        String name = operands.isEmpty() ? "" : operands.get(operands.size() - 1);
        boolean n = (flags & 8) != 0, z = (flags & 4) != 0, c = (flags & 2) != 0, v = (flags & 1) != 0;
        switch (name) {
            case "eq": return z;
            case "ne": return !z;
            case "hs": case "cs": return c;
            case "lo": case "cc": return !c;
            case "mi": return n;
            case "pl": return !n;
            case "vs": return v;
            case "vc": return !v;
            case "hi": return c && !z;
            case "ls": return !c || z;
            case "ge": return n == v;
            case "lt": return n != v;
            case "gt": return !z && n == v;
            case "le": return z || n != v;
            default: return null;
        }
    }
}
