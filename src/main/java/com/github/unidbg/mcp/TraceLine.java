package com.github.unidbg.mcp;

import java.util.ArrayList;
import java.util.List;

/** LOCAL EXTENSION: one instruction of a text trace, see {@link TraceLog}. */
final class TraceLine {

    /** Memory that the instruction read or wrote. */
    static final class Access {
        final boolean write;
        final long address;
        final int size;

        Access(boolean write, long address, int size) {
            this.write = write;
            this.address = address;
            this.size = size;
        }
    }

    /** In the file, from 1. */
    final long number;
    final long address;
    final TraceCode code;
    /** Its place in a module, such as libc.so+0x1234, or null. */
    final String place;
    /** Memory accesses, then the registers before the instruction. */
    final String before;
    /** The registers after it. Missing if something else than the following instruction came next. */
    final String after;

    TraceLine(long number, long address, TraceCode code, String place, String before, String after) {
        this.number = number;
        this.address = address;
        this.code = code;
        this.place = place;
        this.before = before;
        this.after = after;
    }

    /** The registers that it loaded without the trace giving the value, such as x3 for ldr x3, [x1], #8. Only for 64-bit code. */
    List<String> untold() {
        List<String> untold = new ArrayList<>();
        if (code.isLoad() && code.writesBack() && !after.isEmpty()) {
            for (String register : code.dataRegisters()) {
                if (TraceCode.register(register) < TraceCode.SIMD && value(after, register) == null) {
                    untold.add(register);
                }
            }
        }
        return untold;
    }

    long next() {
        return address + code.size;
    }

    /** The value of a register in one of the two lists, or null. The names are the ones of the instruction. */
    static Long value(String list, String register) {
        String name = "x29".equals(register) ? "fp" : "x30".equals(register) ? "lr" : register;
        for (int at = list.indexOf(name); at >= 0; at = list.indexOf(name, at + 1)) {
            int equals = at + name.length();
            if (at > 0 && list.charAt(at - 1) == ' ' && list.startsWith("=0x", equals)) {
                int end = list.indexOf(' ', equals);
                return Long.parseUnsignedLong(list.substring(equals + 3, end < 0 ? list.length() : end), 16);
            }
        }
        return "xzr".equals(name) || "wzr".equals(name) ? Long.valueOf(0) : null;
    }

    /** N, Z, C, V from bit 3 down, or null. */
    static Integer flags(String list) {
        int at = list.indexOf(": N=");
        if (at < 0 || list.length() < at + 20) {
            return null;
        }
        return (list.charAt(at + 4) - '0') << 3 | (list.charAt(at + 9) - '0') << 2 | (list.charAt(at + 14) - '0') << 1 | list.charAt(at + 19) - '0';
    }

    /** The names and values in one of the two lists, as "x0=0x1". */
    static List<String> registers(String list) {
        List<String> registers = new ArrayList<>();
        for (String part : list.split(" ")) {
            if (part.contains("=0x")) {
                registers.add(part);
            }
        }
        return registers;
    }

    /** The accesses that unidbg noted. It leaves out some instructions, such as ldrsw and ldaxr. */
    private List<Access> noted() {
        List<Access> accesses = new ArrayList<>();
        for (int at = before.indexOf('('); at >= 0; at = before.indexOf('(', at + 1)) {
            int end = before.indexOf(')', at);
            String[] parts = before.substring(at + 1, Math.max(at + 1, end)).split(" ");
            if (parts.length != 3 || !parts[1].startsWith("0x")) {
                break;
            }
            accesses.add(new Access("w".equals(parts[0]), Long.parseUnsignedLong(parts[1].substring(2), 16), Integer.parseInt(parts[2])));
        }
        return accesses;
    }

    /**
     * What a 32-bit instruction accessed, as far as unidbg noted it. Conditional ones are missing. Its addresses are wrong
     * for [r0, r1, lsl #2], where it forgets the shift, and for [pc, #8], where PC has to be 8 bytes ahead, or 4 in Thumb code.
     */
    private List<Access> accesses32() {
        List<Access> accesses = noted();
        if (accesses.size() != 1 || code.memory == null) {
            return accesses;
        }
        List<String> parts = code.memoryParts();
        Long base = "pc".equals(parts.get(0)) ? Long.valueOf(code.thumb ? address + 4 & -4 : address + 8) : value(before, parts.get(0));
        long offset = 0;
        if (parts.size() > 1) {
            boolean negative = parts.get(1).startsWith("-");
            String index = negative ? parts.get(1).substring(1) : parts.get(1);
            if (index.startsWith("#")) {
                offset = TraceCode.immediate(index);
            } else {
                Long value = value(before, index);
                String shift = parts.size() > 2 ? parts.get(2) : "lsl #0";
                if (value == null || !shift.startsWith("lsl #")) {
                    return accesses;
                }
                offset = value << TraceCode.immediate(shift.substring(4));
                offset = negative ? -offset : offset;
            }
        }
        if (base != null) {
            accesses.set(0, new Access(accesses.get(0).write, base + offset & 0xffffffffL, accesses.get(0).size));
        }
        return accesses;
    }

    List<Access> accesses(boolean is64Bit) {
        if (!is64Bit) {
            return accesses32();
        }
        List<Access> accesses = new ArrayList<>();
        if ("dc".equals(code.mnemonic) && "zva".equals(code.operands.get(0))) {
            Long at = value(before, code.operands.get(1));
            if (at != null) {
                accesses.add(new Access(true, at & -64, 64));
            }
            return accesses;
        }
        if (code.memory == null || !code.isLoad() && !code.isStore() && !code.isAtomic()) {
            return accesses;
        }
        Long address = memoryAddress();
        if (address == null) {
            return accesses;
        }
        int size = code.elementSize();
        int count = code.isAtomic() ? 1 : code.mnemonic.equals("ld1r") ? 1 : Math.max(1, code.dataRegisters().size());
        for (int i = 0; i < count; i++) {
            if (!code.isStore()) {
                accesses.add(new Access(false, address + (long) i * size, size));
            }
            if (!code.isLoad() || code.isAtomic()) {
                accesses.add(new Access(true, address + (long) i * size, size));
            }
        }
        return accesses;
    }

    private Long memoryAddress() {
        List<String> parts = code.memoryParts();
        Long base = value(before, parts.get(0));
        if (base == null || parts.size() < 2) {
            return base;
        }
        String index = code.indexRegister();
        if (index == null) {
            return base + TraceCode.immediate(parts.get(1));
        }
        Long value = value(before, index);
        if (value == null) {
            return null;
        }
        String extend = parts.size() > 2 ? parts.get(2) : "";
        if (extend.startsWith("sxtw")) {
            value = (long) value.intValue();
        }
        int shift = extend.indexOf('#');
        return base + (shift < 0 ? value : value << TraceCode.immediate(extend.substring(shift)));
    }
}
