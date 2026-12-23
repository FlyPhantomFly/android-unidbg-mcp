package com.github.unidbg.mcp;

import com.alibaba.fastjson.JSON;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.debugger.BreakPoint;
import com.github.unidbg.debugger.BreakPointCallback;
import com.github.unidbg.debugger.Debugger;
import com.github.unidbg.thread.Task;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.Arm64Const;
import unicorn.ArmConst;

import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * LOCAL EXTENSION: logs the calls of functions, with arguments and return value, while the code keeps running. A hook is
 * a breakpoint that does not stop, and so is each place that a hooked function returns to. The debugger knows one
 * breakpoint per address: where the user has one too, its callback calls {@link #hit}.
 */
final class CallHooks {

    private static final Logger log = LoggerFactory.getLogger(CallHooks.class);

    static final int MAX_CALLS = 10_000;
    private static final int MAX_STRING = 200;
    private static final Pattern TYPE = Pattern.compile("ptr|int|int64|str|float|double|(?:bytes|out):([1-9]\\d{0,2})");
    static final int MAX_BYTES = 256;

    static final class Hook {
        final long address;
        final String name;
        final List<String> argTypes;
        final String returnType;
        long calls;

        Hook(long address, String name, List<String> argTypes, String returnType) {
            this.address = address;
            this.name = name;
            this.argTypes = argTypes;
            this.returnType = returnType;
        }
    }

    private static final class Call {
        final long number;
        final Hook hook;
        final Task task;
        final long sp;
        final long returnAddress;
        final Map<Integer, Long> outputs = new LinkedHashMap<>(); // argument index and address
        String text;
        volatile String result;

        Call(long number, Hook hook, Task task, long sp, long returnAddress) {
            this.number = number;
            this.hook = hook;
            this.task = task;
            this.sp = sp;
            this.returnAddress = returnAddress;
        }
    }

    private final Emulator<?> emulator;
    private final McpTools tools;
    private final BreakPointCallback callback;
    /** By code address, as {@link #returns}. The HTTP threads read these two, so changes hold the lock of this object. */
    private final Map<Long, Hook> hooks = new LinkedHashMap<>();
    private final Deque<Call> calls = new ArrayDeque<>();
    private final Map<Long, Set<Hook>> returns = new HashMap<>();
    private final List<Call> open = new ArrayList<>();
    private final Set<Long> thumbReturns = new HashSet<>();
    private long total;
    private long reported;

    /** @param callback the one that {@link McpTools} gives breakpoints that are here only for a hook */
    CallHooks(Emulator<?> emulator, McpTools tools, BreakPointCallback callback) {
        this.emulator = emulator;
        this.tools = tools;
        this.callback = callback;
    }

    /** Returns an error, or null. */
    static String checkType(String type, boolean argument) {
        Matcher matcher = TYPE.matcher(type);
        if (matcher.matches() && (matcher.group(1) == null || Integer.parseInt(matcher.group(1)) <= MAX_BYTES) && (argument || !type.startsWith("out:"))) {
            return null;
        }
        return "Unknown type '" + type + "'. Use ptr, int, int64, str, float, double, bytes:N" + (argument ? " or out:N" : " or none") +
                ", with N in decimal, up to " + MAX_BYTES + ".";
    }

    boolean isOwn(BreakPoint breakPoint) {
        return breakPoint.getCallback() == callback;
    }

    /** Of a hook or a return, by its code address. */
    boolean isThumb(long code) {
        Hook hook = hooks.get(code);
        return hook != null ? (hook.address & 1) != 0 : thumbReturns.contains(code);
    }

    boolean isHooked(long code) {
        return hooks.containsKey(code);
    }

    void add(Hook hook) {
        long code = tools.codeAddress(hook.address);
        remove(code);
        synchronized (this) {
            hooks.put(code, hook);
        }
        try {
            restore(hook.address);
        } catch (RuntimeException e) {
            remove(code);
            throw e;
        }
    }

    boolean remove(long code) {
        Hook hook;
        synchronized (this) {
            hook = hooks.remove(code);
        }
        if (hook == null) {
            return false;
        }
        for (Iterator<Call> iterator = open.iterator(); iterator.hasNext(); ) {
            Call call = iterator.next();
            if (call.hook == hook) {
                call.result = "(hook removed before the return)";
                iterator.remove();
            }
        }
        List<Long> unused = new ArrayList<>();
        unused.add(code);
        returns.forEach((address, users) -> {
            if (users.remove(hook) && users.isEmpty()) {
                unused.add(address);
            }
        });
        for (long address : unused) {
            if (returns.containsKey(address) && returns.get(address).isEmpty()) {
                returns.remove(address);
            }
            BreakPoint breakPoint = emulator.attach().getBreakPoints().get(address);
            if (breakPoint != null && isOwn(breakPoint) && !needed(address)) {
                emulator.attach().removeBreakPoint(address);
            }
        }
        return true;
    }

    List<Long> addresses() {
        return new ArrayList<>(hooks.keySet());
    }

    private boolean needed(long code) {
        return hooks.containsKey(code) || returns.containsKey(code);
    }

    /** Sets the breakpoint for a hook or return at the address, odd for Thumb code, unless one is there. */
    void restore(long address) {
        long code = tools.codeAddress(address);
        Debugger debugger = emulator.attach();
        if (needed(code) && !debugger.getBreakPoints().containsKey(code)) {
            debugger.addBreakPoint(address, callback);
            tools.breakPointAdded(code);
        }
    }

    /** The code at the address is about to run. Called from native code: must not throw. */
    void hit(long code) {
        if (!needed(code)) {
            return;
        }
        try {
            Object running = emulator.getThreadDispatcher().getRunningTask();
            Task task = running instanceof Task ? (Task) running : null;
            long sp = tools.readSp();
            returned(task, code, sp);
            Hook hook = hooks.get(code);
            if (hook != null) {
                entered(hook, task, sp);
            }
        } catch (RuntimeException e) {
            log.warn("hook at 0x{} failed", Long.toHexString(code), e);
        }
    }

    private void entered(Hook hook, Task task, long sp) {
        long lr = register(emulator.is64Bit() ? Arm64Const.UC_ARM64_REG_LR : ArmConst.UC_ARM_REG_LR);
        Call call;
        synchronized (this) {
            hook.calls++;
            call = new Call(++total, hook, task, sp, tools.codeAddress(lr));
        }
        StringBuilder text = new StringBuilder(hook.name).append('(');
        Arguments arguments = new Arguments(sp);
        for (int i = 0; i < hook.argTypes.size(); i++) {
            String type = hook.argTypes.get(i);
            long value = arguments.next(type);
            text.append(i == 0 ? "" : ", ");
            if (type.startsWith("out:")) {
                text.append("0x").append(Long.toHexString(value));
                call.outputs.put(i, value);
            } else {
                text.append(format(type, value));
            }
        }
        text.append(") from ").append(location(lr & (emulator.is64Bit() ? -1L : ~1L)));
        if (task != null && !task.isMainThread()) {
            text.append(" [thread ").append(task.getId()).append(']');
        }
        call.text = text.toString();
        boolean watched = !"none".equals(hook.returnType);
        if (!watched) {
            call.result = "";
        } else if (call.returnAddress != emulator.getReturnAddress()) { // else the call from outside ends there: see callEnded
            try {
                returns.computeIfAbsent(call.returnAddress, key -> new HashSet<>()).add(hook);
                if (emulator.is32Bit() && (lr & 1) != 0) {
                    thumbReturns.add(call.returnAddress);
                }
                Debugger debugger = emulator.attach();
                if (!debugger.getBreakPoints().containsKey(call.returnAddress)) {
                    debugger.addBreakPoint(lr, callback);
                }
            } catch (RuntimeException e) { // LR holds no address of code
                returns.remove(call.returnAddress);
                call.result = "(no return address)";
                watched = false;
            }
        }
        if (watched) {
            open.add(call);
        }
        synchronized (this) {
            calls.add(call);
            if (calls.size() > MAX_CALLS) {
                calls.remove();
            }
        }
    }

    /** A function returns with the SP it was entered with. Frames below that are gone: left by longjmp or an exception. */
    private void returned(Task task, long code, long sp) {
        for (int i = open.size() - 1; i >= 0; i--) {
            Call call = open.get(i);
            if (call.task != task) {
                continue;
            }
            int order = Long.compareUnsigned(call.sp, sp);
            if (order == 0 && call.returnAddress == code) {
                finish(call);
                open.remove(i);
            } else if (order < 0) {
                call.result = NOT_RETURNED;
                open.remove(i);
            }
        }
    }

    private static final String NOT_RETURNED = "(did not return)";

    private void finish(Call call) {
        String type = call.hook.returnType;
        StringBuilder result = new StringBuilder("= ");
        long general = register(emulator.is64Bit() ? Arm64Const.UC_ARM64_REG_X0 : ArmConst.UC_ARM_REG_R0);
        if (emulator.is64Bit() && ("float".equals(type) || "double".equals(type))) {
            general = tools.readVector('D', 0).longValue();
        } else if (emulator.is32Bit() && ("double".equals(type) || "int64".equals(type))) {
            general |= register(ArmConst.UC_ARM_REG_R1) << 32;
        }
        result.append(format(type, general));
        call.outputs.forEach((index, address) -> result.append(", arg").append(index).append(" -> ")
                .append(bytes(address, Integer.parseInt(call.hook.argTypes.get(index).substring(4)))));
        call.result = result.toString();
    }

    /** A call from outside ended: with a return value in the registers, or not. */
    void callEnded(boolean returned) {
        List<Task> tasks = emulator.getThreadDispatcher().getTaskList();
        for (int i = open.size() - 1; i >= 0; i--) {
            Call call = open.get(i);
            boolean main = call.task == null || call.task.isMainThread();
            if (!main && tasks.contains(call.task)) {
                continue; // that thread goes on during the next call
            }
            if (main && returned && call.returnAddress == emulator.getReturnAddress()) {
                try {
                    finish(call);
                } catch (RuntimeException e) {
                    log.warn("reading a return value failed", e);
                }
            } else {
                call.result = NOT_RETURNED;
            }
            open.remove(i);
        }
    }

    /** For the result of a call: what the hooks logged since the last time, or null. */
    String summary() {
        long since = total - reported;
        long after = reported;
        reported = total;
        return since == 0 ? null : since + " hooked call(s) logged: read_hook_log after=" + after;
    }

    synchronized String describe(long after, int limit) {
        StringBuilder text = new StringBuilder();
        text.append(hooks.isEmpty() ? "No hooks.\n" : hooks.size() + " hook(s):\n");
        hooks.forEach((code, hook) -> text.append("0x").append(Long.toHexString(code)).append(' ').append(hook.name).append('(')
                .append(String.join(", ", hook.argTypes)).append(") -> ").append(hook.returnType).append("  ").append(hook.calls).append(" call(s)\n"));
        long first = total - calls.size() + 1;
        long last = after;
        int shown = 0;
        text.append(total).append(" call(s) logged");
        if (first > after + 1 && total > 0) {
            text.append(". Those before #").append(first).append(" are no longer kept");
        }
        text.append(".\n");
        for (Call call : calls) {
            if (call.number <= after) {
                continue;
            }
            if (shown++ == limit) {
                text.append("More follow: read_hook_log after=").append(last).append('\n');
                break;
            }
            last = call.number;
            String result = call.result;
            text.append('#').append(call.number).append(' ').append(call.text).append(' ').append(result == null ? "(not returned yet)" : result).append('\n');
        }
        return text.toString();
    }

    private long register(int id) {
        long value = emulator.getBackend().reg_read(id).longValue();
        return emulator.is64Bit() ? value : value & 0xffffffffL;
    }

    private String location(long address) {
        Module module = emulator.getMemory().findModuleByAddress(address);
        return address == emulator.getReturnAddress() ? "outside" :
                module == null ? "0x" + Long.toHexString(address) : module.name + "+0x" + Long.toHexString(address - module.base);
    }

    private String format(String type, long value) {
        switch (type) {
            case "int": return Integer.toString((int) value);
            case "int64": return Long.toString(value);
            case "float": return Float.toString(Float.intBitsToFloat((int) value));
            case "double": return Double.toString(Double.longBitsToDouble(value));
            default:
        }
        String pointer = "0x" + Long.toHexString(value);
        if (value == 0 || "ptr".equals(type)) {
            return pointer;
        }
        return pointer + ' ' + ("str".equals(type) ? string(value) : bytes(value, Integer.parseInt(type.substring(6))));
    }

    private String string(long address) {
        try {
            byte[] data = tools.readUpTo(address, MAX_STRING);
            int length = 0;
            while (length < data.length && data[length] != 0) {
                length++;
            }
            return JSON.toJSONString(new String(data, 0, length, StandardCharsets.UTF_8)) + (length == MAX_STRING ? "..." : "");
        } catch (RuntimeException e) {
            return "(unreadable)";
        }
    }

    private String bytes(long address, int size) {
        try {
            StringBuilder hex = new StringBuilder();
            byte[] data = tools.readUpTo(address, size);
            for (byte b : data) {
                hex.append(String.format("%02x", b));
            }
            return '[' + hex.toString() + (data.length < size ? "..." : "") + ']';
        } catch (RuntimeException e) {
            return "(unreadable)";
        }
    }

    /** The argument registers and the stack, as the procedure call standards of Android assign them. */
    private final class Arguments {
        private final long sp;
        private int general;
        private int floating;
        private int onStack;

        Arguments(long sp) {
            this.sp = sp;
        }

        long next(String type) {
            if (emulator.is64Bit()) {
                if ("float".equals(type) || "double".equals(type)) {
                    return floating < 8 ? tools.readVector('D', floating++).longValue() : stack(8);
                }
                return general < 8 ? register(Arm64Const.UC_ARM64_REG_X0 + general++) : stack(8);
            }
            boolean wide = "int64".equals(type) || "double".equals(type); // in an even pair of registers
            if (wide) {
                general += general & 1;
            }
            if (general >= 4) {
                return stack(wide ? 8 : 4);
            }
            long low = register(ArmConst.UC_ARM_REG_R0 + general++);
            return wide ? low | register(ArmConst.UC_ARM_REG_R0 + general++) << 32 : low;
        }

        private long stack(int size) {
            onStack = (onStack + size - 1) / size * size;
            byte[] data;
            try {
                data = emulator.getBackend().mem_read(sp + onStack, size);
            } catch (RuntimeException e) {
                return 0;
            }
            onStack += size;
            long value = 0;
            for (int i = size - 1; i >= 0; i--) {
                value = value << 8 | data[i] & 0xff;
            }
            return value;
        }
    }
}
