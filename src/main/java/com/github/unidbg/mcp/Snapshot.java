package com.github.unidbg.mcp;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.MemoryMap;
import com.github.unidbg.thread.Task;
import com.github.unidbg.thread.ThreadDispatcher;
import unicorn.UnicornConst;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * LOCAL EXTENSION: the memory, mappings and registers of an emulator between two calls.
 * Not included is what unidbg keeps in Java: JNI objects, open files and signal handlers.
 */
final class Snapshot {

    static final long MAX_SIZE = 512L << 20;
    private static final int CHUNK = 1 << 20; // read in parts: restoring must not run out of Java memory halfway

    private static final class Region {
        final long base;
        final long size;
        final int prot;
        final boolean reserved;
        final boolean anonymous;
        byte[] data;

        Region(long base, long size, int prot, boolean reserved, boolean anonymous) {
            this.base = base;
            this.size = size;
            this.prot = prot;
            this.reserved = reserved;
            this.anonymous = anonymous;
        }
    }

    interface CodeListener {
        void changed(long begin, long end);
    }

    private final Emulator<?> emulator;
    private final Backend backend;
    private final Memory memory;
    private final TreeMap<Long, Region> regions;
    private final Set<Long> listed;
    private final List<Module> modules;
    private final long mmapBase;
    private final long brk;
    private final long stackPoint;
    private final long context;

    /** The emulator must be idle, and no breakpoint instruction may be in its code. */
    Snapshot(Emulator<?> emulator) {
        this.emulator = emulator;
        backend = emulator.getBackend();
        memory = emulator.getMemory();
        if (emulator.getThreadDispatcher().getTaskCount() != 0) {
            throw new IllegalStateException("the library has threads of its own, which cannot be saved");
        }
        regions = currentRegions();
        listed = new HashSet<>(maps().keySet());
        long size = size();
        if (size > MAX_SIZE) {
            throw new IllegalStateException("the emulator uses " + (size >> 20) + " MiB, more than the limit of " + (MAX_SIZE >> 20) + " MiB");
        }
        // Allocate in Java: Dynarmic's mem_read crashes when there is not enough Java memory for its result
        for (Region region : regions.values()) {
            region.data = new byte[region.reserved ? 0 : (int) region.size];
        }
        for (Region region : regions.values()) {
            for (int start = 0; start < region.data.length; start += CHUNK) {
                int length = Math.min(CHUNK, region.data.length - start);
                System.arraycopy(backend.mem_read(region.base + start, length), 0, region.data, start, length);
            }
        }
        modules = new ArrayList<>(memory.getLoadedModules());
        mmapBase = (Long) get("mmapBaseAddress");
        brk = (Long) get("brk");
        stackPoint = memory.getStackPoint();
        context = backend.context_alloc();
        backend.context_save(context);
    }

    long size() {
        return regions.values().stream().filter(region -> !region.reserved).mapToLong(region -> region.size).sum();
    }

    int count() {
        return regions.size();
    }

    void close() {
        backend.context_free(context);
    }

    /** Everything the emulated code can write to. unidbg does not list the brk heap and the stack among the mappings. */
    private TreeMap<Long, Region> currentRegions() {
        TreeMap<Long, Region> found = new TreeMap<>(Long::compareUnsigned);
        for (MemoryMap map : memory.getMemoryMap()) {
            found.put(map.base, new Region(map.base, map.size, map.prot, map.reserved, map.anonymous));
        }
        int readWrite = UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE;
        long end = (Long) get("brk");
        if (end > HEAP_BASE) {
            found.putIfAbsent(HEAP_BASE, new Region(HEAP_BASE, end - HEAP_BASE, readWrite, false, true));
        }
        long stackSize = (long) Memory.STACK_SIZE_OF_MAIN_PAGE * emulator.getPageSize(); // the rest is for threads, and there are none
        long stack = Memory.STACK_BASE - stackSize;
        found.putIfAbsent(stack, new Region(stack, stackSize, readWrite, false, true));
        return found;
    }

    private static final long HEAP_BASE = 0x8048000; // AndroidElfLoader.HEAP_BASE

    /** Checks what could make restoring impossible, before anything is changed. */
    void checkRestorable() {
        if (!modules.equals(new ArrayList<>(memory.getLoadedModules()))) {
            throw new IllegalStateException("libraries were loaded or unloaded since the snapshot");
        }
    }

    /** Returns what it undid. As when saving, no breakpoint instruction may be in the code. */
    String restore(CodeListener code) {
        dropThreads();
        int undone = 0;
        TreeMap<Long, Region> now = currentRegions();
        for (Region region : now.values()) {
            Region saved = regions.get(region.base);
            if (saved == null || saved.size != region.size || saved.reserved != region.reserved) {
                code.changed(region.base, region.base + region.size);
                if (!region.reserved) {
                    backend.mem_unmap(region.base, region.size);
                }
                undone++;
            }
        }
        Map<Long, MemoryMap> maps = maps();
        maps.clear();
        for (Region saved : regions.values()) {
            if (listed.contains(saved.base)) {
                maps.put(saved.base, saved.reserved ? MemoryMap.reserve(saved.base, saved.size) :
                        new MemoryMap(saved.base, saved.size, saved.prot, saved.anonymous));
            }
        }
        long changed = 0;
        int page = emulator.getPageSize();
        for (Region saved : regions.values()) {
            Region region = now.get(saved.base);
            boolean mapped = region != null && region.size == saved.size && region.reserved == saved.reserved;
            if (!saved.reserved) {
                if (!mapped) {
                    backend.mem_map(saved.base, saved.size, saved.prot);
                    undone++;
                } else if (region.prot != saved.prot) {
                    backend.mem_protect(saved.base, saved.size, saved.prot);
                    undone++;
                }
            }
            for (int start = 0; start < saved.data.length; start += CHUNK) {
                int length = Math.min(CHUNK, saved.data.length - start);
                byte[] data = mapped ? backend.mem_read(saved.base + start, length) : new byte[length];
                if (Arrays.equals(data, 0, length, saved.data, start, start + length)) {
                    continue;
                }
                for (int at = 0; at < length; at += page) {
                    int end = Math.min(at + page, length);
                    if (!Arrays.equals(data, at, end, saved.data, start + at, start + end)) {
                        long address = saved.base + start + at;
                        backend.mem_write(address, Arrays.copyOfRange(saved.data, start + at, start + end));
                        changed += end - at;
                        code.changed(address, address + end - at);
                    }
                }
            }
        }
        set("mmapBaseAddress", mmapBase);
        set("brk", brk);
        backend.context_restore(context);
        memory.setStackPoint(stackPoint);
        return (changed >> 10) + " KiB of changed memory" + (undone == 0 ? "" : ", " + undone + " changed mapping(s)");
    }

    /** Those created since: there were none when saving. */
    private void dropThreads() {
        ThreadDispatcher dispatcher = emulator.getThreadDispatcher();
        List<Task> tasks = new ArrayList<>(dispatcher.getTaskList());
        List<?> starting = (List<?>) field(dispatcher, "threadTaskList");
        for (Object task : starting) {
            tasks.add((Task) task);
        }
        dispatcher.getTaskList().clear();
        starting.clear();
        for (Task task : tasks) {
            task.destroy(emulator);
        }
    }

    @SuppressWarnings("unchecked")
    private Map<Long, MemoryMap> maps() {
        return (Map<Long, MemoryMap>) get("memoryMap");
    }

    private Object get(String name) {
        return field(memory, name);
    }

    private static Object field(Object owner, String name) {
        try {
            return find(owner, name).get(owner);
        } catch (IllegalAccessException e) {
            throw new IllegalStateException(e);
        }
    }

    private void set(String name, Object value) {
        try {
            find(memory, name).set(memory, value);
        } catch (IllegalAccessException e) {
            throw new IllegalStateException(e);
        }
    }

    /** unidbg offers no access to these. */
    private static Field find(Object owner, String name) {
        for (Class<?> type = owner.getClass(); type != null; type = type.getSuperclass()) {
            try {
                Field field = type.getDeclaredField(name);
                field.setAccessible(true);
                return field;
            } catch (NoSuchFieldException ignored) { // declared further up
            }
        }
        throw new IllegalStateException("no field " + name);
    }
}
