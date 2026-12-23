package com.github.unidbg.mcp;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.TraceHook;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.unwind.Unwinder;

import java.io.BufferedOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * LOCAL EXTENSION: records executed instructions to a file, in unidbg's text format or as KernelTrace .ktr.
 * unidbg's tracers do the recording, but this hook drives them, so that it can stop at a limit: they can only be
 * unhooked from inside their own callback otherwise.
 */
final class TraceFile implements CodeHook {

    private static final int HOT_SPOTS = 8;

    private static final class Hit {
        final int size;
        long count;

        Hit(int size) {
            this.size = size;
        }
    }

    private final Emulator<?> emulator;
    private final File file;
    private final long limit;
    private final TraceHook recorder;
    private final PrintStream text;
    private final Map<Long, Hit> hits = new TreeMap<>(Long::compareUnsigned);
    private UnHook unHook;
    private long count;
    private boolean limited;
    private String error;
    private long lastAddress = -1;
    private long revisited = -1;

    /** Records [begin, end]. For ktr, that must be the executable part of the module. */
    TraceFile(Emulator<?> emulator, long begin, long end, Module ktrModule, long limit) throws IOException {
        this.emulator = emulator;
        this.limit = limit;
        file = createFile(ktrModule == null ? ".txt" : ".ktr"); // readable by this user only
        if (ktrModule == null) {
            text = new PrintStream(new BufferedOutputStream(Files.newOutputStream(file.toPath()), 1 << 16));
            recorder = emulator.traceCode(begin, end);
            recorder.setRedirect(text);
        } else {
            text = null;
            recorder = emulator.traceKtr(ktrModule, file);
        }
        ((CodeHook) recorder).detach();
        emulator.getBackend().hook_add_new(this, begin, end, emulator);
    }

    private static File createFile(String suffix) throws IOException {
        String directory = System.getenv("UNIDBG_TRACE_DIR");
        if (directory == null || directory.isEmpty()) {
            return Files.createTempFile("unidbg-trace-", suffix).toFile();
        }
        Path path = Files.createDirectories(Paths.get(directory).toAbsolutePath());
        return Files.createTempFile(path, "unidbg-trace-", suffix).toFile();
    }

    File getFile() {
        return file;
    }

    @Override
    public void hook(Backend backend, long address, int size, Object user) {
        boolean again = address == revisited && address == lastAddress;
        if (again || address != revisited) {
            revisited = -1;
        }
        if (again || error != null) {
            return;
        }
        if (count >= limit) {
            limited = true;
            return;
        }
        try {
            ((CodeHook) recorder).hook(backend, address, size, user);
        } catch (RuntimeException e) { // such as a full disk; the call itself can go on
            error = String.valueOf(e.getMessage());
            return;
        }
        count++;
        lastAddress = address;
        hits.computeIfAbsent(address, key -> new Hit(size)).count++;
    }

    /**
     * The instruction we are paused at will be visited again: record it once. Its first visit may still reach this hook,
     * as the breakpoint's hook can come first.
     */
    void revisit(long address) {
        revisited = address;
    }

    @Override
    public void onAttach(UnHook unHook) {
        this.unHook = unHook;
    }

    @Override
    public void detach() {
        if (unHook != null) {
            unHook.unhook();
            unHook = null;
        }
    }

    /** Closes the file and describes it. */
    String finish() {
        detach();
        try {
            if (text != null && text.checkError()) {
                error = "cannot write the file";
            }
            recorder.stopTrace();
        } catch (RuntimeException e) {
            error = String.valueOf(e.getMessage());
        }
        if (count == 0 && error == null) {
            discard();
            return "Trace: nothing in the range was executed, so there is no file.\n";
        }
        StringBuilder sb = new StringBuilder();
        sb.append("Trace: ").append(file).append(" (").append(count).append(" instructions at ").append(hits.size())
                .append(" addresses, ").append(file.length()).append(" bytes)\n");
        if (error != null) {
            sb.append("The trace is INCOMPLETE: ").append(error).append('\n');
        } else if (limited) {
            sb.append("The trace is INCOMPLETE: it stopped at max_instructions. The call went on.\n");
        }
        sb.append("Most executed:\n");
        for (HotSpot spot : hotSpots()) {
            sb.append("  ").append(describe(spot.begin)).append(": ").append(spot.instructions).append(" instruction(s), ")
                    .append(spot.count).append(" time(s)\n");
        }
        return sb.toString();
    }

    /** Closes the file and deletes it. */
    void discard() {
        detach();
        try {
            recorder.stopTrace();
        } catch (RuntimeException ignored) {
        }
        try {
            Files.deleteIfExists(file.toPath());
        } catch (IOException ignored) {
        }
    }

    /** Consecutive instructions executed equally often. */
    private static final class HotSpot {
        final long begin;
        final long count;
        int instructions;

        HotSpot(long begin, long count) {
            this.begin = begin;
            this.count = count;
        }
    }

    private List<HotSpot> hotSpots() {
        List<HotSpot> spots = new ArrayList<>();
        HotSpot spot = null;
        long next = -1;
        for (Map.Entry<Long, Hit> entry : hits.entrySet()) {
            Hit hit = entry.getValue();
            if (spot == null || entry.getKey() != next || hit.count != spot.count) {
                spot = new HotSpot(entry.getKey(), hit.count);
                spots.add(spot);
            }
            spot.instructions++;
            next = entry.getKey() + hit.size;
        }
        spots.sort((a, b) -> Long.compare(b.count * b.instructions, a.count * a.instructions));
        return spots.subList(0, Math.min(HOT_SPOTS, spots.size()));
    }

    private String describe(long address) {
        Module module = emulator.getMemory().findModuleByAddress(address);
        if (module == null) {
            return "0x" + Long.toHexString(address);
        }
        String location = module.name + "+0x" + Long.toHexString(address - module.base);
        Symbol symbol = module.findClosestSymbolByAddress(address, false);
        if (symbol == null) {
            return location;
        }
        long offset = address - (emulator.is32Bit() ? symbol.getAddress() & ~1L : symbol.getAddress());
        return offset < 0 || offset > Unwinder.SYMBOL_SIZE ? location :
                location + " <" + symbol.getName() + (offset == 0 ? "" : "+0x" + Long.toHexString(offset)) + ">";
    }
}
