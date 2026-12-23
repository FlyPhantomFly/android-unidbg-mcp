package com.github.unidbg.mcp;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.util.Map;

/**
 * LOCAL EXTENSION: copies memory to and from files in one directory. The server has no login, so these tools must not
 * reach the rest of the disk.
 */
final class MemoryFile {

    static final int MAX_SIZE = 256 << 20;
    private static final int CHUNK = 1 << 20;

    interface Reader {
        /** The readable parts of a range by address. */
        Map<Long, byte[]> read(long address, int size);
    }

    interface Writer {
        void write(long address, byte[] data);
    }

    private MemoryFile() {
    }

    /** Where trace_to_file writes too. */
    static Path directory() throws IOException {
        String directory = System.getenv("UNIDBG_TRACE_DIR");
        Path path = Paths.get(directory == null || directory.isEmpty() ? System.getProperty("java.io.tmpdir") : directory).toAbsolutePath();
        return Files.isDirectory(path) ? path : Files.createDirectories(path); // createDirectories refuses a link to a directory
    }

    /** A new file that only this user can read. */
    static Path create(String prefix, String suffix) throws IOException {
        return Files.createTempFile(directory(), prefix, suffix);
    }

    /**
     * Saves [address, address + size) under the name, or an unused one if it is null. Memory that cannot be read becomes zeros.
     */
    static String save(Reader memory, long address, int size, String name) throws IOException {
        Path directory = directory();
        Path target = name == null ? null : directory.resolve(checkName(name));
        if (target != null && Files.exists(target)) {
            throw new FileAlreadyExistsException(target.toString());
        }
        Path file = create("unidbg-memory-", ".bin");
        long saved = 0;
        try {
            try (FileChannel channel = FileChannel.open(file, StandardOpenOption.WRITE)) {
                for (int done = 0; done < size; done += CHUNK) {
                    for (Map.Entry<Long, byte[]> part : memory.read(address + done, Math.min(CHUNK, size - done)).entrySet()) {
                        channel.position(part.getKey() - address);
                        writeFully(channel, part.getValue());
                        saved += part.getValue().length;
                    }
                }
                if (saved == 0) {
                    throw new IOException("nothing is mapped there");
                }
                if (channel.size() < size) { // it ends in unreadable memory
                    channel.position(size - 1);
                    writeFully(channel, new byte[1]);
                }
            }
            if (target != null) { // only now, so that a file with the name asked for is a complete one
                file = Files.move(file, target);
            }
        } catch (IOException | RuntimeException e) {
            Files.deleteIfExists(file);
            throw e;
        }
        return "Saved " + size + " bytes from 0x" + Long.toHexString(address) + " to " + file +
                (saved == size ? "" : "\n" + (size - saved) + " of them are not mapped and were saved as zeros.");
    }

    private static void writeFully(FileChannel channel, byte[] data) throws IOException {
        ByteBuffer buffer = ByteBuffer.wrap(data);
        while (buffer.hasRemaining()) {
            channel.write(buffer);
        }
    }

    private static String checkName(String name) throws IOException {
        try {
            Path path = Paths.get(name);
            if (!name.trim().isEmpty() && path.getNameCount() == 1 && !path.isAbsolute() && !".".equals(name) && !"..".equals(name)) {
                return name;
            }
        } catch (InvalidPathException ignored) { // refused below
        }
        throw new IOException("name must be a plain file name, without a directory");
    }

    /**
     * Copies size bytes from the offset of the file to the address, or the rest of the file if size is null.
     * @param checkTarget throws if the memory cannot take that many bytes
     */
    static String load(String name, long offset, Integer size, long address, Reader checkTarget, Writer memory) throws IOException {
        Path file = find(name);
        try (FileChannel channel = FileChannel.open(file, StandardOpenOption.READ)) {
            long rest = channel.size() - offset;
            if (offset < 0 || rest <= 0) {
                throw new IOException("the file has only " + channel.size() + " bytes");
            }
            long count = size == null ? rest : size;
            if (count > rest) {
                throw new IOException("only " + rest + " bytes are left in the file from there");
            }
            if (count > MAX_SIZE) {
                throw new IOException(count + " bytes are too many, the limit is " + MAX_SIZE + ". Load it in parts with offset and size");
            }
            checkMapped(checkTarget, address, (int) count);
            for (int done = 0; done < count; done += CHUNK) {
                ByteBuffer data = ByteBuffer.allocate((int) Math.min(CHUNK, count - done));
                while (data.hasRemaining()) {
                    if (channel.read(data, offset + done + data.position()) < 0) {
                        throw new IOException("the file became shorter meanwhile. " + done + " bytes were written");
                    }
                }
                memory.write(address + done, data.array());
            }
            return "Loaded " + count + " bytes from " + file + (offset == 0 ? "" : " at 0x" + Long.toHexString(offset)) + " to 0x" + Long.toHexString(address);
        }
    }

    /** Before writing anything, so that a load that fails changes nothing. */
    private static void checkMapped(Reader memory, long address, int size) throws IOException {
        for (int done = 0; done < size; done += CHUNK) {
            int chunk = Math.min(CHUNK, size - done);
            byte[] all = memory.read(address + done, chunk).get(address + done);
            if (all == null || all.length < chunk) {
                throw new IOException("0x" + Long.toHexString(address + done + (all == null ? 0 : all.length)) + " is not mapped. " +
                        size + " bytes are needed, nothing was written");
            }
        }
    }

    /** Links must not lead out of the directory either. The reply is the same for a file elsewhere, to not tell whether it exists. */
    private static Path find(String name) throws IOException {
        Path directory = directory();
        try {
            Path file = directory.resolve(name).toRealPath();
            if (file.startsWith(directory.toRealPath()) && Files.isRegularFile(file)) {
                return file;
            }
        } catch (IOException | InvalidPathException ignored) { // refused below
        }
        throw new IOException("there is no file " + name + " in " + directory + ", the only directory it may be in (UNIDBG_TRACE_DIR)");
    }
}
