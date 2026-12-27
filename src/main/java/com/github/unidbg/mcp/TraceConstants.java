package com.github.unidbg.mcp;

import java.math.BigInteger;
import java.util.HashMap;
import java.util.Map;

/** LOCAL EXTENSION: numbers and tables that give away a well-known algorithm. */
final class TraceConstants {

    static final class Name {
        final String algorithm;
        /** So many different numbers of the algorithm must turn up before it is worth a mention. */
        final int needed;

        Name(String algorithm, int needed) {
            this.algorithm = algorithm;
            this.needed = needed;
        }
    }

    static final String SHA512_HALVES = "SHA-512, in halves of 32 bits";

    private static final Map<Long, Name> NUMBERS = new HashMap<>();

    static {
        add("MD5 or SHA-1 initial values", 3, 0x67452301L, 0xefcdab89L, 0x98badcfeL, 0x10325476L);
        add("SHA-1 round constants", 2, 0x5a827999L, 0x6ed9eba1L, 0x8f1bbcdcL, 0xca62c1d6L);
        long[] md5 = new long[64], sha256 = new long[64], sha512 = new long[80], sha256Start = new long[8], sha512Start = new long[8];
        for (int i = 0; i < 64; i++) {
            md5[i] = (long) Math.floor(Math.abs(Math.sin(i + 1)) * (1L << 32));
        }
        for (int i = 0, prime = 2; i < 80; prime++) {
            if (!BigInteger.valueOf(prime).isProbablePrime(20)) {
                continue;
            }
            sha512[i] = rootFraction(prime, 3);
            if (i < 64) {
                sha256[i] = sha512[i] >>> 32;
            }
            if (i < 8) {
                sha512Start[i] = rootFraction(prime, 2);
                sha256Start[i] = sha512Start[i] >>> 32;
            }
            i++;
        }
        add("MD5 round constants", 4, md5);
        add("SHA-256 initial values", 3, sha256Start);
        add("SHA-256 round constants", 4, sha256);
        add("SHA-512 initial values", 3, sha512Start);
        add("SHA-512 round constants", 4, sha512);
        // 32-bit code loads them in halves. The upper ones are those of SHA-256
        add(SHA512_HALVES, 3, low(sha512Start));
        add(SHA512_HALVES, 3, low(sha512));
        add("SM3 initial values", 3, 0x7380166fL, 0x4914b2b9L, 0x172442d7L, 0xda8a0600L, 0xa96f30bcL, 0x163138aaL, 0xe38dee4dL, 0xb0fb0e4eL);
        add("SM4 key constants", 3, 0xa3b1bac6L, 0x56aa3350L, 0x677d9197L, 0xb27022dcL);
        add("ChaCha or Salsa20 (\"expand 32-byte k\")", 3, 0x61707865L, 0x3320646eL, 0x79622d32L, 0x6b206574L);
        add("TEA, XTEA or XXTEA", 1, 0x9e3779b9L, 0x61c88647L);
        add("CRC-32 polynomial", 1, 0xedb88320L, 0x04c11db7L);
        add("CRC-32C polynomial", 1, 0x82f63b78L, 0x1edc6f41L);
        add("FNV hash", 1, 0x811c9dc5L, 0xcbf29ce484222325L, 0x100000001b3L);
        add("xxHash", 2, 0x9e3779b1L, 0x85ebca77L, 0xc2b2ae3dL, 0x27d4eb2fL, 0x165667b1L, 0x9e3779b185ebca87L, 0xc2b2ae3d27d4eb4fL);
        add("MurmurHash3", 2, 0xcc9e2d51L, 0x1b873593L, 0x85ebca6bL, 0xc2b2ae35L);
    }

    private TraceConstants() {
    }

    private static long[] low(long[] numbers) {
        long[] low = new long[numbers.length];
        for (int i = 0; i < low.length; i++) {
            low[i] = numbers[i] & 0xffffffffL;
        }
        return low;
    }

    private static void add(String algorithm, int needed, long... numbers) {
        Name name = new Name(algorithm, needed);
        for (long number : numbers) {
            NUMBERS.put(number, name);
        }
    }

    /** The first 64 bits of the fraction of a square or cube root. */
    static long rootFraction(int number, int degree) {
        BigInteger scaled = BigInteger.valueOf(number).shiftLeft(64 * degree), root = BigInteger.ZERO;
        for (int bit = 68; bit >= 0; bit--) {
            BigInteger larger = root.setBit(bit);
            if (larger.pow(degree).compareTo(scaled) <= 0) {
                root = larger;
            }
        }
        return root.longValue();
    }

    static Name find(long number) {
        return NUMBERS.get(number);
    }

    private static int multiply(int a, int b) { // in the field of AES
        int product = 0;
        for (; b != 0; b >>= 1, a = a << 1 ^ (a >> 7) * 0x11b) {
            product ^= (b & 1) * a;
        }
        return product;
    }

    static byte[] aesSbox(boolean inverse) {
        byte[] sbox = new byte[256], inverted = new byte[256];
        for (int i = 0; i < 256; i++) {
            int reciprocal = 0;
            while (i != 0 && multiply(i, reciprocal) != 1) {
                reciprocal++;
            }
            int value = 0x63;
            for (int turn = 0; turn < 5; turn++) {
                value ^= (reciprocal << turn | reciprocal >> 8 - turn) & 255;
            }
            sbox[i] = (byte) value;
            inverted[value] = (byte) i;
        }
        return inverse ? inverted : sbox;
    }

    private static long word(byte[] data, int index) {
        long value = 0;
        for (int i = 3; i >= 0; i--) {
            value = value << 8 | data[index * 4 + i] & 255;
        }
        return value;
    }

    /** @param data 1 KB from the start of the table, or 256 bytes if no more can be read */
    static String table(byte[] data) {
        if (data == null || data.length < 256) {
            return null;
        }
        byte[] sbox = aesSbox(false), inverse = aesSbox(true);
        boolean isSbox = true, isInverse = true;
        for (int i = 0; i < 256; i++) {
            isSbox &= data[i] == sbox[i];
            isInverse &= data[i] == inverse[i];
        }
        if (isSbox || isInverse) {
            return isSbox ? "AES S-box" : "inverse AES S-box";
        }
        if (data.length < 1024) {
            return null;
        }
        long polynomial = word(data, 128);
        boolean isCrc = polynomial > 0xffff;
        for (int i = 0; i < 256 && isCrc; i++) {
            long value = i;
            for (int bit = 0; bit < 8; bit++) {
                value = value >>> 1 ^ (value & 1) * polynomial;
            }
            isCrc = word(data, i) == value;
        }
        if (isCrc) {
            return "CRC-32 table, polynomial 0x" + Long.toHexString(polynomial);
        }
        // AES implementations with 1 KB tables: each entry holds the S-box value times 2, 1, 1 and 3 (or 14, 9, 13, 11), rotated.
        for (boolean decrypt : new boolean[]{false, true}) {
            int[] factors = decrypt ? new int[]{14, 9, 13, 11} : new int[]{2, 1, 1, 3};
            for (int order = 0; order < 8; order++) {
                boolean matches = true;
                for (int i = 0; i < 1024 && matches; i++) {
                    int factor = factors[(order < 4 ? i + order : 7 - (i & 3) + order) & 3];
                    matches = (data[i] & 255) == multiply((decrypt ? inverse : sbox)[i >> 2] & 255, factor);
                }
                if (matches) {
                    return "AES " + (decrypt ? "decryption" : "encryption") + " table";
                }
            }
        }
        return null;
    }
}
