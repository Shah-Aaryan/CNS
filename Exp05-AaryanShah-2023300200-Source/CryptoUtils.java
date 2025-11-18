import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import javax.crypto.spec.IvParameterSpec;

public class CryptoUtils {
    private static final SecureRandom random = new SecureRandom();
    
    // RSA Key Pair class
    public static class RSAKeyPair {
        public final RSAKey publicKey;
        public final RSAKey privateKey;
        
        public RSAKeyPair(RSAKey publicKey, RSAKey privateKey) {
            this.publicKey = publicKey;
            this.privateKey = privateKey;
        }
    }
    
    // RSA Key class
    public static class RSAKey {
        public final BigInteger n;
        public final BigInteger exponent;
        
        public RSAKey(BigInteger n, BigInteger exponent) {
            this.n = n;
            this.exponent = exponent;
        }
        
        public BigInteger[] toArray() {
            return new BigInteger[]{n, exponent};
        }
        
        public static RSAKey fromArray(BigInteger[] array) {
            return new RSAKey(array[0], array[1]);
        }
    }
    
    // Extended GCD algorithm
    private static BigInteger[] extendedGCD(BigInteger a, BigInteger b) {
        if (b.equals(BigInteger.ZERO)) {
            return new BigInteger[]{a, BigInteger.ONE, BigInteger.ZERO};
        }
        BigInteger[] result = extendedGCD(b, a.mod(b));
        BigInteger g = result[0];
        BigInteger x1 = result[1];
        BigInteger y1 = result[2];
        return new BigInteger[]{g, y1, x1.subtract(a.divide(b).multiply(y1))};
    }
    
    // Modular inverse
    private static BigInteger modInverse(BigInteger e, BigInteger phi) {
        BigInteger[] result = extendedGCD(e, phi);
        if (!result[0].equals(BigInteger.ONE)) {
            throw new RuntimeException("Modular inverse not possible");
        }
        return result[1].mod(phi);
    }
    
    // Miller-Rabin primality test
    private static boolean isPrime(BigInteger n, int k) {
        if (n.equals(BigInteger.valueOf(2)) || n.equals(BigInteger.valueOf(3))) {
            return true;
        }
        if (n.compareTo(BigInteger.ONE) <= 0 || n.mod(BigInteger.valueOf(2)).equals(BigInteger.ZERO)) {
            return false;
        }
        
        int s = 0;
        BigInteger r = n.subtract(BigInteger.ONE);
        while (r.mod(BigInteger.valueOf(2)).equals(BigInteger.ZERO)) {
            s++;
            r = r.divide(BigInteger.valueOf(2));
        }
        
        for (int i = 0; i < k; i++) {
            BigInteger a = new BigInteger(n.bitLength() - 1, random);
            a = a.add(BigInteger.valueOf(2));
            if (a.compareTo(n.subtract(BigInteger.ONE)) >= 0) {
                a = n.subtract(BigInteger.valueOf(2));
            }
            
            BigInteger x = a.modPow(r, n);
            if (x.equals(BigInteger.ONE) || x.equals(n.subtract(BigInteger.ONE))) {
                continue;
            }
            
            boolean composite = true;
            for (int j = 1; j < s; j++) {
                x = x.modPow(BigInteger.valueOf(2), n);
                if (x.equals(BigInteger.ONE)) {
                    return false;
                }
                if (x.equals(n.subtract(BigInteger.ONE))) {
                    composite = false;
                    break;
                }
            }
            if (composite) {
                return false;
            }
        }
        return true;
    }
    
    // Generate random prime candidate
    private static BigInteger generatePrimeCandidate(int bits) {
        while (true) {
            BigInteger val = new BigInteger(bits - 1, random);
            val = val.setBit(bits - 1); // Ensure it has the right bit length
            if (isPrime(val, 128)) {
                return val;
            }
        }
    }
    
    // Create RSA keypair
    public static RSAKeyPair createRSAKeyPair(int bits) {
        BigInteger p = generatePrimeCandidate(bits);
        BigInteger q = generatePrimeCandidate(bits);
        while (p.equals(q)) {
            q = generatePrimeCandidate(bits);
        }
        
        BigInteger n = p.multiply(q);
        BigInteger phi = p.subtract(BigInteger.ONE).multiply(q.subtract(BigInteger.ONE));
        BigInteger e = BigInteger.valueOf(65537);
        
        while (!e.gcd(phi).equals(BigInteger.ONE)) {
            e = e.add(BigInteger.valueOf(2));
        }
        
        BigInteger d = modInverse(e, phi);
        return new RSAKeyPair(new RSAKey(n, e), new RSAKey(n, d));
    }
    
    // RSA encrypt
    public static BigInteger rsaEncrypt(BigInteger message, RSAKey publicKey) {
        return message.modPow(publicKey.exponent, publicKey.n);
    }
    
    // RSA decrypt
    public static BigInteger rsaDecrypt(BigInteger ciphertext, RSAKey privateKey) {
        return ciphertext.modPow(privateKey.exponent, privateKey.n);
    }
    
    // RSA sign
    public static BigInteger rsaSign(String message, RSAKey privateKey) throws Exception {
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        byte[] hash = sha256.digest(message.getBytes());
        BigInteger hashedMessage = new BigInteger(1, hash);
        return hashedMessage.modPow(privateKey.exponent, privateKey.n);
    }
    
    // RSA verify
    public static boolean rsaVerify(BigInteger signature, String message, RSAKey publicKey) throws Exception {
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        byte[] hash = sha256.digest(message.getBytes());
        BigInteger hashedMessage = new BigInteger(1, hash);
        BigInteger decryptedSignature = signature.modPow(publicKey.exponent, publicKey.n);
        return decryptedSignature.equals(hashedMessage);
    }
    
    // Diffie-Hellman class
    public static class DiffieHellman {
        private final BigInteger prime;
        private final BigInteger generator;
        private final BigInteger privateKey;
        public final BigInteger publicKey;
        
        public DiffieHellman() {
            this(BigInteger.valueOf(23), BigInteger.valueOf(5));
        }
        
        public DiffieHellman(BigInteger prime, BigInteger generator) {
            this.prime = prime;
            this.generator = generator;
            this.privateKey = new BigInteger(prime.bitLength() - 1, random);
            this.publicKey = generator.modPow(privateKey, prime);
        }
        
        public BigInteger deriveSharedSecret(BigInteger otherPublicKey) {
            return otherPublicKey.modPow(privateKey, prime);
        }
        
        public BigInteger getPrime() { return prime; }
        public BigInteger getGenerator() { return generator; }
    }
    
    // AES S-Box
    private static final int[] S_BOX = {
        0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
        0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
        0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
        0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
        0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
        0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
        0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
        0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
        0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
        0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
        0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
        0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
        0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
        0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
        0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
        0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
    };
    
    // AES Inverse S-Box
    private static final int[] INV_S_BOX = {
        0x52,0x09,0x6A,0xD5,0x30,0x36,0xA5,0x38,0xBF,0x40,0xA3,0x9E,0x81,0xF3,0xD7,0xFB,
        0x7C,0xE3,0x39,0x82,0x9B,0x2F,0xFF,0x87,0x34,0x8E,0x43,0x44,0xC4,0xDE,0xE9,0xCB,
        0x54,0x7B,0x94,0x32,0xA6,0xC2,0x23,0x3D,0xEE,0x4C,0x95,0x0B,0x42,0xFA,0xC3,0x4E,
        0x08,0x2E,0xA1,0x66,0x28,0xD9,0x24,0xB2,0x76,0x5B,0xA2,0x49,0x6D,0x8B,0xD1,0x25,
        0x72,0xF8,0xF6,0x64,0x86,0x68,0x98,0x16,0xD4,0xA4,0x5C,0xCC,0x5D,0x65,0xB6,0x92,
        0x6C,0x70,0x48,0x50,0xFD,0xED,0xB9,0xDA,0x5E,0x15,0x46,0x57,0xA7,0x8D,0x9D,0x84,
        0x90,0xD8,0xAB,0x00,0x8C,0xBC,0xD3,0x0A,0xF7,0xE4,0x58,0x05,0xB8,0xB3,0x45,0x06,
        0xD0,0x2C,0x1E,0x8F,0xCA,0x3F,0x0F,0x02,0xC1,0xAF,0xBD,0x03,0x01,0x13,0x8A,0x6B,
        0x3A,0x91,0x11,0x41,0x4F,0x67,0xDC,0xEA,0x97,0xF2,0xCF,0xCE,0xF0,0xB4,0xE6,0x73,
        0x96,0xAC,0x74,0x22,0xE7,0xAD,0x35,0x85,0xE2,0xF9,0x37,0xE8,0x1C,0x75,0xDF,0x6E,
        0x47,0xF1,0x1A,0x71,0x1D,0x29,0xC5,0x89,0x6F,0xB7,0x62,0x0E,0xAA,0x18,0xBE,0x1B,
        0xFC,0x56,0x3E,0x4B,0xC6,0xD2,0x79,0x20,0x9A,0xDB,0xC0,0xFE,0x78,0xCD,0x5A,0xF4,
        0x1F,0xDD,0xA8,0x33,0x88,0x07,0xC7,0x31,0xB1,0x12,0x10,0x59,0x27,0x80,0xEC,0x5F,
        0x60,0x51,0x7F,0xA9,0x19,0xB5,0x4A,0x0D,0x2D,0xE5,0x7A,0x9F,0x93,0xC9,0x9C,0xEF,
        0xA0,0xE0,0x3B,0x4D,0xAE,0x2A,0xF5,0xB0,0xC8,0xEB,0xBB,0x3C,0x83,0x53,0x99,0x61,
        0x17,0x2B,0x04,0x7E,0xBA,0x77,0xD6,0x26,0xE1,0x69,0x14,0x63,0x55,0x21,0x0C,0x7D
    };
    
    // AES Round Constants
    private static final int[] RCON = {0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1B,0x36};
    
    // AES Key Expansion (generates 10 rounds for AES-128)
    private static int[][] keyExpansion(byte[] keyBytes) {
        int Nk = 4; // Number of 32-bit words in key (4 for AES-128)
        int Nr = 10; // Number of rounds (10 for AES-128)
        int[][] w = new int[4 * (Nr + 1)][4];
        
        // First Nk words are the original key
        for (int i = 0; i < Nk; i++) {
            for (int j = 0; j < 4; j++) {
                w[i][j] = keyBytes[i * 4 + j] & 0xFF;
            }
        }
        
        // Generate remaining words
        for (int i = Nk; i < 4 * (Nr + 1); i++) {
            int[] temp = w[i - 1].clone();
            
            if (i % Nk == 0) {
                temp = subWord(rotWord(temp));
                temp[0] ^= RCON[i / Nk - 1];
            }
            
            for (int j = 0; j < 4; j++) {
                w[i][j] = w[i - Nk][j] ^ temp[j];
            }
        }
        
        return w;
    }
    
    private static int[] subWord(int[] word) {
        int[] result = new int[4];
        for (int i = 0; i < 4; i++) {
            result[i] = S_BOX[word[i]];
        }
        return result;
    }
    
    private static int[] rotWord(int[] word) {
        return new int[]{word[1], word[2], word[3], word[0]};
    }
    
    // AES transformations
    private static void addRoundKey(int[][] state, int[][] roundKeys, int round) {
        for (int c = 0; c < 4; c++) {
            for (int r = 0; r < 4; r++) {
                state[r][c] ^= roundKeys[round * 4 + c][r];
            }
        }
    }
    
    private static void subBytes(int[][] state) {
        for (int r = 0; r < 4; r++) {
            for (int c = 0; c < 4; c++) {
                state[r][c] = S_BOX[state[r][c]];
            }
        }
    }
    
    private static void invSubBytes(int[][] state) {
        for (int r = 0; r < 4; r++) {
            for (int c = 0; c < 4; c++) {
                state[r][c] = INV_S_BOX[state[r][c]];
            }
        }
    }
    
    private static void shiftRows(int[][] state) {
        // Shift row 1 left by 1
        int temp = state[1][0];
        state[1][0] = state[1][1]; state[1][1] = state[1][2]; 
        state[1][2] = state[1][3]; state[1][3] = temp;
        
        // Shift row 2 left by 2
        temp = state[2][0]; int temp2 = state[2][1];
        state[2][0] = state[2][2]; state[2][1] = state[2][3];
        state[2][2] = temp; state[2][3] = temp2;
        
        // Shift row 3 left by 3 (or right by 1)
        temp = state[3][3];
        state[3][3] = state[3][2]; state[3][2] = state[3][1];
        state[3][1] = state[3][0]; state[3][0] = temp;
    }
    
    private static void invShiftRows(int[][] state) {
        // Shift row 1 right by 1
        int temp = state[1][3];
        state[1][3] = state[1][2]; state[1][2] = state[1][1];
        state[1][1] = state[1][0]; state[1][0] = temp;
        
        // Shift row 2 right by 2
        temp = state[2][2]; int temp2 = state[2][3];
        state[2][2] = state[2][0]; state[2][3] = state[2][1];
        state[2][0] = temp; state[2][1] = temp2;
        
        // Shift row 3 right by 3 (or left by 1)
        temp = state[3][0];
        state[3][0] = state[3][1]; state[3][1] = state[3][2];
        state[3][2] = state[3][3]; state[3][3] = temp;
    }
    
    private static int xtime(int a) {
        return ((a << 1) ^ (((a & 0x80) != 0) ? 0x1B : 0)) & 0xFF;
    }
    
    private static void mixColumns(int[][] state) {
        for (int i = 0; i < 4; i++) {
            int[] col = {state[0][i], state[1][i], state[2][i], state[3][i]};
            mixSingleColumn(col);
            for (int r = 0; r < 4; r++) {
                state[r][i] = col[r];
            }
        }
    }
    
    private static void mixSingleColumn(int[] col) {
        int t = col[0] ^ col[1] ^ col[2] ^ col[3];
        int u = col[0];
        col[0] ^= t ^ xtime(col[0] ^ col[1]);
        col[1] ^= t ^ xtime(col[1] ^ col[2]);
        col[2] ^= t ^ xtime(col[2] ^ col[3]);
        col[3] ^= t ^ xtime(col[3] ^ u);
    }
    
    private static int gmul(int a, int b) {
        int res = 0;
        for (int i = 0; i < 8; i++) {
            if ((b & 1) != 0) {
                res ^= a;
            }
            boolean hiBitSet = (a & 0x80) != 0;
            a = (a << 1) & 0xFF;
            if (hiBitSet) {
                a ^= 0x1B;
            }
            b >>= 1;
        }
        return res;
    }
    
    private static void invMixColumns(int[][] state) {
        for (int i = 0; i < 4; i++) {
            int[] col = {state[0][i], state[1][i], state[2][i], state[3][i]};
            invMixSingleColumn(col);
            for (int r = 0; r < 4; r++) {
                state[r][i] = col[r];
            }
        }
    }
    
    private static void invMixSingleColumn(int[] col) {
        int a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
        col[0] = (gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9)) & 0xFF;
        col[1] = (gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13)) & 0xFF;
        col[2] = (gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11)) & 0xFF;
        col[3] = (gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14)) & 0xFF;
    }
    
    private static int[][] bytesToMatrix(byte[] bytes) {
        int[][] matrix = new int[4][4];
        for (int i = 0; i < 16; i++) {
            matrix[i % 4][i / 4] = bytes[i] & 0xFF;
        }
        return matrix;
    }
    
    private static byte[] matrixToBytes(int[][] matrix) {
        byte[] bytes = new byte[16];
        for (int i = 0; i < 16; i++) {
            bytes[i] = (byte) matrix[i % 4][i / 4];
        }
        return bytes;
    }
    
    // AES-128 Encrypt Block (10 rounds)
    private static byte[] aesEncryptBlock(byte[] block16, int[][] roundKeys) {
        int[][] state = bytesToMatrix(block16);
        
        // Initial round
        addRoundKey(state, roundKeys, 0);
        
        // 9 main rounds
        for (int round = 1; round < 10; round++) {
            subBytes(state);
            shiftRows(state);
            mixColumns(state);
            addRoundKey(state, roundKeys, round);
        }
        
        // Final round (no MixColumns)
        subBytes(state);
        shiftRows(state);
        addRoundKey(state, roundKeys, 10);
        
        return matrixToBytes(state);
    }
    
    // AES-128 Decrypt Block (10 rounds)
    private static byte[] aesDecryptBlock(byte[] block16, int[][] roundKeys) {
        int[][] state = bytesToMatrix(block16);
        
        // Initial round (reverse of final encryption round)
        addRoundKey(state, roundKeys, 10);
        
        // 9 main rounds (in reverse)
        for (int round = 9; round > 0; round--) {
            invShiftRows(state);
            invSubBytes(state);
            addRoundKey(state, roundKeys, round);
            invMixColumns(state);
        }
        
        // Final round (reverse of initial encryption round)
        invShiftRows(state);
        invSubBytes(state);
        addRoundKey(state, roundKeys, 0);
        
        return matrixToBytes(state);
    }
    
    // AES-128 CBC Encryption (custom implementation matching Python code)
    public static String aesEncrypt(String plaintext, BigInteger sharedKey) throws Exception {
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        byte[] key = Arrays.copyOf(sha256.digest(sharedKey.toString().getBytes()), 16);
        
        byte[] iv = new byte[16];
        random.nextBytes(iv);
        
        byte[] data = plaintext.getBytes();
        int padLen = (16 - (data.length % 16)) % 16;
        
        if (padLen > 0) {
            byte[] paddedData = new byte[data.length + padLen];
            System.arraycopy(data, 0, paddedData, 0, data.length);
            // Zero padding (matching Python implementation)
            data = paddedData;
        }
        
        int[][] roundKeys = keyExpansion(key);
        byte[] prev = iv;
        byte[] allBlocks = new byte[data.length];
        
        for (int i = 0; i < data.length; i += 16) {
            byte[] block = new byte[16];
            System.arraycopy(data, i, block, 0, 16);
            
            // CBC: XOR with previous ciphertext (or IV for first block)
            for (int j = 0; j < 16; j++) {
                block[j] ^= prev[j];
            }
            
            byte[] encryptedBlock = aesEncryptBlock(block, roundKeys);
            System.arraycopy(encryptedBlock, 0, allBlocks, i, 16);
            prev = encryptedBlock;
        }
        
        byte[] combined = new byte[iv.length + allBlocks.length];
        System.arraycopy(iv, 0, combined, 0, iv.length);
        System.arraycopy(allBlocks, 0, combined, iv.length, allBlocks.length);
        
        return Base64.getEncoder().encodeToString(combined);
    }
    
    // AES-128 CBC Decryption (custom implementation matching Python code)
    public static String aesDecrypt(String cipherBase64, BigInteger sharedKey) throws Exception {
        byte[] raw = Base64.getDecoder().decode(cipherBase64);
        
        if (raw.length < 16 || raw.length % 16 != 0) {
            throw new IllegalArgumentException("Invalid ciphertext length");
        }
        
        byte[] iv = Arrays.copyOfRange(raw, 0, 16);
        byte[] ciphertext = Arrays.copyOfRange(raw, 16, raw.length);
        
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        byte[] key = Arrays.copyOf(sha256.digest(sharedKey.toString().getBytes()), 16);
        
        int[][] roundKeys = keyExpansion(key);
        byte[] prev = iv;
        byte[] plaintextBytes = new byte[ciphertext.length];
        
        for (int i = 0; i < ciphertext.length; i += 16) {
            byte[] block = Arrays.copyOfRange(ciphertext, i, i + 16);
            byte[] decryptedBlock = aesDecryptBlock(block, roundKeys);
            
            // CBC: XOR with previous ciphertext (or IV for first block)
            for (int j = 0; j < 16; j++) {
                decryptedBlock[j] ^= prev[j];
            }
            
            System.arraycopy(decryptedBlock, 0, plaintextBytes, i, 16);
            prev = block;
        }
        
        // Remove zero padding
        int validLength = plaintextBytes.length;
        while (validLength > 0 && plaintextBytes[validLength - 1] == 0) {
            validLength--;
        }
        
        byte[] finalPlaintext = Arrays.copyOf(plaintextBytes, validLength);
        
        try {
            return new String(finalPlaintext, "UTF-8");
        } catch (Exception e) {
            return new String(finalPlaintext, "ISO-8859-1");
        }
    }
    
    // Caesar cipher
    public static String caesarCipher(String text, int shift, boolean encode) {
        int effectiveShift = encode ? shift : -shift;
        StringBuilder result = new StringBuilder();
        
        for (char ch : text.toCharArray()) {
            if (Character.isLetter(ch)) {
                char base = Character.isUpperCase(ch) ? 'A' : 'a';
                char shifted = (char) ((ch - base + effectiveShift + 26) % 26 + base);
                result.append(shifted);
            } else {
                result.append(ch);
            }
        }
        
        return result.toString();
    }
}