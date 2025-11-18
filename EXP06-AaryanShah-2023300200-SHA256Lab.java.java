import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.ThreadLocalRandom;

public class SHA256Lab {

    // SHA-256 Implementation 
    public static class SHA256 {
        private static final int[] K = new int[] {
            0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
            0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
            0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
            0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
            0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
            0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
            0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
            0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
        };

        private static int rotr(int x, int n) {
            return (x >>> n) | (x << (32 - n));
        }

        private static int ch(int x, int y, int z) {
            return (x & y) ^ (~x & z);
        }
        private static int maj(int x, int y, int z) {
            return (x & y) ^ (x & z) ^ (y & z);
        }
        private static int bigSigma0(int x) { return rotr(x,2) ^ rotr(x,13) ^ rotr(x,22); }
        private static int bigSigma1(int x) { return rotr(x,6) ^ rotr(x,11) ^ rotr(x,25); }
        private static int smallSigma0(int x) { return rotr(x,7) ^ rotr(x,18) ^ (x >>> 3); }
        private static int smallSigma1(int x) { return rotr(x,17) ^ rotr(x,19) ^ (x >>> 10); }

        public static byte[] hash(byte[] message) {
            // Preprocessing: padding
            long bitLen = (long) message.length * 8L;
            int padLen = (int) ((56 - (message.length + 1) % 64 + 64) % 64);
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            
            // Remove try-catch and write directly
            bos.write(message, 0, message.length);
            bos.write(0x80);
            for (int i = 0; i < padLen; i++) bos.write(0x00);
            // append length in big-endian 64-bit
            for (int i = 7; i >= 0; i--) bos.write((byte) ((bitLen >>> (8 * i)) & 0xFF));
            
            byte[] padded = bos.toByteArray();
            
            // Initialize hash values (first 32 bits of fractional parts of square roots of first 8 primes)
            int h0 = 0x6a09e667;
            int h1 = 0xbb67ae85;
            int h2 = 0x3c6ef372;
            int h3 = 0xa54ff53a;
            int h4 = 0x510e527f;
            int h5 = 0x9b05688c;
            int h6 = 0x1f83d9ab;
            int h7 = 0x5be0cd19;

            // Process each 512-bit block
            int blocks = padded.length / 64;
            for (int i = 0; i < blocks; i++) {
                int[] W = new int[64];
                // copy block to first 16 words W[0..15]
                for (int t = 0; t < 16; t++) {
                    int j = i * 64 + t * 4;
                    W[t] = ((padded[j] & 0xFF) << 24) | ((padded[j+1] & 0xFF) << 16) | ((padded[j+2] & 0xFF) << 8) | (padded[j+3] & 0xFF);
                }
                // extend
                for (int t = 16; t < 64; t++) {
                    int s0 = smallSigma0(W[t-15]);
                    int s1 = smallSigma1(W[t-2]);
                    W[t] = W[t-16] + s0 + W[t-7] + s1;
                }

                int a = h0; int b = h1; int c = h2; int d = h3;
                int e = h4; int f = h5; int g = h6; int hh = h7;

                for (int t = 0; t < 64; t++) {
                    int T1 = hh + bigSigma1(e) + ch(e,f,g) + K[t] + W[t];
                    int T2 = bigSigma0(a) + maj(a,b,c);
                    hh = g; g = f; f = e; e = d + T1;
                    d = c; c = b; b = a; a = T1 + T2;
                }

                h0 += a; h1 += b; h2 += c; h3 += d;
                h4 += e; h5 += f; h6 += g; h7 += hh;
            }

          ByteArrayOutputStream out = new ByteArrayOutputStream();
for (int x : new int[]{h0,h1,h2,h3,h4,h5,h6,h7}) {
    out.write((x >>> 24) & 0xFF);
    out.write((x >>> 16) & 0xFF);
    out.write((x >>> 8) & 0xFF);
    out.write(x & 0xFF);
}
return out.toByteArray();
        }

        public static String hashHex(String msg) {
            return bytesToHex(hash(msg.getBytes(StandardCharsets.ISO_8859_1)));
        }

        public static String bytesToHex(byte[] b) {
            StringBuilder sb = new StringBuilder();
            for (byte x : b) sb.append(String.format("%02x", x & 0xFF));
            return sb.toString();
        }

        public static byte[] hexToBytes(String hex) {
            int len = hex.length();
            byte[] out = new byte[len/2];
            for (int i=0;i<len;i+=2) out[i/2] = (byte) Integer.parseInt(hex.substring(i,i+2),16);
            return out;
        }
    }

    //Merkle Tree 
    public static class MerkleTree {
        public static class Node {
            String hash; Node left, right; boolean isLeaf; String data;
            Node(String h) { hash = h; }
        }

        public Node root; List<Node> leaves = new ArrayList<>();

        public MerkleTree(List<String> dataBlocks) {
            // leaf hashes
            for (String d : dataBlocks) {
                Node n = new Node(SHA256.hashHex(d)); n.isLeaf = true; n.data = d;
                leaves.add(n);
            }
            if (leaves.isEmpty()) { root = null; return; }
            root = buildTree(new ArrayList<>(leaves));
        }

        private Node buildTree(List<Node> level) {
            if (level.size() == 1) return level.get(0);
            List<Node> next = new ArrayList<>();
            for (int i=0;i<level.size();i+=2) {
                Node left = level.get(i);
                Node right = (i+1<level.size()) ? level.get(i+1) : duplicate(left);
                String combined = left.hash + right.hash;
                Node parent = new Node(SHA256.hashHex(combined)); parent.left = left; parent.right = right; next.add(parent);
            }
            return buildTree(next);
        }

        private Node duplicate(Node n) { Node d = new Node(n.hash); d.left=n.left; d.right=n.right; return d; }

        public String getRootHash() { return root == null ? null : root.hash; }

        // Proof: path of sibling hashes and isLeft flags
        public List<String> getProof(int leafIndex) {
            if (leafIndex < 0 || leafIndex >= leaves.size()) return null;
            List<String> proof = new ArrayList<>();
            int idx = leafIndex;
            List<Node> level = new ArrayList<>(leaves);
            while (level.size() > 1) {
                List<Node> next = new ArrayList<>();
                for (int i=0;i<level.size();i+=2) {
                    Node left = level.get(i);
                    Node right = (i+1<level.size()) ? level.get(i+1) : duplicate(left);
                    Node parent = new Node(SHA256.hashHex(left.hash + right.hash)); parent.left=left; parent.right=right; next.add(parent);
                }
                int siblingIndex = (idx % 2 == 0) ? idx+1 : idx-1;
                if (siblingIndex >= level.size()) siblingIndex = idx; // duplicate case
                proof.add(level.get(siblingIndex).hash);
                idx = idx / 2;
                level = next;
            }
            return proof;
        }

        public static boolean verifyProof(String leafData, List<String> proof, String rootHash) {
            String cur = SHA256.hashHex(leafData);
            int i=0;
            for (String siblingHash : proof) {
               
                String a = SHA256.hashHex(cur + siblingHash);
                String b = SHA256.hashHex(siblingHash + cur);
                if (a.equals(rootHash) && proof.size()==1) { cur = a; break; }
               
                cur = a;
                i++;
            }
            return cur.equals(rootHash);
        }
    }

    // Security Analysis 
    public static class SecurityAnalysis {
        // Avalanche: flip one bit in input and measure differing bits in hash
        public static double avalancheEffect(String input) {
            byte[] original = SHA256.hash(input.getBytes(StandardCharsets.ISO_8859_1));
            // flip the least significant bit of first byte
            byte[] modifiedMsg = Arrays.copyOf(input.getBytes(StandardCharsets.ISO_8859_1), input.length());
            if (modifiedMsg.length == 0) modifiedMsg = new byte[]{0};
            modifiedMsg[0] ^= 0x01;
            byte[] modified = SHA256.hash(modifiedMsg);
            int diff = countDifferentBits(original, modified);
            int total = original.length * 8;
            return (double) diff / total; // fraction of bits changed
        }

        private static int countDifferentBits(byte[] a, byte[] b) {
            int diff = 0;
            for (int i=0;i<Math.min(a.length,b.length);i++) {
                diff += Integer.bitCount((a[i]^b[i]) & 0xFF);
            }
            return diff;
        }

        // Distribution analysis: frequency of first byte values over N random inputs
        public static Map<Integer,Integer> distributionAnalysis(int N) {
            Map<Integer,Integer> freq = new TreeMap<>();
            Random r = new Random(12345);
            for (int i=0;i<N;i++) {
                byte[] input = new byte[16];
                r.nextBytes(input);
                String h = SHA256.bytesToHex(SHA256.hash(input));  // Fixed: Added SHA256. prefix
                int first = Integer.parseInt(h.substring(0,2),16);
                freq.put(first, freq.getOrDefault(first,0)+1);
            }
            return freq;
        }

        // Birthday attack simulation: try to find collision within limit
        public static String birthdayAttack(int limit) {
            Map<String,String> map = new HashMap<>();
            Random r = new Random();
            for (int i=0;i<limit;i++) {
                byte[] b = new byte[12]; r.nextBytes(b);
                String h = SHA256.bytesToHex(SHA256.hash(b));  // Fixed: Added SHA256. prefix
                String shortH = h.substring(0,8);
                if (map.containsKey(shortH)) {
                    return String.format("Collision found (short 32-bit): %s\nA: %s\nB: %s", 
                        shortH, map.get(shortH), SHA256.bytesToHex(b));  // Also fixed this bytesToHex call
                }
                map.put(shortH, SHA256.bytesToHex(b));  // And this one
            }
            return "No collision found within limit.";
        }

        // Performance benchmarking: hash times for varying sizes
        public static Map<Integer,Long> performanceBenchmark(int[] sizes, int trials) {
            Map<Integer,Long> results = new LinkedHashMap<>();
            Random r = new Random(42);
            for (int size : sizes) {
                long total = 0;
                for (int t=0;t<trials;t++) {
                    byte[] b = new byte[size]; r.nextBytes(b);
                    long s = System.nanoTime();
                    SHA256.hash(b);
                    long e = System.nanoTime();
                    total += (e-s);
                }
                results.put(size, total / trials);
            }
            return results;
        }
    }

    //Utilities & Main Menu 
    private static final Scanner scanner = new Scanner(System.in);

    public static void main(String[] args) throws Exception {
        while (true) {
            printMenu();
            String opt = scanner.nextLine().trim();
            switch (opt) {
                case "1": runSHA256Gen(); break;
                case "2": runSecurityTests(); break;
                case "3": runMerkleOperations(); break;
                case "4": System.out.println("Exiting."); return;
                default: System.out.println("Invalid option. Try again.");
            }
        }
    }

    private static void printMenu() {
        System.out.println("\nMenu:");
        System.out.println("1) SHA-256 Hash Generation");
        System.out.println("2) Security Analysis Tests");
        System.out.println("3) Merkle Tree Operations");
        System.out.println("4) Quit");
        System.out.print("Select option: ");
    }

    private static void runSHA256Gen() {
        System.out.println("Enter text to hash ");
        String in = scanner.nextLine();
        try {
            if (in.startsWith("FILE:")) {
                String path = in.substring(5);
                byte[] data = readAllBytes(path);
                String hex = SHA256.hashHex(new String(data, StandardCharsets.ISO_8859_1));
                System.out.println("SHA-256: " + hex);
            } else {
                String hex = SHA256.hashHex(in);
                System.out.println("SHA-256: " + hex);
            }
        } catch (Exception e) { System.out.println("Error: " + e.getMessage()); }
    }

    private static void runSecurityTests() {
        System.out.println("\nSecurity Analysis ");
        System.out.println("1) Avalanche Effect (single test)");
        System.out.println("2) Distribution Analysis (1000 random samples)");
        System.out.println("3) Birthday Attack Simulation (limit)");
        System.out.println("4) Performance Benchmarking");
        System.out.println("5) Comparative note (MD5/SHA-1 vs SHA-256)");
        System.out.print("Choose test: ");
        String t = scanner.nextLine().trim();
        switch (t) {
            case "1": {
                System.out.print("Enter input string: "); String s = scanner.nextLine();
                double frac = SecurityAnalysis.avalancheEffect(s);
                System.out.printf("Fraction of bits changed: %.4f (expected ~0.5)\n", frac);
                break;
            }
            case "2": {
                System.out.println("Running distribution analysis (1000 samples)...");
                Map<Integer,Integer> freq = SecurityAnalysis.distributionAnalysis(1000);
                System.out.println("First-byte frequency sample (value : count)");
                int printed=0;
                for (Map.Entry<Integer,Integer> e : freq.entrySet()) {
                    System.out.printf("%02x : %d\n", e.getKey(), e.getValue());
                    if (++printed>30) break; // avoid huge output
                }
                break;
            }
            case "3": {
                System.out.print("Enter iteration limit (e.g., 100000): "); int lim = Integer.parseInt(scanner.nextLine());
                String res = SecurityAnalysis.birthdayAttack(lim);
                System.out.println(res);
                break;
            }
            case "4": {
                int[] sizes = new int[]{16,64,256,1024};
                System.out.print("Trials per size (e.g., 10): "); int trials = Integer.parseInt(scanner.nextLine());
                Map<Integer,Long> res = SecurityAnalysis.performanceBenchmark(sizes, trials);
                System.out.println("Average time per hash (nanoseconds):");
                for (Map.Entry<Integer,Long> e : res.entrySet()) System.out.printf("%d bytes : %d ns\n", e.getKey(), e.getValue());
                break;
            }
            case "5": {
                System.out.println("Comparative notes:\n- MD5 (128-bit) and SHA-1 (160-bit) are broken for collision resistance. SHA-256 (256-bit) currently considered secure against practical collisions.\n- SHA-256 uses Merkle–Damgård construction which is vulnerable to length-extension attacks; SHA-3 uses sponge construction resistant to that attack.\n- For integrity use HMAC-SHA256 to avoid length-extension vulnerabilities when using keyed MACs.");
                break;
            }
            default: System.out.println("Invalid test choice.");
        }
    }

    private static void runMerkleOperations() {
        System.out.println("\n Merkle Tree Operations ");
        System.out.println("1) Build Merkle Tree from typed lines");
        System.out.println("2) Build Merkle Tree from file (each line a block)");
        System.out.println("3) Generate proof for a leaf index");
        System.out.println("4) Verify proof (enter leaf, proof, root)");
        System.out.print("Choose: ");
        String c = scanner.nextLine().trim();
        try {
            if (c.equals("1")) {
                System.out.println("Enter lines (empty line to finish):");
                List<String> blocks = new ArrayList<>();
                while (true) {
                    String line = scanner.nextLine(); if (line.isEmpty()) break; blocks.add(line);
                }
                MerkleTree mt = new MerkleTree(blocks);
                System.out.println("Root Hash: " + mt.getRootHash());
                // save in session for proof generation? For simplicity ask user to rebuild when needed
            } else if (c.equals("2")) {
                System.out.print("Enter file path: "); String path = scanner.nextLine();
                List<String> lines = readLines(path);
                MerkleTree mt = new MerkleTree(lines);
                System.out.println("Root Hash: " + mt.getRootHash());
            } else if (c.equals("3")) {
                System.out.print("Enter file path or type blocks now? (F for file / T for type): "); String m = scanner.nextLine().trim();
                List<String> blocks = new ArrayList<>();
                if (m.equalsIgnoreCase("F")) { System.out.print("Path: "); blocks = readLines(scanner.nextLine()); }
                else {
                    System.out.println("Type blocks (empty to finish):");
                    while (true) { String line = scanner.nextLine(); if (line.isEmpty()) break; blocks.add(line); }
                }
                MerkleTree mt = new MerkleTree(blocks);
                System.out.print("Enter leaf index (0-based): "); int idx = Integer.parseInt(scanner.nextLine());
                List<String> proof = mt.getProof(idx);
                System.out.println("Leaf hash: " + SHA256.hashHex(blocks.get(idx)));
                System.out.println("Proof (sibling hashes in order):");
                for (String p : proof) System.out.println(p);
                System.out.println("Root: " + mt.getRootHash());
            } else if (c.equals("4")) {
                System.out.print("Enter leaf data: "); String leaf = scanner.nextLine();
                System.out.print("Enter root hash: "); String root = scanner.nextLine();
                System.out.println("Enter proof sibling hashes one per line (empty line to finish):");
                List<String> proof = new ArrayList<>();
                while (true) { String line = scanner.nextLine(); if (line.isEmpty()) break; proof.add(line); }
                boolean ok = MerkleTree.verifyProof(leaf, proof, root);
                System.out.println("Proof verification: " + ok);
            } else System.out.println("Invalid option.");
        } catch (Exception e) { System.out.println("Error: " + e.getMessage()); }
    }

    private static byte[] readAllBytes(String path) throws IOException {
        File f = new File(path);
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (InputStream in = new FileInputStream(f)) {
            byte[] buf = new byte[4096]; int r; while ((r=in.read(buf))!=-1) bos.write(buf,0,r);
        }
        return bos.toByteArray();
    }

    private static List<String> readLines(String path) throws IOException {
        List<String> out = new ArrayList<>();
        try (BufferedReader br = new BufferedReader(new FileReader(path))) {
            String l; while ((l = br.readLine()) != null) out.add(l);
        }
        return out;
    }
}
