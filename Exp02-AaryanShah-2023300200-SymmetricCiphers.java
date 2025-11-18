import java.util.*;
import java.util.stream.Collectors;

public class SymmetricCiphers {

    static Scanner sc = new Scanner(System.in);

    // Caesar Cipher 
    public static String caesarCipher(String text, int shift, boolean encrypt) {
        StringBuilder res = new StringBuilder();
        if (!encrypt) shift = -shift;
        text = text.toUpperCase();
        for (char c : text.toCharArray()) {
            if (Character.isLetter(c)) {
                int idx = (c - 'A' + shift + 26) % 26;
                res.append((char) (idx + 'A'));
            } else {
                res.append(c);
            }
        }
        return res.toString();
    }

    //  Monoalphabetic Cipher 
    public static String monoalphabeticCipher(String text, String key, boolean encrypt) {
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        text = text.toUpperCase();
        key = key.toUpperCase();
        Map<Character, Character> map = new HashMap<>();

        if (encrypt) {
            for (int i = 0; i < 26; i++) map.put(alphabet.charAt(i), key.charAt(i));
        } else {
            for (int i = 0; i < 26; i++) map.put(key.charAt(i), alphabet.charAt(i));
        }

        StringBuilder res = new StringBuilder();
        for (char c : text.toCharArray()) {
            res.append(map.getOrDefault(c, c));
        }
        return res.toString();
    }

    //  Playfair Cipher 
    public static char[][] playfairMatrix(String key) {
        key = key.toUpperCase().replace("J", "I");
        LinkedHashSet<Character> set = new LinkedHashSet<>();
        for (char c : key.toCharArray()) if (Character.isLetter(c)) set.add(c);
        for (char c : "ABCDEFGHIKLMNOPQRSTUVWXYZ".toCharArray()) set.add(c);

        List<Character> list = new ArrayList<>(set);
        char[][] matrix = new char[5][5];
        for (int i = 0; i < 25; i++) {
            matrix[i / 5][i % 5] = list.get(i);
        }
        return matrix;
    }

    public static int[] findPos(char[][] matrix, char c) {
        for (int i = 0; i < 5; i++)
            for (int j = 0; j < 5; j++)
                if (matrix[i][j] == c) return new int[]{i, j};
        return null;
    }

    public static String playfairCipher(String text, String key, boolean encrypt) {
        char[][] matrix = playfairMatrix(key);
        text = text.toUpperCase().replace("J", "I").replaceAll("[^A-Z]", "");

        List<String> pairs = new ArrayList<>();
        for (int i = 0; i < text.length(); ) {
            char a = text.charAt(i);
            char b;
            if (i + 1 < text.length()) b = text.charAt(i + 1);
            else b = 'X';

            if (a == b) {
                pairs.add("" + a + 'X');
                i++;
            } else {
                pairs.add("" + a + b);
                i += 2;
            }
        }

        StringBuilder res = new StringBuilder();
        for (String p : pairs) {
            char a = p.charAt(0), b = p.charAt(1);
            int[] p1 = findPos(matrix, a), p2 = findPos(matrix, b);

            if (p1[0] == p2[0]) { // same row
                res.append(matrix[p1[0]][(p1[1] + (encrypt ? 1 : 4)) % 5]);
                res.append(matrix[p2[0]][(p2[1] + (encrypt ? 1 : 4)) % 5]);
            } else if (p1[1] == p2[1]) { // same col
                res.append(matrix[(p1[0] + (encrypt ? 1 : 4)) % 5][p1[1]]);
                res.append(matrix[(p2[0] + (encrypt ? 1 : 4)) % 5][p2[1]]);
            } else { // rectangle
                res.append(matrix[p1[0]][p2[1]]);
                res.append(matrix[p2[0]][p1[1]]);
            }
        }

        String result = res.toString();

        // Cleanup for decryption 
        if (!encrypt) {
            StringBuilder cleaned = new StringBuilder();
            for (int i = 0; i < result.length(); i++) {
                // remove filler X 
                if (i > 0 && i < result.length() - 1 &&
                    result.charAt(i) == 'X' &&
                    result.charAt(i - 1) == result.charAt(i + 1)) {
                    continue; // skip this filler X
                }
                cleaned.append(result.charAt(i));
            }
            // remove trailing X if it was padding
            if (cleaned.length() > 0 && cleaned.charAt(cleaned.length() - 1) == 'X') {
                cleaned.deleteCharAt(cleaned.length() - 1);
            }
            result = cleaned.toString();
        }

        return result;
    }

    //  Hill Cipher 

    // compute gcd
    private static int gcd(int a, int b) {
        a = Math.abs(a);
        b = Math.abs(b);
        while (b != 0) {
            int t = a % b;
            a = b;
            b = t;
        }
        return a;
    }

    // extended Euclidean algorithm
    private static int[] extendedGCD(int a, int b) {
        if (b == 0) return new int[]{a, 1, 0};
        int[] res = extendedGCD(b, a % b);
        int g = res[0];
        int x1 = res[1];
        int y1 = res[2];
        int x = y1;
        int y = x1 - (a / b) * y1;
        return new int[]{g, x, y};
    }

    // modular inverse of a modulo m 
    public static int modInverse(int a, int m) {
        a = ((a % m) + m) % m;
        int[] eg = extendedGCD(a, m);
        int g = eg[0];
        int x = eg[1];
        if (g != 1) {
            throw new ArithmeticException("No modular inverse for " + a + " modulo " + m);
        }
        int inv = ((x % m) + m) % m;
        return inv;
    }

    // get submatrix excluding row p and col q
    private static int[][] getSubMatrix(int[][] m, int p, int q) {
        int n = m.length;
        int[][] sub = new int[n - 1][n - 1];
        int r = 0;
        for (int i = 0; i < n; i++) {
            if (i == p) continue;
            int c = 0;
            for (int j = 0; j < n; j++) {
                if (j == q) continue;
                sub[r][c++] = m[i][j];
            }
            r++;
        }
        return sub;
    }

    // integer determinant 
    public static int determinant(int[][] m) {
        int n = m.length;
        if (n == 1) return m[0][0];
        if (n == 2) return m[0][0] * m[1][1] - m[0][1] * m[1][0];

        int det = 0;
        for (int col = 0; col < n; col++) {
            int[][] sub = getSubMatrix(m, 0, col);
            int sign = (col % 2 == 0) ? 1 : -1;
            det += sign * m[0][col] * determinant(sub);
        }
        return det;
    }

    // adjoint matrix 
    public static int[][] adjoint(int[][] m) {
        int n = m.length;
        int[][] adj = new int[n][n];
        if (n == 1) {
            adj[0][0] = 1;
            return adj;
        }
        for (int i = 0; i < n; i++) {
            for (int j = 0; j < n; j++) {
                int[][] sub = getSubMatrix(m, i, j);
                int sign = ((i + j) % 2 == 0) ? 1 : -1;
                int cofactor = sign * determinant(sub);
                adj[j][i] = cofactor; // transpose here
            }
        }
        return adj;
    }

    // Hill cipher
    public static String hillCipher(String text, int[][] key, boolean encrypt) {
        int n = key.length;
        for (int i = 0; i < n; i++) {
            if (key[i].length != n) throw new IllegalArgumentException("Key must be a square matrix");
        }

        // sanitize plaintext 
        text = text.toUpperCase().replaceAll("[^A-Z]", "");
        // pad with X if needed
        while (text.length() % n != 0) text += "X";

        int[][] useKey = key;

        if (!encrypt) {
            // compute determinant and its mod-26 inverse
            int det = determinant(key);
            int detMod = ((det % 26) + 26) % 26;
            if (gcd(detMod, 26) != 1) {
                throw new IllegalArgumentException("Key matrix is not invertible modulo 26 (gcd(det,26) != 1). Det mod 26 = " + detMod);
            }
            int detInv = modInverse(detMod, 26); 
            int[][] adj = adjoint(key);

            // compute inverse matrix modulo 26: inv = detInv * adj (mod 26)
            int[][] inv = new int[n][n];
            for (int i = 0; i < n; i++) {
                for (int j = 0; j < n; j++) {
                    int val = adj[i][j] * detInv;
                    val = ((val % 26) + 26) % 26;
                    inv[i][j] = val;
                }
            }
            useKey = inv;
        }

        StringBuilder res = new StringBuilder();
        for (int i = 0; i < text.length(); i += n) {
            int[] block = new int[n];
            for (int j = 0; j < n; j++) block[j] = text.charAt(i + j) - 'A';
            int[] resultBlock = new int[n];
            for (int r = 0; r < n; r++) {
                int sum = 0;
                for (int c = 0; c < n; c++) sum += useKey[r][c] * block[c];
                resultBlock[r] = ((sum % 26) + 26) % 26;
            }
            for (int val : resultBlock) res.append((char) (val + 'A'));
        }
        return res.toString();
    }

   //  Polyalphabetic 
    public static String polyalphabeticCipher(String text, String key, boolean encrypt) {
        text = text.toUpperCase();
        key = key.toUpperCase();
        StringBuilder res = new StringBuilder();

        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (Character.isLetter(c)) {
                int k = key.charAt(i % key.length()) - 'A';
                int t = c - 'A';
                int val = encrypt ? (t + k) % 26 : (t - k + 26) % 26;
                res.append((char) (val + 'A'));
            } else res.append(c);
        }
        return res.toString();
    }
    public static void main(String[] args) {
        while (true) {
            System.out.println("\nChoose cipher (or 'q' to quit):");
            System.out.println("1. Caesar Cipher");
            System.out.println("2. Monoalphabetic Cipher");
            System.out.println("3. Playfair Cipher");
            System.out.println("4. Hill Cipher");
            System.out.println("5. Polyalphabetic ");

            String choice = sc.nextLine().trim();
            if (choice.equalsIgnoreCase("q")) {
                System.out.println("Goodbye!");
                break;
            }

            if (!Arrays.asList("1", "2", "3", "4", "5").contains(choice)) {
                System.out.println("Invalid choice.");
                continue;
            }

            System.out.print("Encrypt or Decrypt? (e/d): ");
            String m = sc.nextLine().trim().toLowerCase();
            if (!m.equals("e") && !m.equals("d")) {
                System.out.println("Invalid mode.");
                continue;
            }
            boolean encrypt = m.equals("e");

            System.out.print("Enter your message: ");
            String text = sc.nextLine();

            String result = "";
            try {
                switch (choice) {
                    case "1":
                        System.out.print("Enter shift: ");
                        int shift = Integer.parseInt(sc.nextLine());
                        result = caesarCipher(text, shift, encrypt);
                        break;
                    case "2":
                        System.out.println("Enter 26-letter key:");
                        String key = sc.nextLine().toUpperCase();
                        if (key.length() != 26 || key.chars().distinct().count() != 26) {
                            System.out.println("Invalid key.");
                            continue;
                        }
                        result = monoalphabeticCipher(text, key, encrypt);
                        break;
                    case "3":
                        System.out.print("Enter Playfair keyword: ");
                        String pfKey = sc.nextLine();
                        result = playfairCipher(text, pfKey, encrypt);
                        break;
                    case "4":
                        System.out.print("Enter matrix size (n): ");
                        int n = Integer.parseInt(sc.nextLine().trim());
                        System.out.println("Enter " + (n * n) + " numbers for key matrix (space-separated):");
                        String[] parts = sc.nextLine().trim().split("\\s+");
                        if (parts.length != n * n) {
                            System.out.println("Invalid matrix input.");
                            continue;
                        }
                        int[][] mat = new int[n][n];
                        for (int i = 0; i < n; i++)
                            for (int j = 0; j < n; j++)
                                mat[i][j] = Integer.parseInt(parts[i * n + j]);
                        result = hillCipher(text, mat, encrypt);
                        break;
                    case "5":
                        System.out.print("Enter keyword: ");
                        String vKey = sc.nextLine();
                        result = polyalphabeticCipher(text, vKey, encrypt);
                        break;
                }
            } catch (Exception e) {
                System.out.println("Error: " + e.getMessage());
                continue;
            }

            System.out.println("Result: " + result);
        }
    }
}
