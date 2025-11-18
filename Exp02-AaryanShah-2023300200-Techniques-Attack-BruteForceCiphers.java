import java.util.*;

//BRUTE FORCE ATTACKS
public class BruteForceCiphers {

    static Scanner sc = new Scanner(System.in);
    static String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";

//CAESAR CIPHER (BRUTE FORCE) 
public static Integer caesarBruteforce(String ciphertext, String plaintext) {
    ciphertext = ciphertext.toUpperCase();
    plaintext = plaintext.toUpperCase();

    for (int key = 0; key < 26; key++) {
        StringBuilder candidate = new StringBuilder();
        for (char c : ciphertext.toCharArray()) {
            if (Character.isLetter(c)) {
                int dec = (c - 'A' - key + 26) % 26;
                candidate.append((char) (dec + 'A'));
            } else {
                candidate.append(c); // keep spaces/punctuation
            }
        }

        if (candidate.toString().contains(plaintext)) {
            System.out.println("Decrypted message: " + candidate + " (Key=" + key + ")");
            return key;
        }
    }
    return null;
}


    //  MONOALPHABETIC CIPHER (IMPRACTICAL) 
    public static void monoBruteforce(String ciphertext, String plaintext) {
        System.out.println("Monoalphabetic brute force is not feasible (26! keys). Use frequency analysis instead.");
    }

    // PLAYFAIR CIPHER (IMPRACTICAL) 
    public static void playfairBruteforce(String ciphertext, String plaintext) {
        System.out.println("Playfair brute force is not feasible. Heuristic methods needed.");
    }

    // MOD INVERSE HELPER 
    public static Integer modInverse(int a, int m) {
        a = ((a % m) + m) % m;
        for (int x = 1; x < m; x++) {
            if ((a * x) % m == 1) return x;
        }
        return null;
    }

    // HILL (2x2) CIPHER (BRUTE FORCE)
public static int[][] hillBruteforce(String ciphertext, String plaintext) {
    // clean input properly
    ciphertext = ciphertext.trim().toUpperCase().replaceAll("[^A-Z]", "");
    plaintext  = plaintext.trim().toUpperCase().replaceAll("[^A-Z]", "");

    // ensure even length
    if (ciphertext.length() % 2 != 0) ciphertext += "X";
    if (plaintext.length() % 2 != 0) plaintext += "X";

    if (ciphertext.length() < 2 || plaintext.length() < 2) {
        System.out.println("Need at least 2 letters for Hill brute force check.");
        return null;
    }

    for (int a = 0; a < 26; a++) {
        for (int b = 0; b < 26; b++) {
            for (int c = 0; c < 26; c++) {
                for (int d = 0; d < 26; d++) {
                    int det = (a * d - b * c) % 26;
                    if (det < 0) det += 26;
                    Integer invDet = modInverse(det, 26);
                    if (invDet == null) continue;

                    try {
                        StringBuilder P = new StringBuilder();
                        for (int i = 0; i < ciphertext.length(); i += 2) {
                            int x1 = ciphertext.charAt(i) - 'A';
                            int x2 = ciphertext.charAt(i + 1) - 'A';

                            // Inverse matrix
                            int[][] adj = {{d, -b}, {-c, a}};
                            int y1 = (invDet * (adj[0][0] * x1 + adj[0][1] * x2)) % 26;
                            int y2 = (invDet * (adj[1][0] * x1 + adj[1][1] * x2)) % 26;

                            if (y1 < 0) y1 += 26;
                            if (y2 < 0) y2 += 26;

                            P.append((char) (y1 + 'A'));
                            P.append((char) (y2 + 'A'));
                        }
                        String candidate = P.toString();

                        if (candidate.contains(plaintext)) {
                            System.out.println("Possible decryption: " + candidate);
                            return new int[][]{{a, b}, {c, d}};
                        }
                    } catch (Exception e) {
                        continue;
                    }
                }
            }
        }
    }
    return null;
}


    //  VIGENERE CIPHER (BRUTE FORCE small key) 
    public static String vigenereBruteforce(String ciphertext, String plaintext, int maxKeyLen) {
        ciphertext = ciphertext.toUpperCase();
        plaintext = plaintext.toUpperCase();

        for (int keylen = 1; keylen <= maxKeyLen; keylen++) {
            String result = tryKey("", keylen, ciphertext, plaintext);
            if (result != null) return result;
        }
        return null;
    }

    private static String tryKey(String prefix, int keylen, String ciphertext, String plaintext) {
        if (prefix.length() == keylen) {
            StringBuilder candidate = new StringBuilder();
            for (int i = 0; i < ciphertext.length(); i++) {
                char c = ciphertext.charAt(i);
                if (alphabet.indexOf(c) != -1) {
                    int shift = alphabet.indexOf(prefix.charAt(i % keylen));
                    int dec = (alphabet.indexOf(c) - shift + 26) % 26;
                    candidate.append(alphabet.charAt(dec));
                } else {
                    candidate.append(c);
                }
            }
            if (candidate.toString().equalsIgnoreCase(plaintext)) return prefix;
            return null;
        } else {
            for (char ch : alphabet.toCharArray()) {
                String result = tryKey(prefix + ch, keylen, ciphertext, plaintext);
                if (result != null) return result;
            }
            return null;
        }
    }

    // MAIN MENU 
    public static void main(String[] args) {
        while (true) {
            System.out.println("\nBrute Force Attack Menu");
            System.out.println("1. Caesar Cipher");
            System.out.println("2. Monoalphabetic Cipher");
            System.out.println("3. Playfair Cipher");
            System.out.println("4. Hill Cipher");
            System.out.println("5. Vigenere Cipher");
            System.out.println("6. Exit");
            System.out.print("Enter your choice: ");
            String choice = sc.nextLine();

            if (choice.equals("6")) {
                System.out.println("Exiting brute force program. Goodbye!");
                break;
            }

            System.out.print("Enter ciphertext: ");
            String cipher = sc.nextLine();
            System.out.print("Enter plaintext (known): ");
            String plain = sc.nextLine();

            switch (choice) {
                case "1":
                    Integer key = caesarBruteforce(cipher, plain);
                    System.out.println("Recovered Caesar Key: " + (key != null ? key : "Not found"));
                    break;

                case "2":
                    monoBruteforce(cipher, plain);
                    break;

                case "3":
                    playfairBruteforce(cipher, plain);
                    break;

                case "4":
                    int[][] keyMatrix = hillBruteforce(cipher, plain);
                    if (keyMatrix != null) {
                        System.out.println("Recovered Hill Key Matrix:");
                        System.out.println(Arrays.deepToString(keyMatrix));
                    } else {
                        System.out.println("Not found");
                    }
                    break;

                case "5":
                    String vKey = vigenereBruteforce(cipher, plain, 4); // limit key length
                    System.out.println("Recovered Vigenere Key: " + (vKey != null ? vKey : "Not found (or too long)"));
                    break;

                default:
                    System.out.println("Invalid choice!");
            }
        }
    }
}
