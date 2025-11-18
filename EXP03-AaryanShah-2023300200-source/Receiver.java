import java.io.*;
import java.net.*;
import java.math.BigInteger;
import java.util.*;

public class Receiver {
    private static Random rand = new Random();

    // ---------- RSA ----------
    public static BigInteger[] generateKeypair(int p, int q) {
        BigInteger n = BigInteger.valueOf(p).multiply(BigInteger.valueOf(q));
        BigInteger phi = BigInteger.valueOf(p - 1).multiply(BigInteger.valueOf(q - 1));

        List<BigInteger> cop = new ArrayList<>();
        for (int i = 2; i < phi.intValue(); i++) {
            if (phi.gcd(BigInteger.valueOf(i)).equals(BigInteger.ONE)) {
                cop.add(BigInteger.valueOf(i));
            }
        }
        BigInteger e = cop.get(rand.nextInt(cop.size()));
        BigInteger d = e.modInverse(phi);

        System.out.println("[KEYGEN] n=" + n + ", phi=" + phi);
        System.out.println("[KEYGEN] e=" + e + ", d=" + d + "\n");

        return new BigInteger[]{n, e, d};
    }

    public static byte[] decryptBytes(BigInteger n, BigInteger d, List<BigInteger> cipherList) {
        byte[] out = new byte[cipherList.size()];
        for (int i = 0; i < cipherList.size(); i++) {
            BigInteger val = cipherList.get(i).modPow(d, n);
            out[i] = (byte) val.intValue();
        }
        return out;
    }

    // ---------- Networking ----------
    public static void registerWithServer(String name, List<BigInteger> pubkey, int myPort, int vigenerePort) throws Exception {
        Socket s = new Socket("127.0.0.1", 4444);
        ObjectOutputStream out = new ObjectOutputStream(s.getOutputStream());
        ObjectInputStream in = new ObjectInputStream(s.getInputStream());

        Map<String, Object> msg = new HashMap<>();
        msg.put("action", "register");
        msg.put("name", name);
        msg.put("pubkey", pubkey);
        msg.put("port", myPort);
        msg.put("vigenerePort", vigenerePort); // NEW
        out.writeObject(msg);

        in.readObject();
        s.close();
    }

    public static void listenMessages(BigInteger n, BigInteger d, int port, String myname) throws IOException {
        ServerSocket server = new ServerSocket(port, 8, InetAddress.getByName("127.0.0.1"));
        System.out.println("[" + myname + "] Listening on 127.0.0.1:" + port + " ...\n");

        while (true) {
            Socket conn = server.accept();
            new Thread(() -> {
                try (ObjectInputStream in = new ObjectInputStream(conn.getInputStream())) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> data = (Map<String, Object>) in.readObject();
                    List<BigInteger> enc = (List<BigInteger>) data.get("msg");
                    String sender = (String) data.get("from");

                    System.out.println("[" + myname + "] Encrypted from " + sender + ": " + enc);
                    byte[] decBytes = decryptBytes(n, d, enc);
                    String msg = new String(decBytes, "UTF-8");
                    System.out.println("[" + myname + "] Decrypted message: " + msg + "\n");

                } catch (Exception e) {
                    System.out.println("[" + myname + "] ERROR: " + e);
                } finally {
                    try { conn.close(); } catch (IOException ignored) {}
                }
            }).start();
        }
    }

    // Vigenère cipher decryption
    public static String vigenereDecrypt(String cipherText, String key) {
        StringBuilder plain = new StringBuilder();
        for (int i = 0; i < cipherText.length(); i++) {
            char c = cipherText.charAt(i);
            char k = key.charAt(i % key.length());
            char p = (char) ((c - k + 256) % 256);
            plain.append(p);
        }
        return plain.toString();
    }

    // Listen for Vigenère + RSA messages
    public static void listenVigenereMessages(BigInteger n, BigInteger d, int port, String myname) throws IOException {
        ServerSocket server = new ServerSocket(port, 8, InetAddress.getByName("127.0.0.1"));
        System.out.println("[" + myname + "] (Vigenère) Listening on 127.0.0.1:" + port + " ...\n");

        while (true) {
            Socket conn = server.accept();
            new Thread(() -> {
                try (ObjectInputStream in = new ObjectInputStream(conn.getInputStream())) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> data = (Map<String, Object>) in.readObject();
                    List<BigInteger> encSymKey = (List<BigInteger>) data.get("encSymKey");
                    String cipherText = (String) data.get("cipherText");
                    String sender = (String) data.get("from");

                    System.out.println("[" + myname + "] (Vigenère) Received from " + sender + ":");
                    System.out.println("  Encrypted Symmetric Key: " + encSymKey);
                    System.out.println("  Cipher Text: " + cipherText);

                    // Decrypt symmetric key using RSA
                    byte[] symKeyBytes = decryptBytes(n, d, encSymKey);
                    String symKey = new String(symKeyBytes);

                    // Decrypt message using Vigenère cipher
                    String plainText = vigenereDecrypt(cipherText, symKey);
                    System.out.println("[" + myname + "] (Vigenère) Decrypted message: " + plainText + "\n");

                } catch (Exception e) {
                    System.out.println("[" + myname + "] (Vigenère) ERROR: " + e);
                } finally {
                    try { conn.close(); } catch (IOException ignored) {}
                }
            }).start();
        }
    }

    public static void main(String[] args) throws Exception {
        Scanner sc = new Scanner(System.in);
        System.out.print("Enter your name (RECEIVER): ");
        String myname = sc.nextLine();

        System.out.print("Enter prime p: ");
        int p = sc.nextInt();
        System.out.print("Enter prime q: ");
        int q = sc.nextInt();
        sc.nextLine();

        BigInteger[] keys = generateKeypair(p, q);
        BigInteger n = keys[0], e = keys[1], d = keys[2];
        System.out.println("[" + myname + "] Public Key: (" + n + ", " + e + ")");
        System.out.println("[" + myname + "] Private Key: (" + n + ", " + d + ")\n");

        System.out.print("Enter listening port for " + myname + ": ");
        int myPort = sc.nextInt();
        sc.nextLine();

        System.out.print("Enter Vigenère listening port for " + myname + ": ");
        int vigenerePort = sc.nextInt();
        sc.nextLine();

        registerWithServer(myname, Arrays.asList(n, e), myPort, vigenerePort);
        System.out.println("[" + myname + "] Registered with Third Party Server.\n");

        // Start both listeners in parallel
        new Thread(() -> {
            try {
                listenMessages(n, d, myPort, myname);
            } catch (IOException e1) {
                System.out.println("[" + myname + "] ERROR: " + e1);
            }
        }).start();

        listenVigenereMessages(n, d, vigenerePort, myname);
    }
}
