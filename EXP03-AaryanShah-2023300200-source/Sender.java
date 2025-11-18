import java.io.*;
import java.net.*;
import java.math.BigInteger;
import java.util.*;

public class Sender {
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

    public static List<BigInteger> encryptBytes(BigInteger n, BigInteger e, byte[] data) {
        List<BigInteger> encrypted = new ArrayList<>();
        for (byte b : data) {
            BigInteger c = BigInteger.valueOf(b & 0xFF).modPow(e, n);
            encrypted.add(c);
        }
        return encrypted;
    }

    // Vigenère cipher encryption
    public static String vigenereEncrypt(String plaintext, String key) {
        StringBuilder cipher = new StringBuilder();
        for (int i = 0; i < plaintext.length(); i++) {
            char p = plaintext.charAt(i);
            char k = key.charAt(i % key.length());
            char c = (char) ((p + k) % 256);
            cipher.append(c);
        }
        return cipher.toString();
    }

    // Encrypt symmetric key using RSA
    public static List<BigInteger> encryptSymmetricKey(BigInteger n, BigInteger e, String key) {
        byte[] keyBytes = key.getBytes();
        return encryptBytes(n, e, keyBytes);
    }

    // ---------- Networking ----------
    public static void registerWithServer(String name, List<BigInteger> pubkey, int myPort) throws Exception {
        Socket s = new Socket("127.0.0.1", 4444);
        ObjectOutputStream out = new ObjectOutputStream(s.getOutputStream());
        ObjectInputStream in = new ObjectInputStream(s.getInputStream());

        Map<String, Object> msg = new HashMap<>();
        msg.put("action", "register");
        msg.put("name", name);
        msg.put("pubkey", pubkey);
        msg.put("port", myPort);
        out.writeObject(msg);

        in.readObject();
        s.close();
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> getInfoFromServer(String name) throws Exception {
        Socket s = new Socket("127.0.0.1", 4444);
        ObjectOutputStream out = new ObjectOutputStream(s.getOutputStream());
        ObjectInputStream in = new ObjectInputStream(s.getInputStream());

        Map<String, Object> msg = new HashMap<>();
        msg.put("action", "get_key");
        msg.put("name", name);
        out.writeObject(msg);

        Map<String, Object> response = (Map<String, Object>) in.readObject();
        s.close();
        return response;
    }

    // ---------- MAIN ----------
    public static void main(String[] args) throws Exception {
        Scanner sc = new Scanner(System.in);
        System.out.print("Enter your name (SENDER): ");
        String myname = sc.nextLine();

        System.out.print("Enter prime p: ");
        int p = sc.nextInt();
        System.out.print("Enter prime q: ");
        int q = sc.nextInt();
        sc.nextLine(); // flush

        BigInteger[] keys = generateKeypair(p, q);
        BigInteger n = keys[0], e = keys[1], d = keys[2];
        System.out.println("[" + myname + "] Public Key: (" + n + ", " + e + ")");
        System.out.println("[" + myname + "] Private Key: (" + n + ", " + d + ")\n");

        System.out.print("Enter any free port for " + myname + ": ");
        int myPort = sc.nextInt();
        sc.nextLine();
        System.out.print("Enter Vigenère port for " + myname + ": ");
        int vigenerePort = sc.nextInt();
        sc.nextLine();

        Map<String, Object> msg = new HashMap<>();
        msg.put("action", "register");
        msg.put("name", myname);
        msg.put("pubkey", Arrays.asList(n, e));
        msg.put("port", myPort);
        msg.put("vigenerePort", vigenerePort);
        try (Socket s = new Socket("127.0.0.1", 4444)) {
            ObjectOutputStream out = new ObjectOutputStream(s.getOutputStream());
            out.writeObject(msg);
        }

        System.out.println("[" + myname + "] Registered with Third Party Server.\n");

        while(true){
            System.out.print("Target Name (or 'exit'): ");
            String name = sc.nextLine();
            if (name.equalsIgnoreCase("exit")) break;
            
            String target = name;
            Map<String, Object> targetInfo = getInfoFromServer(target);
            if (targetInfo == null) {
                System.out.println(target + " not registered!");
                continue;
            }

            @SuppressWarnings("unchecked")
            List<BigInteger> targetKey = (List<BigInteger>) targetInfo.get("pubkey");
            BigInteger tn = targetKey.get(0);
            BigInteger te = targetKey.get(1);
            int targetPort = (Integer) targetInfo.get("port");
            int targetVigenerePort = (Integer) targetInfo.get("vigenerePort");

            System.out.println("[" + myname + "] Now chatting with " + target + " (key=" + targetKey + ", port=" + targetPort + ", vigenerePort=" + targetVigenerePort + ")\n");

            while (true) {
                System.out.print("Message type (rsa/vigenere/exit): ");
                String type = sc.nextLine();
                if (type.equalsIgnoreCase("exit")) break;

                System.out.print("Enter message (or 'exit'): ");
                String message = sc.nextLine();
                if (message.equalsIgnoreCase("exit")) break;

                if (type.equalsIgnoreCase("rsa")) {
                    // RSA only
                    List<BigInteger> enc = encryptBytes(tn, te, message.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                    try (Socket s = new Socket("127.0.0.1", targetPort)) {
                        ObjectOutputStream out = new ObjectOutputStream(s.getOutputStream());
                        Map<String, Object> payload = new HashMap<>();
                        payload.put("from", myname);
                        payload.put("msg", enc);
                        out.writeObject(payload);
                    } catch (Exception ex) {
                        System.out.println("[" + myname + "] ERROR sending: " + ex + "\n");
                    }
                } else if (type.equalsIgnoreCase("vigenere")) {
                    // Vigenère + RSA with 256-char symmetric key
                    StringBuilder sb = new StringBuilder();
                    for (int i = 0; i < 256; i++) {
                        char c = (char) ('a' + rand.nextInt(26)); // random lowercase letter
                        sb.append(c);
                    }
                    String symKey = sb.toString();

                    String cipherText = vigenereEncrypt(message, symKey);
                    List<BigInteger> encSymKey = encryptSymmetricKey(tn, te, symKey);

                    try (Socket s = new Socket("127.0.0.1", targetVigenerePort)) {
                        ObjectOutputStream out = new ObjectOutputStream(s.getOutputStream());
                        Map<String, Object> payload = new HashMap<>();
                        payload.put("from", myname);
                        payload.put("encSymKey", encSymKey);
                        payload.put("cipherText", cipherText);
                        out.writeObject(payload);
                    } catch (Exception ex) {
                        System.out.println("[" + myname + "] ERROR sending: " + ex + "\n");
                    }
                    System.out.println("Sent Vigenère key of length " + symKey.length());
                } else {
                    System.out.println("Unknown type. Use 'rsa' or 'vigenere'.");
                }
            }
        }
       
        sc.close();
    }
}
