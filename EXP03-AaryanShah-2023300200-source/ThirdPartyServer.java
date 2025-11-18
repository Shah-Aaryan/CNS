import java.io.*;
import java.net.*;
import java.util.*;
import java.math.BigInteger;

public class ThirdPartyServer {
    private static Map<String, Map<String, Object>> registry = new HashMap<>();

    private static void handleClient(Socket client) {
        try (ObjectInputStream in = new ObjectInputStream(client.getInputStream());
             ObjectOutputStream out = new ObjectOutputStream(client.getOutputStream())) {

            @SuppressWarnings("unchecked")
            Map<String, Object> data = (Map<String, Object>) in.readObject();
            String action = (String) data.get("action");

            if ("register".equals(action)) {
                String name = (String) data.get("name");
                List<BigInteger> pubkey = (List<BigInteger>) data.get("pubkey");
                int port = (Integer) data.get("port");
                int vigenerePort = (Integer) data.get("vigenerePort"); // NEW

                Map<String, Object> info = new HashMap<>();
                info.put("pubkey", pubkey);
                info.put("port", port);
                info.put("vigenerePort", vigenerePort); // NEW
                registry.put(name, info);

                System.out.println("[SERVER] Registered: " + name + "  PublicKey=" + pubkey + "  Port=" + port + "  VigenerePort=" + vigenerePort);
                System.out.println("[SERVER] Current Registry:");
                for (String n : registry.keySet()) {
                    Map<String, Object> inf = registry.get(n);
                    System.out.println("  - " + n + ": " + inf.get("pubkey") + " (port " + inf.get("port") + ", vigenerePort " + inf.get("vigenerePort") + ")");
                }
                System.out.println();

                // After processing registration
                out.writeObject("OK"); // or any object

            } else if ("get_key".equals(action)) {
                String name = (String) data.get("name");
                out.writeObject(registry.get(name));

            } else {
                out.writeObject(Collections.singletonMap("error", "unknown action"));
            }

        } catch (Exception e) {
            e.printStackTrace();
        } finally {
            try { client.close(); } catch (IOException ignored) {}
        }
    }

    public static void startServer(String host, int port) throws IOException {
        ServerSocket server = new ServerSocket(port, 8, InetAddress.getByName(host));
        System.out.println("[SERVER] Third Party Server started on " + host + ":" + port + "\n");

        while (true) {
            Socket client = server.accept();
            new Thread(() -> handleClient(client)).start();
        }
    }

    public static void main(String[] args) throws IOException {
        startServer("127.0.0.1", 4444);
    }
}
