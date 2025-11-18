// Enhanced PeerApp.java with improved error handling and main method
import java.io.*;
import java.math.BigInteger;
import java.net.*;
import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.util.*;

public class PeerApp {
    private final String id;
    private final String tpeHost;
    private final int tpePort;
    private final int listenPort;
    private final Path dataDir;
    private final Path keyringFile;
    private final KeyPair rsaKeypair;

    // rekey policy
    private final int rekeyAfterMessages = 5;
    private final long rekeyAfterMillis = 2 * 60 * 1000L; // 2 minutes

    public PeerApp(String id, String tpeHost, int tpePort, int listenPort) throws Exception {
        this.id = id;
        this.tpeHost = tpeHost;
        this.tpePort = tpePort;
        this.listenPort = listenPort;
        dataDir = Paths.get("data").resolve(id);
        if (!Files.exists(dataDir)) Files.createDirectories(dataDir);
        keyringFile = dataDir.resolve("keyring.txt");

        // Load or generate RSA keypair
        this.rsaKeypair = loadOrGenerateKeyPair();
        System.out.println("[" + id + "] RSA keypair loaded/generated");
    }

    private KeyPair loadOrGenerateKeyPair() throws Exception {
        Path pubPath = dataDir.resolve("rsa_pub.b64");
        Path privPath = dataDir.resolve("rsa_priv.b64");
        
        if (Files.exists(pubPath) && Files.exists(privPath)) {
            try {
                byte[] pubEnc = SecurityUtilities.decodeFromBase64(new String(Files.readAllBytes(pubPath)).trim());
                byte[] privEnc = SecurityUtilities.decodeFromBase64(new String(Files.readAllBytes(privPath)).trim());
                KeyFactory kf = KeyFactory.getInstance("RSA");
                PublicKey pub = kf.generatePublic(new X509EncodedKeySpec(pubEnc));
                PrivateKey priv = kf.generatePrivate(new PKCS8EncodedKeySpec(privEnc));
                return new KeyPair(pub, priv);
            } catch (Exception e) {
                System.err.println("[" + id + "] Failed to load existing keys, generating new ones: " + e.getMessage());
            }
        }
        
        // Generate new keypair
        KeyPair kp = SecurityUtilities.createRSAKeyPair(2048);
        Files.write(pubPath, SecurityUtilities.encodeToBase64(kp.getPublic().getEncoded()).getBytes());
        Files.write(privPath, SecurityUtilities.encodeToBase64(kp.getPrivate().getEncoded()).getBytes());
        return kp;
    }

    public boolean registerAtTPE() {
        int maxRetries = 3;
        for (int attempt = 1; attempt <= maxRetries; attempt++) {
            try (Socket s = new Socket(tpeHost, tpePort);
                 DataOutputStream dos = new DataOutputStream(s.getOutputStream());
                 DataInputStream dis = new DataInputStream(s.getInputStream())) {
                
                dos.writeUTF("REGISTER");
                dos.writeUTF(id);
                dos.writeUTF(InetAddress.getLocalHost().getHostAddress());
                dos.writeInt(listenPort);
                dos.writeUTF("RSA");
                dos.writeUTF(SecurityUtilities.encodeToBase64(rsaKeypair.getPublic().getEncoded()));
                dos.flush();
                
                String r = dis.readUTF();
                if ("OK".equalsIgnoreCase(r)) {
                    System.out.println("[" + id + "] Successfully registered with TPE");
                    return true;
                } else {
                    System.err.println("[" + id + "] TPE registration failed: " + r);
                }
                
            } catch (Exception ex) {
                System.err.println("[" + id + "] Register attempt " + attempt + " failed: " + ex.getMessage());
                if (attempt < maxRetries) {
                    try { Thread.sleep(1000 * attempt); } catch (InterruptedException ie) {}
                }
            }
        }
        return false;
    }

    public String lookupAtTPE(String other) {
        try (Socket s = new Socket(tpeHost, tpePort);
             DataOutputStream dos = new DataOutputStream(s.getOutputStream());
             DataInputStream dis = new DataInputStream(s.getInputStream())) {
            
            dos.writeUTF("LOOKUP");
            dos.writeUTF(other);
            dos.flush();
            
            String status = dis.readUTF();
            if ("FOUND".equalsIgnoreCase(status)) {
                String result = dis.readUTF();
                System.out.println("[" + id + "] Retrieved key info for " + other + " from TPE");
                return result;
            } else {
                System.out.println("[" + id + "] Key not found for " + other + " in TPE");
            }
            return null;
        } catch (Exception ex) {
            System.err.println("[" + id + "] TPE lookup failed for " + other + ": " + ex.getMessage());
            return null;
        }
    }

    public synchronized boolean ensureKeyInKeyring(String other) {
        try {
            // Check if key already exists in keyring
            if (Files.exists(keyringFile)) {
                for (String ln : Files.readAllLines(keyringFile)) {
                    if (ln.startsWith(other + " ")) {
                        System.out.println("[" + id + "] Key for " + other + " found in local keyring");
                        return true;
                    }
                }
            }
            
            // Fetch from TPE
            System.out.println("[" + id + "] Fetching key for " + other + " from TPE");
            String v = lookupAtTPE(other);
            if (v == null) return false;
            
            String line = other + " " + v;
            Files.write(keyringFile, (line + "\n").getBytes(), 
                       StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            System.out.println("[" + id + "] Added " + other + "'s key to keyring");
            return true;
        } catch (Exception ex) {
            System.err.println("[" + id + "] Failed to ensure key for " + other + ": " + ex.getMessage());
            return false;
        }
    }

    public String[] getKeyringEntry(String other) {
        try {
            if (!Files.exists(keyringFile)) return null;
            for (String ln : Files.readAllLines(keyringFile)) {
                if (ln.startsWith(other + " ")) {
                    return ln.split("\\s+", 5);
                }
            }
        } catch (Exception ex) {
            System.err.println("[" + id + "] Error reading keyring: " + ex.getMessage());
        }
        return null;
    }

    public void startListener() {
        new Thread(() -> {
            try (ServerSocket ss = new ServerSocket(listenPort)) {
                System.out.println("[" + id + "] Listening on port " + listenPort);
                while (true) {
                    Socket s = ss.accept();
                    System.out.println("[" + id + "] Accepted connection from " + s.getRemoteSocketAddress());
                    new Thread(() -> handlePeerConnection(s)).start();
                }
            } catch (Exception ex) {
                System.err.println("[" + id + "] Listener error: " + ex.getMessage());
            }
        }, "listener-" + id).start();
    }

    private void handlePeerConnection(Socket sock) {
        try (Socket s = sock;
             DataInputStream dis = new DataInputStream(s.getInputStream());
             DataOutputStream dos = new DataOutputStream(s.getOutputStream())) {

            byte[] sessionKey = null;
            Set<String> seenNonces = new HashSet<>();
            String currentPeer = null;

            while (true) {
                String cmd = dis.readUTF();

                if ("HANDSHAKE_INIT".equalsIgnoreCase(cmd)) {
                    String senderId = dis.readUTF();
                    currentPeer = senderId;
                    
                    int encALen = dis.readInt();
                    byte[] encA = new byte[encALen]; 
                    dis.readFully(encA);
                    
                    int sigLen = dis.readInt();
                    byte[] sig = new byte[sigLen]; 
                    dis.readFully(sig);

                    try {
                        // Decrypt the DH public key
                        byte[] aPubBytes = SecurityUtilities.performRSADecryption(rsaKeypair.getPrivate(), encA);

                        // Ensure sender's public key is available
                        if (!ensureKeyInKeyring(senderId)) {
                            dos.writeUTF("HANDSHAKE_FAIL");
                            System.err.println("[" + id + "] Cannot retrieve key for " + senderId);
                            continue;
                        }

                        String[] parts = getKeyringEntry(senderId);
                        PublicKey senderPub = SecurityUtilities.reconstructPublicKey(
                            SecurityUtilities.decodeFromBase64(parts[4]), parts[3]);

                        // Verify signature
                        if (!SecurityUtilities.validateRSASignature(senderPub, aPubBytes, sig)) {
                            dos.writeUTF("HANDSHAKE_FAIL");
                            System.err.println("[" + id + "] Signature verification failed for " + senderId);
                            continue;
                        }

                        // Generate our DH keypair and compute shared secret
                        DHUtils dhB = DHUtils.generate();
                        byte[] bPubBytes = dhB.getPublic().toByteArray();
                        BigInteger aPub = new BigInteger(aPubBytes);
                        sessionKey = dhB.computeShared(aPub);
                        seenNonces.clear();

                        // Send response
                        dos.writeUTF("HANDSHAKE_RESP");
                        dos.writeInt(bPubBytes.length);
                        dos.write(bPubBytes);
                        dos.flush();
                        
                        System.out.println("[" + id + "] Handshake successful with " + senderId);
                    } catch (Exception e) {
                        dos.writeUTF("HANDSHAKE_FAIL");
                        System.err.println("[" + id + "] Handshake processing error: " + e.getMessage());
                    }
                }
                else if ("MSG".equalsIgnoreCase(cmd)) {
                    if (sessionKey == null) {
                        System.err.println("[" + id + "] MSG received before handshake");
                        continue;
                    }

                    try {
                        int ivLen = dis.readInt(); 
                        byte[] iv = new byte[ivLen]; 
                        dis.readFully(iv);
                        
                        int ctLen = dis.readInt(); 
                        byte[] ct = new byte[ctLen]; 
                        dis.readFully(ct);
                        
                        int sigL = dis.readInt(); 
                        byte[] msig = new byte[sigL]; 
                        dis.readFully(msig);

                        // Decrypt message
                        byte[] payload = SecurityUtilities.performAESGCMDecryption(sessionKey, iv, ct);
                        
                        // Parse payload: timestamp|nonce|message
                        String payloadStr = new String(payload, "UTF-8");
                        String[] parts = payloadStr.split("\\|", 3);
                        if (parts.length != 3) {
                            System.err.println("[" + id + "] Invalid payload format");
                            continue;
                        }

                        long timestamp = Long.parseLong(parts[0]);
                        String nonce = parts[1];
                        String message = parts[2];

                        // Verify timestamp (5 minute window)
                        long now = System.currentTimeMillis();
                        if (Math.abs(now - timestamp) > 5L * 60L * 1000L) {
                            System.err.println("[" + id + "] Message rejected: timestamp out of range");
                            continue;
                        }

                        // Check for replay attack
                        if (seenNonces.contains(nonce)) {
                            System.err.println("[" + id + "] Replay attack detected: nonce reused");
                            continue;
                        }

                        // Verify signature
                        PublicKey signer = findSignerForSignature(msig, payload);
                        if (signer == null || !SecurityUtilities.validateRSASignature(signer, payload, msig)) {
                            System.err.println("[" + id + "] Message signature verification failed");
                            continue;
                        }

                        // Accept message
                        seenNonces.add(nonce);
                        System.out.println("[" + id + "] Received from " + (currentPeer != null ? currentPeer : "unknown") + 
                                         ": " + (message.length() <= 100 ? message : message.substring(0, 100) + "..."));
                        
                    } catch (Exception e) {
                        System.err.println("[" + id + "] Message processing error: " + e.getMessage());
                    }
                }
                else if ("CLOSE".equalsIgnoreCase(cmd)) {
                    try {
                        int ivLen = dis.readInt(); 
                        byte[] iv = new byte[ivLen]; 
                        dis.readFully(iv);
                        
                        int ctLen = dis.readInt(); 
                        byte[] ct = new byte[ctLen]; 
                        dis.readFully(ct);
                        
                        int sigL = dis.readInt(); 
                        byte[] msig = new byte[sigL]; 
                        dis.readFully(msig);

                        byte[] payload = SecurityUtilities.performAESGCMDecryption(sessionKey, iv, ct);
                        String payloadStr = new String(payload, "UTF-8");
                        String[] parts = payloadStr.split("\\|", 3);
                        
                        if (parts.length == 3 && "CLOSE_NOTIFY".equals(parts[2])) {
                            PublicKey signer = findSignerForSignature(msig, payload);
                            if (signer != null && SecurityUtilities.validateRSASignature(signer, payload, msig)) {
                                System.out.println("[" + id + "] Received valid CLOSE_NOTIFY - ending session");
                                break;
                            }
                        }
                        System.err.println("[" + id + "] Invalid close notification");
                    } catch (Exception e) {
                        System.err.println("[" + id + "] Close processing error: " + e.getMessage());
                    }
                }
                else {
                    System.err.println("[" + id + "] Unknown command: " + cmd);
                }
            }
        } catch (Exception ex) {
            System.err.println("[" + id + "] Connection handler error: " + ex.getMessage());
        }
    }

    private PublicKey findSignerForSignature(byte[] sig, byte[] payload) {
        try {
            if (!Files.exists(keyringFile)) return null;
            for (String ln : Files.readAllLines(keyringFile)) {
                String[] parts = ln.split("\\s+", 5);
                if (parts.length < 5) continue;
                try {
                    PublicKey pk = SecurityUtilities.reconstructPublicKey(SecurityUtilities.decodeFromBase64(parts[4]), parts[3]);
                    if (SecurityUtilities.validateRSASignature(pk, payload, sig)) return pk;
                } catch (Exception e) { /* try next key */ }
            }
        } catch (Exception ex) {}
        return null;
    }

    // Method to send message to another peer
    public boolean sendMessage(String recipientId, String message) {
        try {
            // Ensure we have recipient's key info
            if (!ensureKeyInKeyring(recipientId)) {
                System.err.println("[" + id + "] Cannot find key for " + recipientId);
                return false;
            }

            String[] keyInfo = getKeyringEntry(recipientId);
            if (keyInfo == null || keyInfo.length < 5) {
                System.err.println("[" + id + "] Invalid key info for " + recipientId);
                return false;
            }

            String host = keyInfo[1];
            int port = Integer.parseInt(keyInfo[2]);
            PublicKey recipientPubKey = SecurityUtilities.reconstructPublicKey(
                SecurityUtilities.decodeFromBase64(keyInfo[4]), keyInfo[3]);

            // Initiate handshake and send message
            try (Socket s = new Socket(host, port);
                 DataOutputStream dos = new DataOutputStream(s.getOutputStream());
                 DataInputStream dis = new DataInputStream(s.getInputStream())) {

                // Step 1: Initiate handshake
                DHUtils dhA = DHUtils.generate();
                byte[] aPubBytes = dhA.getPublic().toByteArray();
                
                // Encrypt our DH public key with recipient's RSA public key
                byte[] encA = SecurityUtilities.performRSAEncryption(recipientPubKey, aPubBytes);
                
                // Sign our DH public key
                byte[] sig = SecurityUtilities.createRSASignature(rsaKeypair.getPrivate(), aPubBytes);

                dos.writeUTF("HANDSHAKE_INIT");
                dos.writeUTF(id);
                dos.writeInt(encA.length);
                dos.write(encA);
                dos.writeInt(sig.length);
                dos.write(sig);
                dos.flush();

                // Step 2: Get handshake response
                String resp = dis.readUTF();
                if (!"HANDSHAKE_RESP".equalsIgnoreCase(resp)) {
                    System.err.println("[" + id + "] Handshake failed: " + resp);
                    return false;
                }

                int bPubLen = dis.readInt();
                byte[] bPubBytes = new byte[bPubLen];
                dis.readFully(bPubBytes);

                // Compute shared session key
                BigInteger bPub = new BigInteger(bPubBytes);
                byte[] sessionKey = dhA.computeShared(bPub);

                System.out.println("[" + id + "] Handshake successful with " + recipientId);

                // Step 3: Send encrypted message
                long timestamp = System.currentTimeMillis();
                String nonce = UUID.randomUUID().toString();
                String payload = timestamp + "|" + nonce + "|" + message;
                
                SecurityUtilities.SymmetricEncryptionResult encrypted = SecurityUtilities.performAESGCMEncryption(sessionKey, payload.getBytes("UTF-8"));
                byte[] msgSig = SecurityUtilities.createRSASignature(rsaKeypair.getPrivate(), payload.getBytes("UTF-8"));

                dos.writeUTF("MSG");
                dos.writeInt(encrypted.initializationVector.length);
                dos.write(encrypted.initializationVector);
                dos.writeInt(encrypted.encryptedContent.length);
                dos.write(encrypted.encryptedContent);
                dos.writeInt(msgSig.length);
                dos.write(msgSig);
                dos.flush();

                // Step 4: Send close notification
                String closePayload = timestamp + "|" + UUID.randomUUID().toString() + "|CLOSE_NOTIFY";
                SecurityUtilities.SymmetricEncryptionResult closeEncrypted = SecurityUtilities.performAESGCMEncryption(sessionKey, closePayload.getBytes("UTF-8"));
                byte[] closeSig = SecurityUtilities.createRSASignature(rsaKeypair.getPrivate(), closePayload.getBytes("UTF-8"));

                dos.writeUTF("CLOSE");
                dos.writeInt(closeEncrypted.initializationVector.length);
                dos.write(closeEncrypted.initializationVector);
                dos.writeInt(closeEncrypted.encryptedContent.length);
                dos.write(closeEncrypted.encryptedContent);
                dos.writeInt(closeSig.length);
                dos.write(closeSig);
                dos.flush();

                System.out.println("[" + id + "] Message sent to " + recipientId + ": " + 
                    (message.length() <= 50 ? message : message.substring(0, 50) + "..."));
                return true;

            } catch (Exception e) {
                System.err.println("[" + id + "] Failed to send message to " + recipientId + ": " + e.getMessage());
                return false;
            }

        } catch (Exception ex) {
            System.err.println("[" + id + "] Send message error: " + ex.getMessage());
            return false;
        }
    }

    // Interactive command interface
    public void startInteractiveMode() {
        Scanner scanner = new Scanner(System.in);
        System.out.println("\n[" + id + "] Interactive mode started. Commands:");
        System.out.println("  send <recipient> <message> - Send a message");
        System.out.println("  list - List keyring entries");
        System.out.println("  lookup <id> - Lookup peer in TPE");
        System.out.println("  quit - Exit");

        while (true) {
            System.out.print("[" + id + "]> ");
            String line = scanner.nextLine().trim();
            
            if (line.isEmpty()) continue;
            
            String[] parts = line.split("\\s+", 3);
            String cmd = parts[0].toLowerCase();

            switch (cmd) {
                case "send":
                    if (parts.length < 3) {
                        System.out.println("Usage: send <recipient> <message>");
                        break;
                    }
                    sendMessage(parts[1], parts[2]);
                    break;

                case "list":
                    try {
                        if (Files.exists(keyringFile)) {
                            System.out.println("Keyring entries:");
                            for (String ln : Files.readAllLines(keyringFile)) {
                                if (!ln.trim().isEmpty()) {
                                    String[] keyParts = ln.split("\\s+", 5);
                                    if (keyParts.length >= 4) {
                                        System.out.println("  " + keyParts[0] + " (" + keyParts[1] + ":" + keyParts[2] + ")");
                                    }
                                }
                            }
                        } else {
                            System.out.println("No keyring file found");
                        }
                    } catch (Exception e) {
                        System.err.println("Error listing keyring: " + e.getMessage());
                    }
                    break;

                case "lookup":
                    if (parts.length < 2) {
                        System.out.println("Usage: lookup <id>");
                        break;
                    }
                    String result = lookupAtTPE(parts[1]);
                    if (result != null) {
                        System.out.println("Found: " + result);
                    } else {
                        System.out.println("Not found");
                    }
                    break;

                case "quit":
                case "exit":
                    System.out.println("Exiting...");
                    scanner.close();
                    System.exit(0);
                    break;

                default:
                    System.out.println("Unknown command: " + cmd);
                    break;
            }
        }
    }

    // Main method
    public static void main(String[] args) {
        if (args.length != 4) {
            System.err.println("Usage: java PeerApp <id> <tpe_host> <tpe_port> <listen_port>");
            System.err.println("Example: java PeerApp Alice localhost 9000 8001");
            System.exit(1);
        }

        try {
            String id = args[0];
            String tpeHost = args[1];
            int tpePort = Integer.parseInt(args[2]);
            int listenPort = Integer.parseInt(args[3]);

            System.out.println("Starting PeerApp: " + id);
            System.out.println("TPE Server: " + tpeHost + ":" + tpePort);
            System.out.println("Listen Port: " + listenPort);

            PeerApp peer = new PeerApp(id, tpeHost, tpePort, listenPort);
            
            // Start listener thread
            peer.startListener();
            
            // Register with TPE
            if (!peer.registerAtTPE()) {
                System.err.println("Failed to register with TPE. Continuing anyway...");
            }

            // Give some time for setup
            Thread.sleep(1000);

            // Start interactive mode
            peer.startInteractiveMode();

        } catch (Exception e) {
            System.err.println("Error starting PeerApp: " + e.getMessage());
            e.printStackTrace();
            System.exit(1);
        }
    }
}