import java.io.*;
import java.net.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.math.BigInteger;
import java.util.regex.Pattern;
import java.util.regex.Matcher;

public class Peer {
    private static final int REKEY_AFTER_N_MESSAGES = 5;
    
    private final int listenPort;
    private final int thirdPartyPort;
    private String identity;
    private CryptoUtils.RSAKeyPair keyPair;
    private final Map<String, CryptoUtils.RSAKey> keyring;
    private final Map<String, Double> lastTimestamps;
    private final Scanner scanner;
    
    public Peer(int listenPort, int thirdPartyPort) {
        this.listenPort = listenPort;
        this.thirdPartyPort = thirdPartyPort;
        this.keyring = new ConcurrentHashMap<>();
        this.lastTimestamps = new ConcurrentHashMap<>();
        this.scanner = new Scanner(System.in);
    }
    
    public Peer(int listenPort) {
        this(listenPort, 3000);
    }
    
    public boolean enroll(String name) {
        try {
            CryptoUtils.RSAKeyPair keyPair = CryptoUtils.createRSAKeyPair(136);
            this.identity = name;
            this.keyPair = keyPair;
            
            try (Socket socket = new Socket("localhost", thirdPartyPort);
                 PrintWriter out = new PrintWriter(socket.getOutputStream(), true);
                 BufferedReader in = new BufferedReader(new InputStreamReader(socket.getInputStream()))) {
                
                String message = "{\"action\":\"register\",\"identity\":\"" + name + 
                               "\",\"public_key\":[\"" + keyPair.publicKey.n.toString() + 
                               "\",\"" + keyPair.publicKey.exponent.toString() + "\"]}";
                
                out.println(message);
                
                String responseStr = in.readLine();
                String status = extractJsonValue(responseStr, "status");
                String responseMessage = extractJsonValue(responseStr, "message");
                
                System.out.println("[" + this.identity + "] Enrollment status: " + status + " (" + responseMessage + ")");
                return "success".equals(status);
            }
        } catch (Exception e) {
            System.out.println("[" + (this.identity != null ? this.identity : "Unknown") + "] Enrollment error: " + e.getMessage());
            return false;
        }
    }
    
    public CryptoUtils.RSAKey getPeerPublicKey(String peerId) {
        if (keyring.containsKey(peerId)) {
            return keyring.get(peerId);
        }
        
        try (Socket socket = new Socket("localhost", thirdPartyPort);
             PrintWriter out = new PrintWriter(socket.getOutputStream(), true);
             BufferedReader in = new BufferedReader(new InputStreamReader(socket.getInputStream()))) {
            
            String message = "{\"action\":\"get_public_key\",\"identity\":\"" + peerId + "\"}";
            out.println(message);
            
            String responseStr = in.readLine();
            String status = extractJsonValue(responseStr, "status");
            
            if ("success".equals(status)) {
                String publicKeyStr = extractJsonValue(responseStr, "public_key");
                String[] keyParts = parseJsonArray(publicKeyStr);
                
                if (keyParts.length == 2) {
                    BigInteger n = new BigInteger(keyParts[0].replaceAll("\"", ""));
                    BigInteger e = new BigInteger(keyParts[1].replaceAll("\"", ""));
                    
                    CryptoUtils.RSAKey publicKey = new CryptoUtils.RSAKey(n, e);
                    keyring.put(peerId, publicKey);
                    
                    System.out.println("[" + this.identity + "] Fetched and stored public key for " + peerId + ".");
                    return publicKey;
                }
            }
            
        } catch (Exception e) {
            System.out.println("[" + this.identity + "] Error fetching public key for " + peerId + ": " + e.getMessage());
        }
        
        return null;
    }
    
    private boolean isTimestampValid(String peerId, double timestamp) {
        double lastSeen = lastTimestamps.getOrDefault(peerId, 0.0);
        
        if (timestamp <= lastSeen) {
            System.out.println("[" + this.identity + "] REPLAY ATTACK DETECTED! Old timestamp received. Rejecting.");
            return false;
        }
        
        if (timestamp > System.currentTimeMillis() / 1000.0 + 5) {
            System.out.println("[" + this.identity + "] INVALID TIMESTAMP! Message from the future. Rejecting.");
            return false;
        }
        
        lastTimestamps.put(peerId, timestamp);
        return true;
    }
    
    private String createSortedJson(Map<String, Object> data) {
        StringBuilder json = new StringBuilder("{");
        TreeMap<String, Object> sortedData = new TreeMap<>(data);
        
        boolean first = true;
        for (Map.Entry<String, Object> entry : sortedData.entrySet()) {
            if (!first) json.append(",");
            first = false;
            
            json.append("\"").append(entry.getKey()).append("\":");
            Object value = entry.getValue();
            if (value instanceof String) {
                json.append("\"").append(escapeJson((String)value)).append("\"");
            } else if (value instanceof Number) {
                json.append(value.toString());
            } else {
                json.append("\"").append(value.toString()).append("\"");
            }
        }
        json.append("}");
        return json.toString();
    }
    
    private BigInteger performHandshake(Socket socket, String recipientId, CryptoUtils.RSAKey recipientPublicKey) throws Exception {
        System.out.println("[" + this.identity + "] Performing handshake with " + recipientId + "...");
        
        CryptoUtils.DiffieHellman dh = new CryptoUtils.DiffieHellman();
        
        Map<String, Object> handshakeData = new HashMap<>();
        handshakeData.put("dh_prime", dh.getPrime().toString());
        handshakeData.put("dh_generator", dh.getGenerator().toString());
        handshakeData.put("dh_public", dh.publicKey.toString());
        handshakeData.put("timestamp", System.currentTimeMillis() / 1000.0);
        
        BigInteger signature = CryptoUtils.rsaSign(createSortedJson(handshakeData), keyPair.privateKey);
        BigInteger encryptedSignature = CryptoUtils.rsaEncrypt(signature, recipientPublicKey);
        
        String initMessage = "{\"sender\":\"" + this.identity + 
                           "\",\"handshake_data\":" + createSortedJson(handshakeData) + 
                           ",\"encrypted_signature\":\"" + encryptedSignature.toString() + "\"}";
        
        PrintWriter out = new PrintWriter(socket.getOutputStream(), true);
        BufferedReader in = new BufferedReader(new InputStreamReader(socket.getInputStream()));
        
        out.println(initMessage);
        
        String responseStr = in.readLine();
        if (responseStr == null) {
            throw new IOException("No response from peer during handshake");
        }
        
        String peerDhPublicStr = extractJsonValue(responseStr, "dh_public");
        if (peerDhPublicStr.isEmpty()) {
            throw new IOException("Invalid handshake response: " + responseStr);
        }
        
        BigInteger peerDhPublic = new BigInteger(peerDhPublicStr);
        BigInteger sharedKey = dh.deriveSharedSecret(peerDhPublic);
        
        System.out.println("[" + this.identity + "] Handshake successful. Shared key: " + sharedKey);
        return sharedKey;
    }
    
    public void transmit(String recipientId, int recipientPort) {
        CryptoUtils.RSAKey recipientPublicKey = getPeerPublicKey(recipientId);
        if (recipientPublicKey == null) {
            System.out.println("[" + this.identity + "] Could not get public key. Aborting.");
            return;
        }
        
        Socket socket = null;
        try {
            socket = new Socket("localhost", recipientPort);
            BigInteger sharedKey = performHandshake(socket, recipientId, recipientPublicKey);
            
            PrintWriter out = new PrintWriter(socket.getOutputStream(), true);
            BufferedReader in = new BufferedReader(new InputStreamReader(socket.getInputStream()));
            
            int messageCount = 0;
            System.out.println("\n--- Secure Session Started ---");
            System.out.println("Type your message or '/close' to end.");
            
            while (true) {
                System.out.print("[" + this.identity + "] > ");
                System.out.flush(); // Force the prompt to display
                String plainText = scanner.nextLine();
                
                if (plainText.equals("/close")) {
                    System.out.println("[" + this.identity + "] Sending signed close notify...");
                    
                    Map<String, Object> closePacket = new HashMap<>();
                    closePacket.put("action", "close_notify");
                    closePacket.put("timestamp", System.currentTimeMillis() / 1000.0);
                    
                    BigInteger signature = CryptoUtils.rsaSign(createSortedJson(closePacket), keyPair.privateKey);
                    
                    String finalMsg = "{\"type\":\"close\",\"packet\":" + createSortedJson(closePacket) + 
                                    ",\"signature\":\"" + signature.toString() + "\"}";
                    out.println(finalMsg);
                    break;
                }
                
                messageCount++;
                
                Map<String, Object> messagePacket = new HashMap<>();
                messagePacket.put("message", plainText);
                messagePacket.put("timestamp", System.currentTimeMillis() / 1000.0);
                
                String cipherB64 = CryptoUtils.aesEncrypt(plainText, sharedKey);
                BigInteger signature = CryptoUtils.rsaSign(createSortedJson(messagePacket), keyPair.privateKey);
                
                String dataMsg = "{\"type\":\"data\",\"ciphertext\":\"" + cipherB64 + 
                               "\",\"timestamp\":" + messagePacket.get("timestamp") + 
                               ",\"message_packet\":" + createSortedJson(messagePacket) + 
                               ",\"signature\":\"" + signature.toString() + "\"}";
                out.println(dataMsg);
                
                if (messageCount >= REKEY_AFTER_N_MESSAGES) {
                    System.out.println("\n[" + this.identity + "] Message limit reached. Triggering re-keying...");
                    out.println("{\"type\":\"rekey_request\"}");
                    sharedKey = performHandshake(socket, recipientId, recipientPublicKey);
                    messageCount = 0;
                }
            }
            
            System.out.println("[" + this.identity + "] Session terminated.");
            
        } catch (Exception e) {
            System.out.println("[" + this.identity + "] Transmission error: " + e.getMessage());
            e.printStackTrace(); // Add this for debugging
        } finally {
            if (socket != null && !socket.isClosed()) {
                try {
                    socket.close();
                } catch (IOException e) {
                    // Ignore close errors
                }
            }
        }
    }
    
    public void listenOnce() {
        try (ServerSocket serverSocket = new ServerSocket(listenPort)) {
            System.out.println("[" + this.identity + "] Ready on port " + listenPort + ", waiting for a session...");
            Socket conn = serverSocket.accept();
            handleSession(conn);
        } catch (Exception e) {
            System.out.println("[" + this.identity + "] Listener error: " + e.getMessage());
            e.printStackTrace(); // Add this for debugging
        }
    }
    
    private void handleSession(Socket conn) {
        BufferedReader in = null;
        PrintWriter out = null;
        
        try {
            in = new BufferedReader(new InputStreamReader(conn.getInputStream()));
            out = new PrintWriter(conn.getOutputStream(), true);
            
            String dataStr = in.readLine();
            if (dataStr == null) {
                System.out.println("[" + this.identity + "] No initial handshake data received");
                return;
            }
            
            String senderId = extractJsonValue(dataStr, "sender");
            if (senderId.isEmpty()) {
                System.out.println("[" + this.identity + "] Invalid handshake: no sender ID");
                return;
            }
            
            CryptoUtils.RSAKey senderPublicKey = getPeerPublicKey(senderId);
            if (senderPublicKey == null) {
                System.out.println("[" + this.identity + "] Could not get public key for " + senderId);
                return;
            }
            
            String handshakeDataStr = extractJsonObject(dataStr, "handshake_data");
            if (handshakeDataStr.isEmpty()) {
                System.out.println("[" + this.identity + "] Invalid handshake: no handshake data");
                return;
            }
            
            double timestamp = Double.parseDouble(extractJsonValue(handshakeDataStr, "timestamp"));
            
            if (!isTimestampValid(senderId, timestamp)) {
                return;
            }
            
            String encryptedSigStr = extractJsonValue(dataStr, "encrypted_signature");
            BigInteger encryptedSig = new BigInteger(encryptedSigStr);
            BigInteger decryptedSig = CryptoUtils.rsaDecrypt(encryptedSig, keyPair.privateKey);
            
            if (!CryptoUtils.rsaVerify(decryptedSig, handshakeDataStr, senderPublicKey)) {
                System.out.println("[" + this.identity + "] HANDSHAKE FAILED: Invalid signature. Closing.");
                return;
            }
            
            System.out.println("[" + this.identity + "] Handshake signature from " + senderId + " is valid.");
            
            BigInteger dhPrime = new BigInteger(extractJsonValue(handshakeDataStr, "dh_prime"));
            BigInteger dhGen = new BigInteger(extractJsonValue(handshakeDataStr, "dh_generator"));
            BigInteger senderDhPub = new BigInteger(extractJsonValue(handshakeDataStr, "dh_public"));
            
            CryptoUtils.DiffieHellman dh = new CryptoUtils.DiffieHellman(dhPrime, dhGen);
            out.println("{\"dh_public\":\"" + dh.publicKey.toString() + "\"}");
            BigInteger sharedKey = dh.deriveSharedSecret(senderDhPub);
            
            System.out.println("[" + this.identity + "] Handshake successful. Shared key: " + sharedKey);
            System.out.println("\n--- Secure Session Started ---");
            
            int messageCount = 0;
            while (true) {
                String msgDataStr = in.readLine();
                if (msgDataStr == null) {
                    System.out.println("[" + this.identity + "] Connection closed by peer");
                    break;
                }
                
                String msgType = extractJsonValue(msgDataStr, "type");
                
                if ("data".equals(msgType)) {
                    String timestampStr = extractJsonValue(msgDataStr, "timestamp");
                    if (timestampStr.isEmpty()) {
                        System.out.println("[" + this.identity + "] Invalid message: no timestamp");
                        continue;
                    }
                    
                    double msgTimestamp = Double.parseDouble(timestampStr);
                    if (!isTimestampValid(senderId, msgTimestamp)) {
                        continue;
                    }
                    
                    try {
                        String ciphertext = extractJsonValue(msgDataStr, "ciphertext");
                        String plainText = CryptoUtils.aesDecrypt(ciphertext, sharedKey);
                        
                        // Use the original message packet that was signed
                        String messagePacketStr = extractJsonObject(msgDataStr, "message_packet");
                        if (messagePacketStr.isEmpty()) {
                            System.out.println("[" + this.identity + "] Invalid message: no message packet");
                            continue;
                        }
                        
                        String sigStr = extractJsonValue(msgDataStr, "signature");
                        if (sigStr.isEmpty()) {
                            System.out.println("[" + this.identity + "] Invalid message: no signature");
                            continue;
                        }
                        
                        BigInteger signature = new BigInteger(sigStr);
                        
                        if (!CryptoUtils.rsaVerify(signature, messagePacketStr, senderPublicKey)) {
                            System.out.println("[" + this.identity + "] WARNING: Received a message with an invalid signature from " + senderId + ".");
                            continue;
                        }
                        
                        System.out.println("[" + senderId + "] > " + plainText);
                        messageCount++;
                        
                    } catch (Exception ex) {
                        System.out.println("[" + this.identity + "] WARNING: Failed to decrypt message from " + senderId + ": " + ex.getMessage());
                        continue;
                    }
                    
                } else if ("rekey_request".equals(msgType)) {
                    System.out.println("\n[" + this.identity + "] Re-keying request received. Performing handshake...");
                    CryptoUtils.DiffieHellman dhResp = new CryptoUtils.DiffieHellman();
                    out.println("{\"dh_public\":\"" + dhResp.publicKey.toString() + "\"}");
                    
                    String rekeyInitStr = in.readLine();
                    String rekeyHandshakeStr = extractJsonObject(rekeyInitStr, "handshake_data");
                    BigInteger peerDhPub = new BigInteger(extractJsonValue(rekeyHandshakeStr, "dh_public"));
                    sharedKey = dhResp.deriveSharedSecret(peerDhPub);
                    
                    System.out.println("[" + this.identity + "] Re-keying successful. New shared key: " + sharedKey);
                    messageCount = 0;
                    
                } else if ("close".equals(msgType)) {
                    String closePacketStr = extractJsonObject(msgDataStr, "packet");
                    double closeTimestamp = Double.parseDouble(extractJsonValue(closePacketStr, "timestamp"));
                    
                    if (!isTimestampValid(senderId, closeTimestamp)) {
                        break;
                    }
                    
                    BigInteger signature = new BigInteger(extractJsonValue(msgDataStr, "signature"));
                    
                    if (CryptoUtils.rsaVerify(signature, closePacketStr, senderPublicKey)) {
                        System.out.println("[" + this.identity + "] Received valid close notify from " + senderId + ". Session ending.");
                    } else {
                        System.out.println("[" + this.identity + "] WARNING: Received invalid close notify from " + senderId + ".");
                    }
                    break;
                } else {
                    System.out.println("[" + this.identity + "] Unknown message type: " + msgType);
                }
            }
            
        } catch (Exception e) {
            System.out.println("\n[" + this.identity + "] Connection error: " + e.getMessage());
            e.printStackTrace(); // Add this for debugging
        } finally {
            System.out.println("--- Secure Session Ended ---");
            try {
                if (in != null) in.close();
                if (out != null) out.close();
                if (conn != null) conn.close();
            } catch (IOException e) {
                // Ignore close errors
            }
        }
    }
    
    public void runMenu() {
        while (true) {
            System.out.println("\n--- PEER MENU (" + (identity != null ? identity : "Unregistered") + ") ---");
            System.out.println("1. Register with directory");
            System.out.println("2. Start a secure session (Send)");
            System.out.println("3. Wait for a secure session (Receive)");
            System.out.println("4. Exit");
            System.out.print("Choose option: ");
            String choice = scanner.nextLine().trim();
            
            switch (choice) {
                case "1":
                    System.out.print("Enter your name: ");
                    String name = scanner.nextLine().trim();
                    if (!name.isEmpty()) {
                        enroll(name);
                    }
                    break;
                case "2":
                    if (identity == null) {
                        System.out.println("Please register first.");
                        continue;
                    }
                    System.out.print("Receiver name: ");
                    String recId = scanner.nextLine().trim();
                    System.out.print("Receiver port for " + recId + ": ");
                    String portStr = scanner.nextLine().strip();
                    if (!recId.isEmpty() && !portStr.isEmpty() && portStr.matches("\\d+")) {
                        transmit(recId, Integer.parseInt(portStr));
                    }
                    break;
                case "3":
                    if (identity == null) {
                        System.out.println("Please register first.");
                        continue;
                    }
                    listenOnce();
                    break;
                case "4":
                    System.out.println("[" + (identity != null ? identity : "Peer") + "] Terminating.");
                    return;
                default:
                    System.out.println("Invalid selection.");
            }
        }
    }
    
    // Simple JSON utilities
    private String extractJsonValue(String json, String key) {
        Pattern pattern = Pattern.compile("\"" + key + "\"\\s*:\\s*\"([^\"]+)\"");
        Matcher matcher = pattern.matcher(json);
        if (matcher.find()) {
            return matcher.group(1);
        }
        
        // Try for numeric values
        pattern = Pattern.compile("\"" + key + "\"\\s*:\\s*([0-9.]+)");
        matcher = pattern.matcher(json);
        if (matcher.find()) {
            return matcher.group(1);
        }
        
        // Try for array values
        pattern = Pattern.compile("\"" + key + "\"\\s*:\\s*(\\[[^\\]]+\\])");
        matcher = pattern.matcher(json);
        if (matcher.find()) {
            return matcher.group(1);
        }
        
        return "";
    }
    
    private String extractJsonObject(String json, String key) {
        Pattern pattern = Pattern.compile("\"" + key + "\"\\s*:\\s*(\\{[^}]+\\})");
        Matcher matcher = pattern.matcher(json);
        if (matcher.find()) {
            return matcher.group(1);
        }
        return "";
    }
    
    private String[] parseJsonArray(String arrayStr) {
        if (arrayStr.startsWith("[") && arrayStr.endsWith("]")) {
            String content = arrayStr.substring(1, arrayStr.length() - 1);
            return content.split(",");
        }
        return new String[0];
    }
    
    private String escapeJson(String str) {
        if (str == null) return "";
        return str.replace("\\", "\\\\")
                  .replace("\"", "\\\"")
                  .replace("\n", "\\n")
                  .replace("\r", "\\r")
                  .replace("\t", "\\t");
    }
    
    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);
        System.out.print("Enter the listening port for this peer: ");
        String portStr = scanner.nextLine().strip();
        
        if (portStr.matches("\\d+")) {
            Peer peer = new Peer(Integer.parseInt(portStr));
            peer.runMenu();
        } else {
            System.out.println("Invalid port number.");
        }
    }
}