import java.io.*;
import java.net.*;
import java.util.concurrent.*;
import java.util.HashMap;
import java.util.Map;
import java.math.BigInteger;
import java.util.regex.Pattern;
import java.util.regex.Matcher;

public class RegistryService {
    private final int port;
    private final Map<String, BigInteger[]> identityStore;
    private ServerSocket serverSocket;
    private final ExecutorService threadPool;
    
    public RegistryService(int port) {
        this.port = port;
        this.identityStore = new HashMap<>();
        this.threadPool = Executors.newFixedThreadPool(10);
    }
    
    public RegistryService() {
        this(3000);
    }
    
    public void launch() {
        try {
            serverSocket = new ServerSocket(port);
            System.out.println("[ThirdParty] Directory available at port " + port);
            
            while (!serverSocket.isClosed()) {
                try {
                    Socket clientSocket = serverSocket.accept();
                    threadPool.submit(() -> processRequest(clientSocket));
                } catch (IOException e) {
                    if (!serverSocket.isClosed()) {
                        System.err.println("Error accepting client connection: " + e.getMessage());
                    }
                }
            }
        } catch (IOException e) {
            System.err.println("Error starting registry service: " + e.getMessage());
        } finally {
            threadPool.shutdown();
        }
    }
    
    private void processRequest(Socket clientSocket) {
        try (BufferedReader in = new BufferedReader(new InputStreamReader(clientSocket.getInputStream()));
             PrintWriter out = new PrintWriter(clientSocket.getOutputStream(), true)) {
            
            String requestLine = in.readLine();
            if (requestLine == null || requestLine.trim().isEmpty()) {
                return;
            }
            
            String action = extractJsonValue(requestLine, "action");
            String response;
            
            switch (action) {
                case "register":
                    response = handleRegister(requestLine);
                    break;
                case "get_public_key":
                    response = handleGetPublicKey(requestLine);
                    break;
                default:
                    response = "{\"status\":\"error\",\"message\":\"Unknown request\"}";
            }
            
            out.println(response);
            
        } catch (Exception e) {
            try (PrintWriter out = new PrintWriter(clientSocket.getOutputStream(), true)) {
                String errorResponse = "{\"status\":\"error\",\"message\":\"" + escapeJson(e.getMessage()) + "\"}";
                out.println(errorResponse);
            } catch (IOException ioException) {
                System.err.println("Error sending error response: " + ioException.getMessage());
            }
        } finally {
            try {
                clientSocket.close();
            } catch (IOException e) {
                System.err.println("Error closing client socket: " + e.getMessage());
            }
        }
    }
    
    private String handleRegister(String request) {
        try {
            String identity = extractJsonValue(request, "identity");
            String publicKeyStr = extractJsonValue(request, "public_key");
            
            // Parse public key array [n, e]
            String[] keyParts = parseJsonArray(publicKeyStr);
            if (keyParts.length != 2) {
                System.err.println("[DEBUG] Invalid key parts length: " + keyParts.length + ", raw: " + publicKeyStr);
                return "{\"status\":\"error\",\"message\":\"Invalid public key format\"}";
            }
            
            // Clean up the key parts by removing quotes and trimming whitespace
            String nStr = keyParts[0].replaceAll("\"", "").trim();
            String eStr = keyParts[1].replaceAll("\"", "").trim();
            
            BigInteger n = new BigInteger(nStr);
            BigInteger e = new BigInteger(eStr);
            BigInteger[] publicKey = {n, e};
            
            identityStore.put(identity, publicKey);
            
            System.out.println("[ThirdParty] Registered -> " + identity);
            
            return "{\"status\":\"success\",\"message\":\"Identity " + escapeJson(identity) + " stored\"}";
            
        } catch (Exception e) {
            System.err.println("[DEBUG] Registration error: " + e.getMessage());
            e.printStackTrace();
            return "{\"status\":\"error\",\"message\":\"Failed to register identity: " + escapeJson(e.getMessage()) + "\"}";
        }
    }
    
    private String handleGetPublicKey(String request) {
        try {
            String identity = extractJsonValue(request, "identity");
            
            if (identityStore.containsKey(identity)) {
                BigInteger[] publicKey = identityStore.get(identity);
                
                // Return public key as array [n, e]
                return "{\"status\":\"success\",\"public_key\":[\"" + 
                       publicKey[0].toString() + "\",\"" + publicKey[1].toString() + "\"]}";
            } else {
                return "{\"status\":\"error\",\"message\":\"Identity not found\"}";
            }
            
        } catch (Exception e) {
            return "{\"status\":\"error\",\"message\":\"Failed to get public key: " + escapeJson(e.getMessage()) + "\"}";
        }
    }
    
    // Simple JSON value extractor
    private String extractJsonValue(String json, String key) {
        Pattern pattern = Pattern.compile("\"" + key + "\"\\s*:\\s*\"([^\"]+)\"");
        Matcher matcher = pattern.matcher(json);
        if (matcher.find()) {
            return matcher.group(1);
        }
        
        // Try for array or object values (without quotes)
        pattern = Pattern.compile("\"" + key + "\"\\s*:\\s*(\\[[^\\]]+\\])");
        matcher = pattern.matcher(json);
        if (matcher.find()) {
            return matcher.group(1).trim();
        }
        
        return "";
    }
    
    // Improved JSON array parser for [val1, val2] format
    private String[] parseJsonArray(String arrayStr) {
        if (arrayStr.startsWith("[") && arrayStr.endsWith("]")) {
            String content = arrayStr.substring(1, arrayStr.length() - 1);
            // Split on comma, but be more careful with whitespace
            String[] parts = content.split(",");
            for (int i = 0; i < parts.length; i++) {
                parts[i] = parts[i].trim();
            }
            return parts;
        }
        return new String[0];
    }
    
    // Escape special characters for JSON
    private String escapeJson(String str) {
        if (str == null) return "";
        return str.replace("\\", "\\\\")
                  .replace("\"", "\\\"")
                  .replace("\n", "\\n")
                  .replace("\r", "\\r")
                  .replace("\t", "\\t");
    }
    
    public void shutdown() {
        try {
            if (serverSocket != null && !serverSocket.isClosed()) {
                serverSocket.close();
            }
            threadPool.shutdown();
            if (!threadPool.awaitTermination(5, TimeUnit.SECONDS)) {
                threadPool.shutdownNow();
            }
        } catch (Exception e) {
            System.err.println("Error during shutdown: " + e.getMessage());
        }
    }
    
    public static void main(String[] args) {
        RegistryService service = new RegistryService();
        
        // Add shutdown hook for graceful termination
        Runtime.getRuntime().addShutdownHook(new Thread(service::shutdown));
        
        service.launch();
    }
}