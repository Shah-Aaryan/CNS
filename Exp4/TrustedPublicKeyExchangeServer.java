// TrustedPublicKeyExchangeServer.java
import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;

public class TrustedPublicKeyExchangeServer {
    private final int serverPort;
    private final Path databaseFilePath = Paths.get("trusted_key_database.txt");
    private final ConcurrentMap<String, String> keyDatabase = new ConcurrentHashMap<>();

    public TrustedPublicKeyExchangeServer(int portNumber) throws Exception {
        this.serverPort = portNumber;
        if (!Files.exists(databaseFilePath)) Files.createFile(databaseFilePath);
        loadExistingKeys();
    }

    private void loadExistingKeys() throws Exception {
        for (String dataLine : Files.readAllLines(databaseFilePath)) {
            if (dataLine.trim().isEmpty()) continue;
            String[] lineParts = dataLine.split("\\s+", 2);
            keyDatabase.put(lineParts[0], lineParts[1]);
        }
        System.out.println("Trusted Key Exchange Server loaded " + keyDatabase.size() + " key entries.");
    }

    private synchronized void saveToDatabase() throws Exception {
        StringBuilder databaseContent = new StringBuilder();
        for (Map.Entry<String, String> entry : keyDatabase.entrySet()) {
            databaseContent.append(entry.getKey()).append(' ').append(entry.getValue()).append('\n');
        }
        Files.write(databaseFilePath, databaseContent.toString().getBytes());
    }

    public void startServer() throws Exception {
        ServerSocket serverSocket = new ServerSocket(serverPort);
        System.out.println("Trusted Public Key Exchange Server listening on port " + serverPort);
        ExecutorService threadExecutor = Executors.newCachedThreadPool();
        while (true) {
            Socket clientSocket = serverSocket.accept();
            threadExecutor.submit(() -> processClientRequest(clientSocket));
        }
    }

    private void processClientRequest(Socket clientConnection) {
        try (Socket connection = clientConnection;
             DataInputStream inputStream = new DataInputStream(connection.getInputStream());
             DataOutputStream outputStream = new DataOutputStream(connection.getOutputStream())) {

            String requestCommand = inputStream.readUTF();
            if ("REGISTER".equalsIgnoreCase(requestCommand)) {
                String clientId = inputStream.readUTF();
                String hostAddress = inputStream.readUTF();
                int clientPort = inputStream.readInt();
                String encryptionAlgorithm = inputStream.readUTF();
                String publicKeyBase64 = inputStream.readUTF();
                String keyRecord = hostAddress + " " + clientPort + " " + encryptionAlgorithm + " " + publicKeyBase64;
                keyDatabase.put(clientId, keyRecord);
                saveToDatabase();
                outputStream.writeUTF("OK");
                System.out.println("REGISTERED CLIENT " + clientId + " -> " + hostAddress + ":" + clientPort);
            } else if ("LOOKUP".equalsIgnoreCase(requestCommand)) {
                String lookupId = inputStream.readUTF();
                String keyRecord = keyDatabase.get(lookupId);
                if (keyRecord == null) outputStream.writeUTF("NOTFOUND");
                else {
                    outputStream.writeUTF("FOUND");
                    outputStream.writeUTF(keyRecord);
                }
            } else {
                outputStream.writeUTF("ERR");
            }
        } catch (Exception exception) {
            System.err.println("Client request processing error: " + exception.getMessage());
        }
    }

    public static void main(String[] commandLineArgs) throws Exception {
        int listeningPort = 9000;
        if (commandLineArgs.length > 0) listeningPort = Integer.parseInt(commandLineArgs[0]);
        TrustedPublicKeyExchangeServer keyServer = new TrustedPublicKeyExchangeServer(listeningPort);
        keyServer.startServer();
    }
}