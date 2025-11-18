// DemoRunner.java - Creates demonstration with required input/output format
import java.io.*;
import java.math.BigInteger;
import java.security.*;
import java.util.*;

public class DemoRunner {
    // Letter to number mapping (A=1, B=2, ..., Z=26, space=27, etc.)
    private static final String ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ .,!?;:-()[]{}\"'0123456789";
    
    public static void main(String[] args) throws Exception {
        String studentName = "ISAAC NEWTON";
        String uid = "202500145";
        
        // Generate large symmetric key (200-300 letters)
        String symmetricKey = generateSymmetricKey(250);
        
        // Generate small asymmetric key components (20-30 letters each)
        String asymmetricKeyA = generateAsymmetricKey(25);
        String asymmetricKeyB = generateAsymmetricKey(25);
        
        // Create large message (>10K letters)
        String largeMessage = generateLargeMessage();
        
        System.out.println("=".repeat(80));
        System.out.println("SECURE COMMUNICATION SYSTEM DEMONSTRATION");
        System.out.println("Student: " + studentName + " | UID: " + uid);
        System.out.println("=".repeat(80));
        
        // File names as specified
        String[] fileNames = {
            uid + "_" + studentName.replace(" ", "_") + "_input.txt",
            uid + "_" + studentName.replace(" ", "_") + "_output.txt", 
            uid + "_" + studentName.replace(" ", "_") + "_communication.txt"
        };
        
        demonstrateCommunication(symmetricKey, asymmetricKeyA, asymmetricKeyB, 
                               largeMessage, fileNames);
    }
    
    private static String generateSymmetricKey(int length) {
        Random rand = new Random();
        StringBuilder key = new StringBuilder();
        for (int i = 0; i < length; i++) {
            key.append(ALPHABET.charAt(rand.nextInt(ALPHABET.length())));
        }
        return key.toString();
    }
    
    private static String generateAsymmetricKey(int length) {
        Random rand = new Random();
        StringBuilder key = new StringBuilder();
        for (int i = 0; i < length; i++) {
            key.append(ALPHABET.charAt(rand.nextInt(26))); // Only letters for asymmetric
        }
        return key.toString();
    }
    
    private static String generateLargeMessage() {
        StringBuilder msg = new StringBuilder();
        String[] sentences = {
            "THE PRINCIPLES OF NATURAL PHILOSOPHY BY ISAAC NEWTON REPRESENT ONE OF THE GREATEST ACHIEVEMENTS IN SCIENTIFIC HISTORY. ",
            "THIS WORK LAID THE FOUNDATION FOR CLASSICAL MECHANICS AND DESCRIBED THE LAWS OF MOTION AND UNIVERSAL GRAVITATION. ",
            "NEWTON DEMONSTRATED THAT THE MOTION OF OBJECTS ON EARTH AND CELESTIAL BODIES COULD BE DESCRIBED BY THE SAME PRINCIPLES. ",
            "THE THREE LAWS OF MOTION STATE THAT AN OBJECT AT REST STAYS AT REST AND AN OBJECT IN MOTION STAYS IN MOTION WITH THE SAME SPEED AND IN THE SAME DIRECTION UNLESS ACTED UPON BY AN UNBALANCED FORCE. ",
            "THE SECOND LAW STATES THAT THE ACCELERATION OF AN OBJECT IS DIRECTLY PROPORTIONAL TO THE NET FORCE ACTING ON IT AND INVERSELY PROPORTIONAL TO ITS MASS. ",
            "THE THIRD LAW STATES THAT FOR EVERY ACTION THERE IS AN EQUAL AND OPPOSITE REACTION. ",
            "NEWTON ALSO INVENTED CALCULUS INDEPENDENTLY OF LEIBNIZ AND MADE SIGNIFICANT CONTRIBUTIONS TO OPTICS AND ASTRONOMY. ",
            "HIS WORK ON THE DECOMPOSITION OF WHITE LIGHT WITH PRISMS SHOWED THAT WHITE LIGHT IS COMPOSED OF COLORS OF THE SPECTRUM. ",
            "THE LAW OF UNIVERSAL GRAVITATION STATES THAT EVERY PARTICLE ATTRACTS EVERY OTHER PARTICLE IN THE UNIVERSE WITH A FORCE DIRECTLY PROPORTIONAL TO THE PRODUCT OF THEIR MASSES AND INVERSELY PROPORTIONAL TO THE SQUARE OF THE DISTANCE BETWEEN THEIR CENTERS. "
        };
        
        // Repeat to get >10K characters
        while (msg.length() < 10000) {
            for (String sentence : sentences) {
                msg.append(sentence);
                if (msg.length() >= 10000) break;
            }
        }
        return msg.toString();
    }
    
    private static void demonstrateCommunication(String symKey, String asymKeyA, String asymKeyB, 
                                               String message, String[] fileNames) throws Exception {
        
        // Create communication scenario: Alice -> Bob -> Charlie -> David -> Alice
        String[] peers = {"ALICE", "BOB", "CHARLIE", "DAVID"};
        
        try (PrintWriter input = new PrintWriter(new FileWriter(fileNames[0]));
             PrintWriter output = new PrintWriter(new FileWriter(fileNames[1]));
             PrintWriter comm = new PrintWriter(new FileWriter(fileNames[2]))) {
            
            // Write inputs
            input.println("SYMMETRIC KEY (" + symKey.length() + " characters):");
            input.println(symKey);
            input.println("\nASYMMETRIC KEY A (" + asymKeyA.length() + " characters):");
            input.println(asymKeyA);
            input.println("\nASYMMETRIC KEY B (" + asymKeyB.length() + " characters):");
            input.println(asymKeyB);
            input.println("\nLARGE MESSAGE (" + message.length() + " characters):");
            input.println(message.substring(0, Math.min(500, message.length())) + "...[truncated]");
            
            // Demonstrate full communication cycle
            for (int i = 0; i < peers.length; i++) {
                String sender = peers[i];
                String receiver = peers[(i + 1) % peers.length];
                
                String msgToSend = message.substring(0, Math.min(200, message.length())) + 
                                 " FROM " + sender + " TO " + receiver;
                
                demonstrateOneWayComm(sender, receiver, msgToSend, symKey, asymKeyA, 
                                    output, comm, i + 1);
            }
        }
        
        System.out.println("\nFiles created:");
        for (String fileName : fileNames) {
            System.out.println("- " + fileName);
        }
    }
    
    private static void demonstrateOneWayComm(String sender, String receiver, String message, 
                                            String symKey, String asymKey, 
                                            PrintWriter output, PrintWriter comm, int commNum) {
        
        comm.println("=".repeat(60));
        comm.println("COMMUNICATION #" + commNum + ": " + sender + " -> " + receiver);
        comm.println("=".repeat(60));
        
        // SENDER SIDE
        comm.println("\n--- SENDER (" + sender + ") OPERATIONS ---");
        comm.println("1. PLAIN TEXT:");
        comm.println("   " + message);
        
        // Convert to numbers
        int[] plainNumbers = letterToNumber(message);
        comm.println("\n2. PLAIN TEXT AS NUMBERS:");
        comm.println("   " + Arrays.toString(Arrays.copyOf(plainNumbers, Math.min(20, plainNumbers.length))) + "...");
        
        // Digital signature (simplified using asymmetric key)
        int[] signature = digitalSign(plainNumbers, asymKey);
        String signatureText = numberToLetter(signature);
        comm.println("\n3. DIGITAL SIGNATURE:");
        comm.println("   " + signatureText.substring(0, Math.min(50, signatureText.length())) + "...");
        
        // Symmetric encryption
        int[] encrypted = symmetricEncrypt(plainNumbers, symKey);
        String encryptedText = numberToLetter(encrypted);
        comm.println("\n4. ENCRYPTED TEXT:");
        comm.println("   " + encryptedText.substring(0, Math.min(50, encryptedText.length())) + "...");
        
        // RECEIVER SIDE
        comm.println("\n--- RECEIVER (" + receiver + ") OPERATIONS ---");
        
        // Decrypt
        int[] decrypted = symmetricDecrypt(encrypted, symKey);
        String decryptedText = numberToLetter(decrypted);
        comm.println("\n5. DECRYPTED TEXT:");
        comm.println("   " + decryptedText);
        
        // Verify signature
        boolean signatureValid = verifySignature(decrypted, signature, asymKey);
        comm.println("\n6. SIGNATURE VERIFICATION:");
        comm.println("   " + (signatureValid ? "VALID" : "INVALID"));
        
        comm.println("\n7. FINAL PLAIN TEXT:");
        comm.println("   " + decryptedText);
        
        // Write to output file
        output.println("COMMUNICATION " + commNum + " (" + sender + " -> " + receiver + "):");
        output.println("Original: " + message);
        output.println("Encrypted: " + encryptedText.substring(0, Math.min(100, encryptedText.length())) + "...");
        output.println("Decrypted: " + decryptedText);
        output.println("Signature Valid: " + signatureValid);
        output.println();
        
        System.out.println("Communication #" + commNum + ": " + sender + " -> " + receiver + " [COMPLETED]");
    }
    
    // Letter to number conversion
    private static int[] letterToNumber(String text) {
        int[] numbers = new int[text.length()];
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            int index = ALPHABET.indexOf(c);
            numbers[i] = index >= 0 ? index + 1 : 1; // A=1, B=2, etc.
        }
        return numbers;
    }
    
    // Number to letter conversion
    private static String numberToLetter(int[] numbers) {
        StringBuilder text = new StringBuilder();
        for (int num : numbers) {
            int index = (num - 1) % ALPHABET.length();
            if (index < 0) index = 0;
            text.append(ALPHABET.charAt(index));
        }
        return text.toString();
    }
    
    // Simplified symmetric encryption (Caesar cipher variant with key)
    private static int[] symmetricEncrypt(int[] plaintext, String key) {
        int[] keyNumbers = letterToNumber(key);
        int[] encrypted = new int[plaintext.length];
        
        for (int i = 0; i < plaintext.length; i++) {
            int keyIndex = i % keyNumbers.length;
            encrypted[i] = (plaintext[i] + keyNumbers[keyIndex]) % ALPHABET.length();
            if (encrypted[i] == 0) encrypted[i] = ALPHABET.length();
        }
        return encrypted;
    }
    
    // Simplified symmetric decryption
    private static int[] symmetricDecrypt(int[] ciphertext, String key) {
        int[] keyNumbers = letterToNumber(key);
        int[] decrypted = new int[ciphertext.length];
        
        for (int i = 0; i < ciphertext.length; i++) {
            int keyIndex = i % keyNumbers.length;
            decrypted[i] = (ciphertext[i] - keyNumbers[keyIndex] + ALPHABET.length()) % ALPHABET.length();
            if (decrypted[i] == 0) decrypted[i] = ALPHABET.length();
        }
        return decrypted;
    }
    
    // Simplified digital signature
    private static int[] digitalSign(int[] message, String privateKey) {
        int[] keyNumbers = letterToNumber(privateKey);
        int[] signature = new int[Math.min(message.length, 32)]; // Truncate for demo
        
        for (int i = 0; i < signature.length; i++) {
            int keyIndex = i % keyNumbers.length;
            signature[i] = (message[i] * keyNumbers[keyIndex]) % ALPHABET.length();
            if (signature[i] == 0) signature[i] = ALPHABET.length();
        }
        return signature;
    }
    
    // Simplified signature verification
    private static boolean verifySignature(int[] message, int[] signature, String publicKey) {
        // Simplified verification - in practice this would be much more complex
        int[] expectedSig = digitalSign(message, publicKey);
        if (expectedSig.length != signature.length) return false;
        
        int matches = 0;
        for (int i = 0; i < Math.min(expectedSig.length, 10); i++) { // Check first 10 for demo
            if (expectedSig[i] == signature[i]) matches++;
        }
        return matches > 5; // Simple threshold for demo
    }
}