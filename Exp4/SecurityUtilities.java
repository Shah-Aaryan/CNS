// SecurityUtilities.java
import java.security.*;
import java.security.spec.*;
import java.util.Base64;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class SecurityUtilities {
    private static final SecureRandom secureRandomGen = new SecureRandom();

    // RSA cryptographic operations
    public static KeyPair createRSAKeyPair(int keySize) throws Exception {
        KeyPairGenerator keyGenerator = KeyPairGenerator.getInstance("RSA");
        keyGenerator.initialize(keySize, secureRandomGen);
        return keyGenerator.generateKeyPair();
    }

    public static byte[] performRSAEncryption(PublicKey publicKey, byte[] plainData) throws Exception {
        Cipher encryptionCipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        encryptionCipher.init(Cipher.ENCRYPT_MODE, publicKey, secureRandomGen);
        return encryptionCipher.doFinal(plainData);
    }

    public static byte[] performRSADecryption(PrivateKey privateKey, byte[] encryptedData) throws Exception {
        Cipher decryptionCipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        decryptionCipher.init(Cipher.DECRYPT_MODE, privateKey);
        return decryptionCipher.doFinal(encryptedData);
    }

    public static byte[] createRSASignature(PrivateKey privateKey, byte[] dataToSign) throws Exception {
        Signature signatureAlgorithm = Signature.getInstance("SHA256withRSA");
        signatureAlgorithm.initSign(privateKey, secureRandomGen);
        signatureAlgorithm.update(dataToSign);
        return signatureAlgorithm.sign();
    }

    public static boolean validateRSASignature(PublicKey publicKey, byte[] originalData, byte[] signatureBytes) throws Exception {
        Signature verificationAlgorithm = Signature.getInstance("SHA256withRSA");
        verificationAlgorithm.initVerify(publicKey);
        verificationAlgorithm.update(originalData);
        return verificationAlgorithm.verify(signatureBytes);
    }

    // AES-GCM encryption wrapper class
    public static class SymmetricEncryptionResult {
        public final byte[] initializationVector;
        public final byte[] encryptedContent;
        
        public SymmetricEncryptionResult(byte[] iv, byte[] encrypted) { 
            this.initializationVector = iv; 
            this.encryptedContent = encrypted; 
        }
    }

    public static SymmetricEncryptionResult performAESGCMEncryption(byte[] symmetricKey, byte[] plaintextData) throws Exception {
        Cipher aesEncryptionCipher = Cipher.getInstance("AES/GCM/NoPadding");
        byte[] initVector = new byte[12];
        secureRandomGen.nextBytes(initVector);
        GCMParameterSpec gcmParameters = new GCMParameterSpec(128, initVector);
        SecretKeySpec keySpecification = new SecretKeySpec(symmetricKey, "AES");
        aesEncryptionCipher.init(Cipher.ENCRYPT_MODE, keySpecification, gcmParameters);
        byte[] ciphertextResult = aesEncryptionCipher.doFinal(plaintextData);
        return new SymmetricEncryptionResult(initVector, ciphertextResult);
    }

    public static byte[] performAESGCMDecryption(byte[] symmetricKey, byte[] initVector, byte[] encryptedData) throws Exception {
        Cipher aesDecryptionCipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec gcmParameters = new GCMParameterSpec(128, initVector);
        SecretKeySpec keySpecification = new SecretKeySpec(symmetricKey, "AES");
        aesDecryptionCipher.init(Cipher.DECRYPT_MODE, keySpecification, gcmParameters);
        return aesDecryptionCipher.doFinal(encryptedData);
    }

    // Base64 encoding utility methods
    public static String encodeToBase64(byte[] inputData) { 
        return Base64.getEncoder().encodeToString(inputData); 
    }
    
    public static byte[] decodeFromBase64(String base64String) { 
        return Base64.getDecoder().decode(base64String); 
    }

    public static PublicKey reconstructPublicKey(byte[] keyBytes, String algorithm) throws Exception {
        KeyFactory keyFactory = KeyFactory.getInstance(algorithm);
        X509EncodedKeySpec keySpecification = new X509EncodedKeySpec(keyBytes);
        return keyFactory.generatePublic(keySpecification);
    }
}