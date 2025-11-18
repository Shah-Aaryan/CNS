package org.example;

import java.io.*;
import java.math.BigInteger;
import java.security.*;
import java.security.cert.*;
import java.security.interfaces.RSAPublicKey;
import java.util.*;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.*;
import org.bouncycastle.cert.jcajce.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.operator.*;
import org.bouncycastle.operator.jcajce.*;
import org.bouncycastle.pkcs.*;
import org.bouncycastle.pkcs.jcajce.*;

public class PKISystem {

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    static Scanner inputScanner = new Scanner(System.in);
    static Map<BigInteger, X509Certificate> certStore = new HashMap<>();
    static Set<BigInteger> revokedCerts = new HashSet<>();
    static X509Certificate rootCertificate;
    static PrivateKey rootKey;

    public static void main(String[] args) throws Exception {
        int option;
        do {
            System.out.println("\nPKI Management Menu ");
            System.out.println("1. Inspect Certificate");
            System.out.println("2. Validate Certificate Chain");
            System.out.println("3. CA Functions (Issue/Revoke)");
            System.out.println("4. Check Certificate Status");
            System.out.println("5. Exit");
            System.out.print("Select option: ");
            option = Integer.parseInt(inputScanner.nextLine());

            switch (option) {
                case 1 -> showCertDetails();
                case 2 -> validateChain();
                case 3 -> caMenu();
                case 4 -> statusCheck();
                case 5 -> System.out.println("Shutting down...");
                default -> System.out.println("Invalid option.");
            }
        } while (option != 5);
    }

    static void showCertDetails() throws Exception {
        System.out.print("Certificate path (PEM/DER): ");
        String certPath = inputScanner.nextLine();
        X509Certificate cert = loadX509(certPath);

        System.out.println(" Certificate Info ");
        System.out.println("Version: " + cert.getVersion());
        System.out.println("Serial No: " + cert.getSerialNumber());
        System.out.println("Issuer: " + cert.getIssuerX500Principal());
        System.out.println("Subject: " + cert.getSubjectX500Principal());
        System.out.println("Valid From: " + cert.getNotBefore());
        System.out.println("Valid Until: " + cert.getNotAfter());
        System.out.println("Signature Algorithm: " + cert.getSigAlgName());

        PublicKey key = cert.getPublicKey();
        System.out.println("Public Key Type: " + key.getAlgorithm());
        if (key instanceof RSAPublicKey rsaKey) {
            System.out.println("RSA Key Size: " + rsaKey.getModulus().bitLength());
        }

        boolean[] keyUsage = cert.getKeyUsage();
        if (keyUsage != null) System.out.println("Key Usage: " + Arrays.toString(keyUsage));
        System.out.println("Basic Constraints: " + cert.getBasicConstraints());

        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        byte[] digest = sha.digest(cert.getEncoded());
        System.out.print("SHA-256 Fingerprint: ");
        for (byte b : digest) System.out.printf("%02X:", b);
        System.out.println();
    }

    static void validateChain() throws Exception {
        System.out.print("End-entity certificate path: ");
        X509Certificate endEntity = loadX509(inputScanner.nextLine());

        if (rootCertificate == null) {
            System.out.println("Root CA is not initialized.");
            return;
        }

        List<X509Certificate> chain = Arrays.asList(endEntity, rootCertificate);
        for (int i = 0; i < chain.size() - 1; i++) {
            X509Certificate cert = chain.get(i);
            X509Certificate signer = chain.get(i + 1);

            cert.checkValidity();
            cert.verify(signer.getPublicKey());
            System.out.println("Verified issuer: " + signer.getSubjectX500Principal().getName());
        }
        System.out.println("Certificate chain validated successfully.");
    }

    static void caMenu() throws Exception {
        System.out.println("1. Create Root CA");
        System.out.println("2. Issue Certificate from CSR");
        System.out.println("3. Revoke Certificate");
        System.out.print("Select: ");
        int choice = Integer.parseInt(inputScanner.nextLine());

        switch (choice) {
            case 1 -> generateRootCA();
            case 2 -> issueCertFromCSR();
            case 3 -> revokeCert();
        }
    }

    static void statusCheck() {
        System.out.print("Enter serial number: ");
        BigInteger serial = new BigInteger(inputScanner.nextLine());
        if (revokedCerts.contains(serial)) System.out.println("Certificate is REVOKED");
        else if (certStore.containsKey(serial)) System.out.println("Certificate is VALID");
        else System.out.println("Certificate NOT FOUND");
    }

    // ===== Helper Methods =====

    static void generateRootCA() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        KeyPair pair = gen.generateKeyPair();
        rootKey = pair.getPrivate();

        X500Name issuerName = new X500Name("CN=RootCA,O=MyOrg,C=IN");
        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                issuerName,
                BigInteger.valueOf(new SecureRandom().nextInt(Integer.MAX_VALUE)),
                new Date(System.currentTimeMillis() - 1000L * 60),
                new Date(System.currentTimeMillis() + 10L * 365 * 24 * 60 * 60 * 1000),
                issuerName,
                pair.getPublic()
        );
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));

        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").build(rootKey);
        X509CertificateHolder holder = builder.build(signer);
        rootCertificate = new JcaX509CertificateConverter().getCertificate(holder);

        certStore.put(rootCertificate.getSerialNumber(), rootCertificate);
        System.out.println("Root CA created successfully.");
    }

    static void issueCertFromCSR() throws Exception {
        System.out.print("CSR file path (PEM): ");
        String csrPath = inputScanner.nextLine();
        PEMParser parser = new PEMParser(new FileReader(csrPath));
        PKCS10CertificationRequest csr = (PKCS10CertificationRequest) parser.readObject();

        X500Name subj = csr.getSubject();
        PublicKey pub = new JcaPKCS10CertificationRequest(csr).getPublicKey();

        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                rootCertificate,
                BigInteger.valueOf(new SecureRandom().nextInt(Integer.MAX_VALUE)),
                new Date(),
                new Date(System.currentTimeMillis() + 365L * 24 * 60 * 60 * 1000),
                subj,
                pub
        );

        builder.addExtension(Extension.basicConstraints, false, new BasicConstraints(false));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment));

        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").build(rootKey);
        X509CertificateHolder holder = builder.build(signer);

        X509Certificate cert = new JcaX509CertificateConverter().getCertificate(holder);
        certStore.put(cert.getSerialNumber(), cert);

        System.out.println("Certificate issued, Serial: " + cert.getSerialNumber());
    }

    static void revokeCert() {
        System.out.print("Serial to revoke: ");
        BigInteger serial = new BigInteger(inputScanner.nextLine());
        if (certStore.containsKey(serial)) {
            revokedCerts.add(serial);
            System.out.println("Certificate revoked.");
        } else System.out.println("Certificate not found.");
    }

    static X509Certificate loadX509(String path) throws Exception {
        if (path.endsWith(".pem")) {
            try (PEMParser pem = new PEMParser(new FileReader(path))) {
                Object obj = pem.readObject();
                if (obj instanceof X509CertificateHolder holder) {
                    return new JcaX509CertificateConverter().getCertificate(holder);
                } else throw new CertificateException("Invalid PEM file");
            }
        } else {
            try (FileInputStream fis = new FileInputStream(path)) {
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                return (X509Certificate) cf.generateCertificate(fis);
            }
        }
    }
}
