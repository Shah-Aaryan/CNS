package org.example;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.math.BigInteger;
import java.security.*;
import java.security.cert.X509Certificate;
import java.util.*;

public class CertificateStatusSimulator {

    private static X509Certificate caCertificate;
    private static PrivateKey caPrivateKey;
    private static final Map<BigInteger, X509Certificate> issuedCertificates = new HashMap<>();
    private static final Set<BigInteger> revokedCertificates = new HashSet<>();
    private static final SecureRandom secureRandom = new SecureRandom();

    public static void main(String[] args) {
        Security.addProvider(new BouncyCastleProvider());
        BufferedReader input = new BufferedReader(new InputStreamReader(System.in));

        while (true) {
            System.out.println("\n Certificate Status Validation (OCSP Simulation) ");
            System.out.println("1. Create Root CA");
            System.out.println("2. Generate User Certificate");
            System.out.println("3. Revoke a Certificate");
            System.out.println("4. Perform OCSP Status Check");
            System.out.println("5. Exit");
            System.out.print("Enter choice: ");

            try {
                int option = Integer.parseInt(input.readLine());
                switch (option) {
                    case 1 -> createRootCA();
                    case 2 -> generateUserCertificate();
                    case 3 -> revokeCertificate();
                    case 4 -> performOCSPValidation();
                    case 5 -> {
                        System.out.println("Program terminated.");
                        return;
                    }
                    default -> System.out.println("Invalid option. Please try again.");
                }
            } catch (Exception e) {
                System.out.println("Error: " + e.getMessage());
            }
        }
    }

    private static void createRootCA() throws Exception {
        System.out.println("Creating Root CA certificate...");

        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048, secureRandom);
        KeyPair caKeyPair = generator.generateKeyPair();

        X500Name caDetails = new X500Name("CN=RootCA, O=ExampleCA, C=IN");
        BigInteger serialNumber = BigInteger.valueOf(System.currentTimeMillis());
        Date startDate = new Date();
        Date expiryDate = new Date(System.currentTimeMillis() + (10L * 365 * 24 * 60 * 60 * 1000));

        X509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                caDetails,
                serialNumber,
                startDate,
                expiryDate,
                caDetails,
                caKeyPair.getPublic()
        );

        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA").build(caKeyPair.getPrivate());
        X509CertificateHolder certHolder = certBuilder.build(signer);
        X509Certificate certificate = new JcaX509CertificateConverter().setProvider("BC").getCertificate(certHolder);

        caCertificate = certificate;
        caPrivateKey = caKeyPair.getPrivate();

        System.out.println("Root CA created successfully.");
        System.out.println("Serial Number: " + certificate.getSerialNumber());
        System.out.println("Subject: " + certificate.getSubjectX500Principal());
    }

    private static void generateUserCertificate() throws Exception {
        if (caCertificate == null) {
            System.out.println("Root CA not available. Please create one first.");
            return;
        }

        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048, secureRandom);
        KeyPair userKeyPair = generator.generateKeyPair();

        X500Name subject = new X500Name("CN=User-" + secureRandom.nextInt(1000) + ", O=TestUser, C=IN");
        BigInteger serialNumber = BigInteger.valueOf(System.currentTimeMillis());
        Date startDate = new Date();
        Date expiryDate = new Date(System.currentTimeMillis() + (365L * 24 * 60 * 60 * 1000));

        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                new X509CertificateHolder(caCertificate.getEncoded()).getSubject(),
                serialNumber,
                startDate,
                expiryDate,
                subject,
                userKeyPair.getPublic()
        );

        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA").build(caPrivateKey);
        X509CertificateHolder certHolder = builder.build(signer);
        X509Certificate issuedCert = new JcaX509CertificateConverter().setProvider("BC").getCertificate(certHolder);

        issuedCertificates.put(serialNumber, issuedCert);

        System.out.println("Certificate issued successfully.");
        System.out.println("Serial Number: " + serialNumber);
        System.out.println("Subject: " + issuedCert.getSubjectX500Principal());
    }

    private static void revokeCertificate() throws Exception {
        if (issuedCertificates.isEmpty()) {
            System.out.println("No certificates have been issued yet.");
            return;
        }

        System.out.println("List of issued certificates:");
        for (BigInteger serial : issuedCertificates.keySet()) {
            System.out.println("  " + serial);
        }

        System.out.print("Enter serial number to revoke: ");
        BufferedReader reader = new BufferedReader(new InputStreamReader(System.in));
        BigInteger serialNumber = new BigInteger(reader.readLine());

        if (!issuedCertificates.containsKey(serialNumber)) {
            System.out.println("Invalid serial number.");
            return;
        }

        revokedCertificates.add(serialNumber);
        System.out.println("Certificate revoked successfully.");
    }

    private static void performOCSPValidation() throws Exception {
        if (issuedCertificates.isEmpty()) {
            System.out.println("No issued certificates available for validation.");
            return;
        }

        System.out.println("Issued Certificates:");
        for (BigInteger serial : issuedCertificates.keySet()) {
            System.out.println("  " + serial);
        }

        System.out.print("Enter serial number to verify: ");
        BufferedReader reader = new BufferedReader(new InputStreamReader(System.in));
        BigInteger serialNumber = new BigInteger(reader.readLine());

        if (!issuedCertificates.containsKey(serialNumber)) {
            System.out.println("OCSP Response: UNKNOWN (Certificate not issued by current CA)");
            return;
        }

        if (revokedCertificates.contains(serialNumber)) {
            System.out.println("OCSP Response: REVOKED");
        } else {
            System.out.println("OCSP Response: VALID");
        }
    }
}
