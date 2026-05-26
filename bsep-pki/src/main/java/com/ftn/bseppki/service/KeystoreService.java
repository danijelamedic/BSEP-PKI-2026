package com.ftn.bseppki.service;

import com.ftn.bseppki.model.Certificate;
import com.ftn.bseppki.model.KeystorePassword;
import com.ftn.bseppki.model.User;
import com.ftn.bseppki.repository.KeystorePasswordRepository;
import lombok.RequiredArgsConstructor;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class KeystoreService {

    private final KeystorePasswordRepository keystorePasswordRepository;
    private final KeystorePasswordService keystorePasswordService;

    @Value("${keystore.path:keystores/}")
    private String keystorePath;

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    public void saveToKeystore(String alias, PrivateKey privateKey,
                               X509Certificate cert, String password) throws Exception {
        java.io.File dir = new java.io.File(keystorePath);
        if (!dir.exists()) {
            dir.mkdirs();
        }

        String keystoreFile = keystorePath + alias + ".p12";
        KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
        ks.load(null, password.toCharArray());
        ks.setKeyEntry(alias, privateKey, password.toCharArray(),
                new java.security.cert.Certificate[]{cert});

        try (FileOutputStream fos = new FileOutputStream(keystoreFile)) {
            ks.store(fos, password.toCharArray());
        }
    }

    public void saveToKeystoreWithChain(String alias, PrivateKey privateKey,
                                        X509Certificate[] chain, String password) throws Exception {
        java.io.File dir = new java.io.File(keystorePath);
        if (!dir.exists()) {
            dir.mkdirs();
        }

        String keystoreFile = keystorePath + alias + ".p12";
        KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
        ks.load(null, password.toCharArray());
        ks.setKeyEntry(alias, privateKey, password.toCharArray(), chain);

        try (FileOutputStream fos = new FileOutputStream(keystoreFile)) {
            ks.store(fos, password.toCharArray());
        }
    }

    public void saveEndEntityToKeystore(String alias, X509Certificate cert, String password) throws Exception {
        java.io.File dir = new java.io.File(keystorePath);
        if (!dir.exists()) {
            dir.mkdirs();
        }

        String keystoreFile = keystorePath + alias + ".p12";
        KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
        ks.load(null, password.toCharArray());
        ks.setCertificateEntry(alias, cert);

        try (FileOutputStream fos = new FileOutputStream(keystoreFile)) {
            ks.store(fos, password.toCharArray());
        }
    }

    public KeyStore loadKeystore(String alias, String password) throws Exception {
        String keystoreFile = keystorePath + alias + ".p12";
        KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
        try (java.io.FileInputStream fis = new java.io.FileInputStream(keystoreFile)) {
            ks.load(fis, password.toCharArray());
        }
        return ks;
    }

    public byte[] loadCertificateBytesFromKeystore(String alias) {
        try {
            java.security.cert.Certificate cert = loadCertificate(alias);
            byte[] encoded = cert.getEncoded();

            String pem = "-----BEGIN CERTIFICATE-----\n" +
                    Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(encoded) +
                    "\n-----END CERTIFICATE-----\n";
            return pem.getBytes(StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new RuntimeException("Greška pri učitavanju sertifikata iz keystore-a", e);
        }
    }

    public X509Certificate loadX509Certificate(String alias) {
        try {
            return (X509Certificate) loadCertificate(alias);
        } catch (Exception e) {
            throw new RuntimeException("Greška pri učitavanju X509 sertifikata iz keystore-a", e);
        }
    }

    public CertificateService.IssuerKeyMaterial loadIssuerKeyMaterial(Certificate certificate) {
        try {
            String alias = certificate.getKeystoreAlias();

            KeystorePassword kp = keystorePasswordRepository.findByKeystoreAlias(alias)
                    .orElseThrow(() -> new RuntimeException("Lozinka za keystore nije pronađena"));
            String password = keystorePasswordService.decryptPasswordForOwner(kp.getEncryptedPassword(), kp.getOwner());

            KeyStore ks = loadKeystore(alias, password);
            PrivateKey privateKey = (PrivateKey) ks.getKey(alias, password.toCharArray());
            X509Certificate x509Certificate = (X509Certificate) ks.getCertificate(alias);

            return new CertificateService.IssuerKeyMaterial(privateKey, x509Certificate);
        } catch (Exception e) {
            throw new RuntimeException("Greška pri učitavanju issuer ključa iz keystore-a", e);
        }
    }

    public String saveTrustedCertificateToKeystore(X509Certificate cert, User owner) {
        try {
            String alias = "ee-" + UUID.randomUUID().toString().substring(0, 8);
            String password = keystorePasswordService.generateRandomPassword();
            String encryptedPassword = keystorePasswordService.encryptPasswordForOwner(password, owner);

            java.io.File dir = new java.io.File(keystorePath);
            if (!dir.exists()) {
                dir.mkdirs();
            }

            String keystoreFile = keystorePath + alias + ".p12";

            KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
            ks.load(null, password.toCharArray());
            ks.setCertificateEntry(alias, cert);

            try (FileOutputStream fos = new FileOutputStream(keystoreFile)) {
                ks.store(fos, password.toCharArray());
            }

            KeystorePassword keystorePassword = new KeystorePassword();
            keystorePassword.setOwner(owner);
            keystorePassword.setKeystoreAlias(alias);
            keystorePassword.setEncryptedPassword(encryptedPassword);
            keystorePasswordRepository.save(keystorePassword);

            return alias;
        } catch (Exception e) {
            throw new RuntimeException("Greška pri čuvanju EE sertifikata u keystore", e);
        }
    }

    public X509Certificate[] loadCertificateChain(String alias, String password) {
        try {
            KeyStore ks = loadKeystore(alias, password);
            java.security.cert.Certificate[] chain = ks.getCertificateChain(alias);

            if (chain == null || chain.length == 0) {
                java.security.cert.Certificate certificate = ks.getCertificate(alias);
                if (certificate == null) {
                    throw new RuntimeException("Lanac sertifikata nije pronađen u keystore-u");
                }
                return new X509Certificate[]{(X509Certificate) certificate};
            }

            X509Certificate[] x509Chain = new X509Certificate[chain.length];
            for (int i = 0; i < chain.length; i++) {
                x509Chain[i] = (X509Certificate) chain[i];
            }
            return x509Chain;
        } catch (Exception e) {
            throw new RuntimeException("Greška pri učitavanju lanca sertifikata iz keystore-a", e);
        }
    }

    private java.security.cert.Certificate loadCertificate(String alias) throws Exception {
        String keystoreFile = keystorePath + alias + ".p12";

        KeystorePassword kp = keystorePasswordRepository.findByKeystoreAlias(alias)
                .orElseThrow(() -> new RuntimeException("Lozinka za keystore nije pronađena"));
        String password = keystorePasswordService.decryptPasswordForOwner(kp.getEncryptedPassword(), kp.getOwner());

        KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
        try (java.io.FileInputStream fis = new java.io.FileInputStream(keystoreFile)) {
            ks.load(fis, password.toCharArray());
        }

        return ks.getCertificate(alias);
    }
}
