package com.ftn.bseppki.service;

import com.ftn.bseppki.dto.CreateRootCertificateRequest;
import com.ftn.bseppki.model.Certificate;
import com.ftn.bseppki.model.KeystorePassword;
import com.ftn.bseppki.model.User;
import com.ftn.bseppki.repository.CertificateRepository;
import com.ftn.bseppki.repository.KeystorePasswordRepository;
import com.ftn.bseppki.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.io.FileOutputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class CertificateService {

    private final CertificateRepository certificateRepository;
    private final KeystorePasswordRepository keystorePasswordRepository;
    private final UserRepository userRepository;

    @Value("${keystore.path:keystores/}")
    private String keystorePath;

    @Value("${keystore.master-key:defaultMasterKey12345678901234}")
    private String masterKey;

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    public Certificate createRootCertificate(CreateRootCertificateRequest request, String adminEmail) throws Exception {
        User admin = userRepository.findByEmail(adminEmail)
                .orElseThrow(() -> new RuntimeException("Admin nije pronađen"));
        if (admin.getRole() != User.Role.ADMIN) {
            throw new RuntimeException("Samo administrator može kreirati root sertifikat");
        }

        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", "BC");
        keyGen.initialize(4096);
        KeyPair keyPair = keyGen.generateKeyPair();

        X500NameBuilder nameBuilder = new X500NameBuilder(BCStyle.INSTANCE);
        nameBuilder.addRDN(BCStyle.CN, request.getCommonName());
        nameBuilder.addRDN(BCStyle.O, request.getOrganization());
        if (request.getOrganizationalUnit() != null) {
            nameBuilder.addRDN(BCStyle.OU, request.getOrganizationalUnit());
        }
        if (request.getCountry() != null) {
            nameBuilder.addRDN(BCStyle.C, request.getCountry());
        }
        X500Name subject = nameBuilder.build();

        Date notBefore = new Date();
        Date notAfter = Date.from(LocalDateTime.now()
                .plusYears(request.getValidityYears())
                .atZone(ZoneId.systemDefault())
                .toInstant());

        BigInteger serialNumber = new BigInteger(160, new SecureRandom());

        X509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                subject, serialNumber, notBefore, notAfter, subject, keyPair.getPublic());

        certBuilder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        certBuilder.addExtension(Extension.keyUsage, true,
                new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));

        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA")
                .setProvider("BC")
                .build(keyPair.getPrivate());

        X509Certificate cert = new JcaX509CertificateConverter()
                .setProvider("BC")
                .getCertificate(certBuilder.build(signer));

        String alias = "root-" + UUID.randomUUID().toString().substring(0, 8);
        String keystorePassword = generateRandomPassword();
        String encryptedPassword = encryptPassword(keystorePassword);

        saveToKeystore(alias, keyPair.getPrivate(), cert, keystorePassword);

        Certificate certificate = new Certificate();
        certificate.setSerialNumber(serialNumber.toString(16));
        certificate.setCommonName(request.getCommonName());
        certificate.setOrganization(request.getOrganization());
        certificate.setCertType("ROOT");
        certificate.setValidFrom(LocalDateTime.ofInstant(notBefore.toInstant(), ZoneId.systemDefault()));
        certificate.setValidTo(LocalDateTime.ofInstant(notAfter.toInstant(), ZoneId.systemDefault()));
        certificate.setOwner(admin);
        certificate.setKeystoreAlias(alias);
        certificate.setIssuerSerialNumber(serialNumber.toString(16));

        Certificate savedCertificate = certificateRepository.save(certificate);

        KeystorePassword savedPassword = new KeystorePassword();
        savedPassword.setOwner(admin);
        savedPassword.setKeystoreAlias(alias);
        savedPassword.setEncryptedPassword(encryptedPassword);
        keystorePasswordRepository.save(savedPassword);

        return savedCertificate;
    }

    private void saveToKeystore(String alias, PrivateKey privateKey,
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

    private String generateRandomPassword() {
        return UUID.randomUUID().toString().replace("-", "");
    }

    private String encryptPassword(String password) throws Exception {
        byte[] keyBytes = masterKey.substring(0, 32).getBytes();
        SecretKeySpec key = new SecretKeySpec(keyBytes, "AES");
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        byte[] encrypted = cipher.doFinal(password.getBytes());
        return Base64.getEncoder().encodeToString(encrypted);
    }

    public List<Certificate> getAllCertificates() {
        return certificateRepository.findAll();
    }
}
