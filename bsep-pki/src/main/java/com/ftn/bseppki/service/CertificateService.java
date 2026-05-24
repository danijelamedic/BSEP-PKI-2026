package com.ftn.bseppki.service;

import com.ftn.bseppki.dto.CertificateResponse;
import com.ftn.bseppki.dto.CreateEndEntityCertificateRequest;
import com.ftn.bseppki.dto.CreateIntermediateCertificateRequest;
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
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.FileOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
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
import java.util.Locale;
import java.util.Set;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class CertificateService {
    private static final int GCM_IV_LENGTH = 12;
    private static final int GCM_TAG_LENGTH_BITS = 128;
    private static final int KEYSTORE_PASSWORD_LENGTH = 32;
    private static final String PASSWORD_CHARSET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    private static final Set<String> SUPPORTED_KEY_USAGES = Set.of("KEY_CERT_SIGN", "CRL_SIGN");

    private final CertificateRepository certificateRepository;
    private final KeystorePasswordRepository keystorePasswordRepository;
    private final UserRepository userRepository;

    @Value("${keystore.path:keystores/}")
    private String keystorePath;

    @Value("${keystore.master-key}")
    private String masterKey;

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    @Transactional
    public CertificateResponse createRootCertificate(CreateRootCertificateRequest request, String adminEmail) {
        try {
            User admin = validateAdmin(adminEmail);
            KeyPair keyPair = generateKeyPair();
            X500Name subject = buildSubject(request);

            Date notBefore = new Date();
            Date notAfter = Date.from(LocalDateTime.now()
                    .plusYears(request.getValidityYears())
                    .atZone(ZoneId.systemDefault())
                    .toInstant());
            BigInteger serialNumber = new BigInteger(160, new SecureRandom());

            X509Certificate cert = generateRootCertificate(
                    subject, keyPair, notBefore, notAfter, serialNumber, request.getKeyUsages(),
                    request.isSubjectKeyIdentifier(), request.isAuthorityKeyIdentifier());
            String alias = generateKeystoreAlias();
            String keystorePassword = generateRandomPassword();
            String encryptedPassword = encryptPassword(keystorePassword);

            saveToKeystore(alias, keyPair.getPrivate(), cert, keystorePassword);

            Certificate savedCertificate = certificateRepository.save(
                    buildCertificateEntity(request, admin, serialNumber, notBefore, notAfter, alias)
            );
            keystorePasswordRepository.save(
                    buildKeystorePasswordEntity(admin, alias, encryptedPassword)
            );

            return toCertificateResponse(savedCertificate);
        } catch (Exception e) {
            throw new RuntimeException("Greška pri kreiranju root sertifikata", e);
        }
    }

    @Transactional
    public CertificateResponse createIntermediateCertificate(
            CreateIntermediateCertificateRequest request, String adminEmail) {
        try {
            User admin = validateAdmin(adminEmail);

            Certificate issuerEntity = certificateRepository
                    .findBySerialNumber(request.getIssuerSerialNumber())
                    .orElseThrow(() -> new RuntimeException("Issuer sertifikat nije pronađen"));

            validateIssuer(issuerEntity);

            String issuerAlias = issuerEntity.getKeystoreAlias();
            KeystorePassword issuerKp = keystorePasswordRepository.findByKeystoreAlias(issuerAlias)
                    .orElseThrow(() -> new RuntimeException("Lozinka za issuer keystore nije pronađena"));
            String issuerPassword = decryptPassword(issuerKp.getEncryptedPassword());

            KeyStore issuerKs = loadKeystore(issuerAlias, issuerPassword);
            PrivateKey issuerPrivateKey = (PrivateKey) issuerKs.getKey(issuerAlias, issuerPassword.toCharArray());
            X509Certificate issuerCert = (X509Certificate) issuerKs.getCertificate(issuerAlias);

            KeyPair keyPair = generateKeyPair();
            X500Name subject = buildSubjectFromIntermediateRequest(request);
            X500Name issuerName = new X500Name(issuerCert.getSubjectX500Principal().getName());

            Date notBefore = new Date();
            Date notAfter = calculateNotAfter(request.getValidityYears(), issuerCert);
            BigInteger serialNumber = new BigInteger(160, new SecureRandom());

            X509Certificate newCert = generateSignedCertificate(
                    subject, issuerName, keyPair.getPublic(), issuerPrivateKey,
                    notBefore, notAfter, serialNumber,
                    request.getKeyUsages(), true,
                    request.isSubjectKeyIdentifier(), request.isAuthorityKeyIdentifier(),
                    issuerCert);

            String alias = "intermediate-" + UUID.randomUUID().toString().substring(0, 8);
            String keystorePassword = generateRandomPassword();
            String encryptedPassword = encryptPassword(keystorePassword);

            saveToKeystoreWithChain(alias, keyPair.getPrivate(),
                    new X509Certificate[]{newCert, issuerCert}, keystorePassword);

            Certificate savedCert = certificateRepository.save(
                    buildCertificateEntityGeneric(
                            request.getCommonName(), request.getOrganization(),
                            admin, serialNumber, notBefore, notAfter,
                            alias, "INTERMEDIATE", issuerEntity.getSerialNumber())
            );
            keystorePasswordRepository.save(
                    buildKeystorePasswordEntity(admin, alias, encryptedPassword));

            return toCertificateResponse(savedCert);
        } catch (Exception e) {
            throw new RuntimeException("Greška pri kreiranju intermediate sertifikata", e);
        }
    }

    @Transactional
    public CertificateResponse createEndEntityCertificate(
            CreateEndEntityCertificateRequest request, String adminEmail) {
        try {
            User admin = validateAdmin(adminEmail);

            Certificate issuerEntity = certificateRepository
                    .findBySerialNumber(request.getIssuerSerialNumber())
                    .orElseThrow(() -> new RuntimeException("Issuer sertifikat nije pronađen"));

            validateIssuer(issuerEntity);

            String issuerAlias = issuerEntity.getKeystoreAlias();
            KeystorePassword issuerKp = keystorePasswordRepository.findByKeystoreAlias(issuerAlias)
                    .orElseThrow(() -> new RuntimeException("Lozinka za issuer keystore nije pronađena"));
            String issuerPassword = decryptPassword(issuerKp.getEncryptedPassword());

            KeyStore issuerKs = loadKeystore(issuerAlias, issuerPassword);
            PrivateKey issuerPrivateKey = (PrivateKey) issuerKs.getKey(issuerAlias, issuerPassword.toCharArray());
            X509Certificate issuerCert = (X509Certificate) issuerKs.getCertificate(issuerAlias);

            KeyPair keyPair = generateKeyPair();
            X500Name subject = buildSubjectFromEndEntityRequest(request);
            X500Name issuerName = new X500Name(issuerCert.getSubjectX500Principal().getName());

            Date notBefore = new Date();
            Date notAfter = calculateNotAfter(request.getValidityYears(), issuerCert);
            BigInteger serialNumber = new BigInteger(160, new SecureRandom());

            X509Certificate newCert = generateSignedCertificate(
                    subject, issuerName, keyPair.getPublic(), issuerPrivateKey,
                    notBefore, notAfter, serialNumber,
                    request.getKeyUsages(), false,
                    request.isSubjectKeyIdentifier(), request.isAuthorityKeyIdentifier(),
                    issuerCert);

            String alias = "ee-" + UUID.randomUUID().toString().substring(0, 8);
            String keystorePassword = generateRandomPassword();
            String encryptedPassword = encryptPassword(keystorePassword);

            saveEndEntityToKeystore(alias, newCert, keystorePassword);

            Certificate savedCert = certificateRepository.save(
                    buildCertificateEntityGeneric(
                            request.getCommonName(), request.getOrganization(),
                            admin, serialNumber, notBefore, notAfter,
                            alias, "END_ENTITY", issuerEntity.getSerialNumber())
            );
            keystorePasswordRepository.save(
                    buildKeystorePasswordEntity(admin, alias, encryptedPassword));

            return toCertificateResponse(savedCert);
        } catch (Exception e) {
            throw new RuntimeException("Greška pri kreiranju end-entity sertifikata", e);
        }
    }

    private User validateAdmin(String adminEmail) {
        User admin = userRepository.findByEmail(adminEmail)
                .orElseThrow(() -> new RuntimeException("Admin nije pronađen"));
        if (admin.getRole() != User.Role.ADMIN) {
            throw new RuntimeException("Samo administrator može kreirati root sertifikat");
        }
        return admin;
    }

    private void validateIssuer(Certificate issuerEntity) {
        if (issuerEntity.isRevoked()) {
            throw new RuntimeException("Issuer sertifikat je povučen i ne može se koristiti za potpisivanje");
        }
        if (issuerEntity.getValidTo().isBefore(LocalDateTime.now())) {
            throw new RuntimeException("Issuer sertifikat je istekao");
        }
        if (!issuerEntity.getCertType().equals("ROOT") &&
                !issuerEntity.getCertType().equals("INTERMEDIATE")) {
            throw new RuntimeException("Izabrani sertifikat nije CA sertifikat");
        }
    }

    private KeyPair generateKeyPair() throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", "BC");
        SecureRandom secureRandom = new SecureRandom();
        keyGen.initialize(4096, secureRandom);
        return keyGen.generateKeyPair();
    }

    private X500Name buildSubject(CreateRootCertificateRequest request) {
        X500NameBuilder nameBuilder = new X500NameBuilder(BCStyle.INSTANCE);
        nameBuilder.addRDN(BCStyle.CN, request.getCommonName());
        nameBuilder.addRDN(BCStyle.O, request.getOrganization());
        if (hasText(request.getOrganizationalUnit())) {
            nameBuilder.addRDN(BCStyle.OU, request.getOrganizationalUnit());
        }
        if (hasText(request.getCountry())) {
            nameBuilder.addRDN(BCStyle.C, request.getCountry());
        }
        return nameBuilder.build();
    }

    private X500Name buildSubjectFromIntermediateRequest(CreateIntermediateCertificateRequest request) {
        X500NameBuilder nameBuilder = new X500NameBuilder(BCStyle.INSTANCE);
        nameBuilder.addRDN(BCStyle.CN, request.getCommonName());
        nameBuilder.addRDN(BCStyle.O, request.getOrganization());
        if (hasText(request.getOrganizationalUnit())) {
            nameBuilder.addRDN(BCStyle.OU, request.getOrganizationalUnit());
        }
        if (hasText(request.getCountry())) {
            nameBuilder.addRDN(BCStyle.C, request.getCountry());
        }
        return nameBuilder.build();
    }

    private X500Name buildSubjectFromEndEntityRequest(CreateEndEntityCertificateRequest request) {
        X500NameBuilder nameBuilder = new X500NameBuilder(BCStyle.INSTANCE);
        nameBuilder.addRDN(BCStyle.CN, request.getCommonName());
        nameBuilder.addRDN(BCStyle.O, request.getOrganization());
        if (hasText(request.getOrganizationalUnit())) {
            nameBuilder.addRDN(BCStyle.OU, request.getOrganizationalUnit());
        }
        if (hasText(request.getCountry())) {
            nameBuilder.addRDN(BCStyle.C, request.getCountry());
        }
        return nameBuilder.build();
    }

    private X509Certificate generateRootCertificate(X500Name subject, KeyPair keyPair, Date notBefore,
                                                    Date notAfter, BigInteger serialNumber,
                                                    List<String> requestedKeyUsages,
                                                    boolean includeSubjectKeyIdentifier,
                                                    boolean includeAuthorityKeyIdentifier) throws Exception {
        X509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                subject, serialNumber, notBefore, notAfter, subject, keyPair.getPublic());

        certBuilder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        int keyUsageMask = buildKeyUsageMask(requestedKeyUsages);
        if (keyUsageMask != 0) {
            certBuilder.addExtension(Extension.keyUsage, true, new KeyUsage(keyUsageMask));
        }
        addOptionalKeyIdentifierExtensions(
                certBuilder, keyPair, includeSubjectKeyIdentifier, includeAuthorityKeyIdentifier);

        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA")
                .setProvider("BC")
                .build(keyPair.getPrivate());

        X509Certificate cert = new JcaX509CertificateConverter()
                .setProvider("BC")
                .getCertificate(certBuilder.build(signer));
        cert.checkValidity();
        cert.verify(keyPair.getPublic());
        return cert;
    }

    private X509Certificate generateSignedCertificate(
            X500Name subject, X500Name issuer, java.security.PublicKey subjectPublicKey,
            PrivateKey issuerPrivateKey, Date notBefore, Date notAfter,
            BigInteger serialNumber, List<String> requestedKeyUsages,
            boolean isCA, boolean includeSubjectKeyIdentifier,
            boolean includeAuthorityKeyIdentifier,
            X509Certificate issuerCert) throws Exception {

        X509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                issuer, serialNumber, notBefore, notAfter, subject, subjectPublicKey);

        certBuilder.addExtension(Extension.basicConstraints, true, new BasicConstraints(isCA));

        int keyUsageMask = buildKeyUsageMask(requestedKeyUsages);
        if (keyUsageMask != 0) {
            certBuilder.addExtension(Extension.keyUsage, true, new KeyUsage(keyUsageMask));
        }

        JcaX509ExtensionUtils extensionUtils = new JcaX509ExtensionUtils();
        if (includeSubjectKeyIdentifier) {
            certBuilder.addExtension(Extension.subjectKeyIdentifier, false,
                    extensionUtils.createSubjectKeyIdentifier(subjectPublicKey));
        }
        if (includeAuthorityKeyIdentifier) {
            certBuilder.addExtension(Extension.authorityKeyIdentifier, false,
                    extensionUtils.createAuthorityKeyIdentifier(issuerCert.getPublicKey()));
        }

        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA")
                .setProvider("BC")
                .build(issuerPrivateKey);

        X509Certificate cert = new JcaX509CertificateConverter()
                .setProvider("BC")
                .getCertificate(certBuilder.build(signer));

        cert.checkValidity();
        cert.verify(issuerCert.getPublicKey());
        return cert;
    }

    private void addOptionalKeyIdentifierExtensions(X509v3CertificateBuilder certBuilder, KeyPair keyPair,
                                                    boolean includeSubjectKeyIdentifier,
                                                    boolean includeAuthorityKeyIdentifier) throws Exception {
        JcaX509ExtensionUtils extensionUtils = new JcaX509ExtensionUtils();

        if (includeSubjectKeyIdentifier) {
            certBuilder.addExtension(
                    Extension.subjectKeyIdentifier,
                    false,
                    extensionUtils.createSubjectKeyIdentifier(keyPair.getPublic())
            );
        }

        if (includeAuthorityKeyIdentifier) {
            certBuilder.addExtension(
                    Extension.authorityKeyIdentifier,
                    false,
                    extensionUtils.createAuthorityKeyIdentifier(keyPair.getPublic())
            );
        }
    }

    private int buildKeyUsageMask(List<String> requestedKeyUsages) {
        if (requestedKeyUsages == null || requestedKeyUsages.isEmpty()) {
            return 0;
        }

        int mask = 0;
        for (String keyUsage : requestedKeyUsages) {
            String normalized = normalizeKeyUsage(keyUsage);
            mask |= switch (normalized) {
                case "KEY_CERT_SIGN" -> KeyUsage.keyCertSign;
                case "CRL_SIGN" -> KeyUsage.cRLSign;
                default -> throw new RuntimeException("Nepodržana key usage ekstenzija: " + keyUsage);
            };
        }
        return mask;
    }

    private String normalizeKeyUsage(String keyUsage) {
        if (keyUsage == null) {
            throw new RuntimeException("Key usage vrednost ne sme biti null");
        }

        String normalized = keyUsage.trim().toUpperCase(Locale.ROOT);
        if (!SUPPORTED_KEY_USAGES.contains(normalized)) {
            throw new RuntimeException("Nepodržana key usage ekstenzija: " + keyUsage);
        }
        return normalized;
    }

    private String generateKeystoreAlias() {
        return "root-" + UUID.randomUUID().toString().substring(0, 8);
    }

    private KeyStore loadKeystore(String alias, String password) throws Exception {
        String keystoreFile = keystorePath + alias + ".p12";
        KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
        try (java.io.FileInputStream fis = new java.io.FileInputStream(keystoreFile)) {
            ks.load(fis, password.toCharArray());
        }
        return ks;
    }

    private Date calculateNotAfter(int requestedYears, X509Certificate issuerCert) {
        Date requestedNotAfter = Date.from(LocalDateTime.now()
                .plusYears(requestedYears)
                .atZone(ZoneId.systemDefault())
                .toInstant());
        Date issuerNotAfter = issuerCert.getNotAfter();
        return requestedNotAfter.before(issuerNotAfter) ? requestedNotAfter : issuerNotAfter;
    }

    private Certificate buildCertificateEntity(CreateRootCertificateRequest request, User admin,
                                               BigInteger serialNumber, Date notBefore, Date notAfter,
                                               String alias) {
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
        return certificate;
    }

    private Certificate buildCertificateEntityGeneric(
            String commonName, String organization, User owner,
            BigInteger serialNumber, Date notBefore, Date notAfter,
            String alias, String certType, String issuerSerialNumber) {
        Certificate certificate = new Certificate();
        certificate.setSerialNumber(serialNumber.toString(16));
        certificate.setCommonName(commonName);
        certificate.setOrganization(organization);
        certificate.setCertType(certType);
        certificate.setValidFrom(LocalDateTime.ofInstant(notBefore.toInstant(), ZoneId.systemDefault()));
        certificate.setValidTo(LocalDateTime.ofInstant(notAfter.toInstant(), ZoneId.systemDefault()));
        certificate.setOwner(owner);
        certificate.setKeystoreAlias(alias);
        certificate.setIssuerSerialNumber(issuerSerialNumber);
        return certificate;
    }

    private KeystorePassword buildKeystorePasswordEntity(User admin, String alias, String encryptedPassword) {
        KeystorePassword keystorePassword = new KeystorePassword();
        keystorePassword.setOwner(admin);
        keystorePassword.setKeystoreAlias(alias);
        keystorePassword.setEncryptedPassword(encryptedPassword);
        return keystorePassword;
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

    private void saveToKeystoreWithChain(String alias, PrivateKey privateKey,
                                         X509Certificate[] chain, String password) throws Exception {
        java.io.File dir = new java.io.File(keystorePath);
        if (!dir.exists()) dir.mkdirs();

        String keystoreFile = keystorePath + alias + ".p12";
        KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
        ks.load(null, password.toCharArray());
        ks.setKeyEntry(alias, privateKey, password.toCharArray(), chain);

        try (FileOutputStream fos = new FileOutputStream(keystoreFile)) {
            ks.store(fos, password.toCharArray());
        }
    }

    private void saveEndEntityToKeystore(String alias, X509Certificate cert, String password) throws Exception {
        java.io.File dir = new java.io.File(keystorePath);
        if (!dir.exists()) dir.mkdirs();

        String keystoreFile = keystorePath + alias + ".p12";
        KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
        ks.load(null, password.toCharArray());
        ks.setCertificateEntry(alias, cert);

        try (FileOutputStream fos = new FileOutputStream(keystoreFile)) {
            ks.store(fos, password.toCharArray());
        }
    }

    private String generateRandomPassword() {
        SecureRandom secureRandom = new SecureRandom();
        StringBuilder password = new StringBuilder(KEYSTORE_PASSWORD_LENGTH);
        for (int i = 0; i < KEYSTORE_PASSWORD_LENGTH; i++) {
            int index = secureRandom.nextInt(PASSWORD_CHARSET.length());
            password.append(PASSWORD_CHARSET.charAt(index));
        }
        return password.toString();
    }

    private String encryptPassword(String password) throws Exception {
        validateMasterKey();
        byte[] keyBytes = masterKey.substring(0, 32).getBytes(StandardCharsets.UTF_8);
        SecretKeySpec key = new SecretKeySpec(keyBytes, "AES");
        byte[] iv = new byte[GCM_IV_LENGTH];
        new SecureRandom().nextBytes(iv);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv);
        cipher.init(Cipher.ENCRYPT_MODE, key, gcmSpec);
        byte[] encrypted = cipher.doFinal(password.getBytes(StandardCharsets.UTF_8));

        byte[] combined = new byte[iv.length + encrypted.length];
        System.arraycopy(iv, 0, combined, 0, iv.length);
        System.arraycopy(encrypted, 0, combined, iv.length, encrypted.length);

        return Base64.getEncoder().encodeToString(combined);
    }

    private void validateMasterKey() {
        if (masterKey == null || masterKey.length() < 32) {
            throw new IllegalStateException("keystore.master-key mora imati najmanje 32 karaktera");
        }
    }

    private boolean hasText(String value) {
        return value != null && !value.trim().isEmpty();
    }

    public List<CertificateResponse> getAllCertificates() {
        return certificateRepository.findAll().stream()
                .map(this::toCertificateResponse)
                .toList();
    }

    private CertificateResponse toCertificateResponse(Certificate certificate) {
        CertificateResponse response = new CertificateResponse();
        response.setId(certificate.getId());
        response.setSerialNumber(certificate.getSerialNumber());
        response.setCommonName(certificate.getCommonName());
        response.setOrganization(certificate.getOrganization());
        response.setIssuerSerialNumber(certificate.getIssuerSerialNumber());
        response.setCertType(certificate.getCertType());
        response.setValidFrom(certificate.getValidFrom());
        response.setValidTo(certificate.getValidTo());
        response.setRevoked(certificate.isRevoked());
        response.setKeystoreAlias(certificate.getKeystoreAlias());
        response.setCreatedAt(certificate.getCreatedAt());
        return response;
    }

    public byte[] downloadCertificate(String serialNumber) {
        Certificate cert = certificateRepository.findBySerialNumber(serialNumber)
                .orElseThrow(() -> new RuntimeException("Sertifikat nije pronađen"));
        return loadCertificateBytesFromKeystore(cert.getKeystoreAlias());
    }

    private byte[] loadCertificateBytesFromKeystore(String alias) {
        try {
            String keystoreFile = keystorePath + alias + ".p12";

            KeystorePassword kp = keystorePasswordRepository.findByKeystoreAlias(alias)
                    .orElseThrow(() -> new RuntimeException("Lozinka za keystore nije pronađena"));
            String password = decryptPassword(kp.getEncryptedPassword());

            KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
            try (java.io.FileInputStream fis = new java.io.FileInputStream(keystoreFile)) {
                ks.load(fis, password.toCharArray());
            }

            java.security.cert.Certificate cert = ks.getCertificate(alias);
            byte[] encoded = cert.getEncoded();

            String pem = "-----BEGIN CERTIFICATE-----\n" +
                    Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(encoded) +
                    "\n-----END CERTIFICATE-----\n";
            return pem.getBytes(StandardCharsets.UTF_8);

        } catch (Exception e) {
            throw new RuntimeException("Greška pri učitavanju sertifikata iz keystore-a", e);
        }
    }

    private String decryptPassword(String encryptedBase64) throws Exception {
        validateMasterKey();
        byte[] keyBytes = masterKey.substring(0, 32).getBytes(StandardCharsets.UTF_8);
        SecretKeySpec key = new SecretKeySpec(keyBytes, "AES");

        byte[] combined = Base64.getDecoder().decode(encryptedBase64);
        byte[] iv = new byte[GCM_IV_LENGTH];
        byte[] encrypted = new byte[combined.length - GCM_IV_LENGTH];
        System.arraycopy(combined, 0, iv, 0, GCM_IV_LENGTH);
        System.arraycopy(combined, GCM_IV_LENGTH, encrypted, 0, encrypted.length);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
        return new String(cipher.doFinal(encrypted), StandardCharsets.UTF_8);
    }

    public List<CertificateResponse> getCertificatesForUser(String email) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("Korisnik nije pronađen"));

        return certificateRepository.findByOwner(user).stream()
                .map(this::toCertificateResponse)
                .toList();
    }
  
    public IssuerKeyMaterial loadIssuerKeyMaterial(Certificate certificate) {
        try {
            String alias = certificate.getKeystoreAlias();
            String keystoreFile = keystorePath + alias + ".p12";

            KeystorePassword kp = keystorePasswordRepository.findByKeystoreAlias(alias)
                    .orElseThrow(() -> new RuntimeException("Lozinka za keystore nije pronađena"));

            String password = decryptPassword(kp.getEncryptedPassword());

            KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
            try (java.io.FileInputStream fis = new java.io.FileInputStream(keystoreFile)) {
                ks.load(fis, password.toCharArray());
            }

            PrivateKey privateKey = (PrivateKey) ks.getKey(alias, password.toCharArray());
            X509Certificate x509Certificate = (X509Certificate) ks.getCertificate(alias);

            return new IssuerKeyMaterial(privateKey, x509Certificate);

        } catch (Exception e) {
            throw new RuntimeException("Greška pri učitavanju issuer ključa iz keystore-a", e);
        }
    }

    public record IssuerKeyMaterial(
            PrivateKey privateKey,
            X509Certificate certificate
    ) {
    }

    public String saveTrustedCertificateToKeystore(X509Certificate cert, User owner) {
        try {
            String alias = "ee-" + UUID.randomUUID().toString().substring(0, 8);
            String password = generateRandomPassword();
            String encryptedPassword = encryptPassword(password);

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
}
