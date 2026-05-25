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
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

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
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class CertificateService {
    private static final Set<String> SUPPORTED_KEY_USAGES = Set.of(
            "DIGITAL_SIGNATURE",
            "KEY_ENCIPHERMENT",
            "KEY_CERT_SIGN",
            "CRL_SIGN"
    );

    private final CertificateRepository certificateRepository;
    private final KeystorePasswordRepository keystorePasswordRepository;
    private final UserRepository userRepository;
    private final KeystoreService keystoreService;
    private final KeystorePasswordService keystorePasswordService;

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    @Transactional
    public CertificateResponse createRootCertificate(CreateRootCertificateRequest request, String adminEmail) {
        try {
            User owner = validateAdmin(adminEmail);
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
            String alias = "root-" + UUID.randomUUID().toString().substring(0, 8);
            String keystorePassword = keystorePasswordService.generateRandomPassword();
            String encryptedPassword = keystorePasswordService.encryptPassword(keystorePassword);

            keystoreService.saveToKeystore(alias, keyPair.getPrivate(), cert, keystorePassword);

            Certificate savedCertificate = certificateRepository.save(
                    buildCertificateEntity(request, owner, serialNumber, notBefore, notAfter, alias)
            );
            keystorePasswordRepository.save(
                    buildKeystorePasswordEntity(owner, alias, encryptedPassword)
            );

            return toCertificateResponse(savedCertificate);
        } catch (Exception e) {
            throw new RuntimeException("Greska pri kreiranju root sertifikata: " + e.getMessage(), e);
        }
    }

    @Transactional
    public CertificateResponse createIntermediateCertificate(
            CreateIntermediateCertificateRequest request, String adminEmail) {
        try {
            validateAdminOrCaUser(adminEmail);
            User owner = resolveOwner(adminEmail, request.getCaUserEmail());

            Certificate issuerEntity = certificateRepository
                    .findBySerialNumber(request.getIssuerSerialNumber())
                    .orElseThrow(() -> new RuntimeException("Issuer sertifikat nije pronađen"));

            validateIssuer(issuerEntity);

            String issuerAlias = issuerEntity.getKeystoreAlias();
            KeystorePassword issuerKp = keystorePasswordRepository.findByKeystoreAlias(issuerAlias)
                    .orElseThrow(() -> new RuntimeException("Lozinka za issuer keystore nije pronađena"));
            String issuerPassword = keystorePasswordService.decryptPassword(issuerKp.getEncryptedPassword());

            KeyStore issuerKs = keystoreService.loadKeystore(issuerAlias, issuerPassword);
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
            String keystorePassword = keystorePasswordService.generateRandomPassword();
            String encryptedPassword = keystorePasswordService.encryptPassword(keystorePassword);

            keystoreService.saveToKeystoreWithChain(alias, keyPair.getPrivate(),
                    new X509Certificate[]{newCert, issuerCert}, keystorePassword);

            Certificate savedCert = certificateRepository.save(
                    buildCertificateEntityGeneric(
                            request.getCommonName(), request.getOrganization(),
                            owner, serialNumber, notBefore, notAfter,
                            alias, "INTERMEDIATE", issuerEntity.getSerialNumber())
            );
            keystorePasswordRepository.save(
                    buildKeystorePasswordEntity(owner, alias, encryptedPassword));

            return toCertificateResponse(savedCert);
        } catch (Exception e) {
            throw new RuntimeException("Greška pri kreiranju intermediate sertifikata: " + e.getMessage(), e);
        }
    }

    @Transactional
    public CertificateResponse createEndEntityCertificate(
            CreateEndEntityCertificateRequest request, String adminEmail) {
        try {
            validateAdminOrCaUser(adminEmail);
            User owner = resolveOwner(adminEmail, request.getCaUserEmail());

            Certificate issuerEntity = certificateRepository
                    .findBySerialNumber(request.getIssuerSerialNumber())
                    .orElseThrow(() -> new RuntimeException("Issuer sertifikat nije pronađen"));

            validateIssuer(issuerEntity);

            String issuerAlias = issuerEntity.getKeystoreAlias();
            KeystorePassword issuerKp = keystorePasswordRepository.findByKeystoreAlias(issuerAlias)
                    .orElseThrow(() -> new RuntimeException("Lozinka za issuer keystore nije pronađena"));
            String issuerPassword = keystorePasswordService.decryptPassword(issuerKp.getEncryptedPassword());

            KeyStore issuerKs = keystoreService.loadKeystore(issuerAlias, issuerPassword);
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
            String keystorePassword = keystorePasswordService.generateRandomPassword();
            String encryptedPassword = keystorePasswordService.encryptPassword(keystorePassword);

            keystoreService.saveEndEntityToKeystore(alias, newCert, keystorePassword);

            Certificate savedCert = certificateRepository.save(
                    buildCertificateEntityGeneric(
                            request.getCommonName(), request.getOrganization(),
                            owner, serialNumber, notBefore, notAfter,
                            alias, "END_ENTITY", issuerEntity.getSerialNumber())
            );
            keystorePasswordRepository.save(
                    buildKeystorePasswordEntity(owner, alias, encryptedPassword));

            return toCertificateResponse(savedCert);
        } catch (Exception e) {
            throw new RuntimeException("Greška pri kreiranju end-entity sertifikata: " + e.getMessage(), e);
        }
    }

    private User resolveOwner(String adminEmail, String caUserEmail) {
        if (caUserEmail != null && !caUserEmail.isBlank()) {
            User caUser = userRepository.findByEmail(caUserEmail)
                    .orElseThrow(() -> new RuntimeException("CA korisnik nije pronađen"));
            if (caUser.getRole() != User.Role.CA_USER) {
                throw new RuntimeException("Korisnik nije CA korisnik");
            }
            return caUser;
        }
        return userRepository.findByEmail(adminEmail)
                .orElseThrow(() -> new RuntimeException("Admin nije pronađen"));
    }

    private User validateAdmin(String adminEmail) {
        User admin = userRepository.findByEmail(adminEmail)
                .orElseThrow(() -> new RuntimeException("Admin nije pronađen"));
        if (admin.getRole() != User.Role.ADMIN) {
            throw new RuntimeException("Samo administrator može kreirati root sertifikat");
        }
        return admin;
    }

    private User validateAdminOrCaUser(String email) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("Korisnik nije pronađen"));
        if (user.getRole() != User.Role.ADMIN && user.getRole() != User.Role.CA_USER) {
            throw new RuntimeException("Samo administrator ili CA korisnik može kreirati sertifikat");
        }
        return user;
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
                case "DIGITAL_SIGNATURE" -> KeyUsage.digitalSignature;
                case "KEY_ENCIPHERMENT" -> KeyUsage.keyEncipherment;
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

    private boolean hasText(String value) {
        return value != null && !value.trim().isEmpty();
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

    public List<CertificateResponse> getCertificatesForUser(String email) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("Korisnik nije pronađen"));

        if (user.getRole() == User.Role.ADMIN) {
            return certificateRepository.findAll().stream()
                    .map(this::toCertificateResponse)
                    .toList();
        }

        return certificateRepository.findByOwner(user).stream()
                .filter(certificate -> user.getRole() != User.Role.USER
                        || "END_ENTITY".equals(certificate.getCertType()))
                .map(this::toCertificateResponse)
                .toList();
    }

    public List<CertificateResponse> getAllCertificates() {
        return certificateRepository.findAll().stream()
                .map(this::toCertificateResponse)
                .toList();
    }

    public byte[] downloadCertificate(String serialNumber, String email) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("Korisnik nije pronađen"));
        Certificate cert = certificateRepository.findBySerialNumber(serialNumber)
                .orElseThrow(() -> new RuntimeException("Sertifikat nije pronađen"));

        if (user.getRole() == User.Role.ADMIN) {
            return keystoreService.loadCertificateBytesFromKeystore(cert.getKeystoreAlias());
        }

        if (user.getRole() == User.Role.USER) {
            if (cert.getOwner() == null || !cert.getOwner().getId().equals(user.getId())
                    || !"END_ENTITY".equals(cert.getCertType())) {
                throw new RuntimeException("Nemate pravo pristupa traženom sertifikatu");
            }
            return keystoreService.loadCertificateBytesFromKeystore(cert.getKeystoreAlias());
        }

        if (cert.getOwner() == null || !cert.getOwner().getId().equals(user.getId())) {
            throw new RuntimeException("Nemate pravo pristupa traženom sertifikatu");
        }

        return keystoreService.loadCertificateBytesFromKeystore(cert.getKeystoreAlias());
    }

    public IssuerKeyMaterial loadIssuerKeyMaterial(Certificate certificate) {
        return keystoreService.loadIssuerKeyMaterial(certificate);
    }

    public record IssuerKeyMaterial(
            PrivateKey privateKey,
            X509Certificate certificate
    ) {
    }

    public String saveTrustedCertificateToKeystore(X509Certificate cert, User owner) {
        return keystoreService.saveTrustedCertificateToKeystore(cert, owner);
    }
}
