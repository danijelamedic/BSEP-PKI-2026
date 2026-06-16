package com.ftn.bseppki.service;

import com.ftn.bseppki.dto.CertificateResponse;
import com.ftn.bseppki.dto.CreateEndEntityCertificateRequest;
import com.ftn.bseppki.dto.CreateIntermediateCertificateRequest;
import com.ftn.bseppki.dto.CreateRootCertificateRequest;
import com.ftn.bseppki.model.Certificate;
import com.ftn.bseppki.model.CertificateTemplate;
import com.ftn.bseppki.model.KeystorePassword;
import com.ftn.bseppki.model.User;
import com.ftn.bseppki.repository.CertificateRepository;
import com.ftn.bseppki.repository.CertificateTemplateRepository;
import com.ftn.bseppki.repository.KeystorePasswordRepository;
import com.ftn.bseppki.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import com.ftn.bseppki.model.RevocationReason;
import java.security.cert.X509CRL;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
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
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

@Service
@RequiredArgsConstructor
public class CertificateService {
    private static final Set<String> SUPPORTED_KEY_USAGES = Set.of(
            "DIGITAL_SIGNATURE",
            "KEY_ENCIPHERMENT",
            "KEY_CERT_SIGN",
            "CRL_SIGN"
    );

    private static final Set<String> SUPPORTED_EXTENDED_KEY_USAGES = Set.of(
            "SERVER_AUTH",
            "CLIENT_AUTH",
            "EMAIL_PROTECTION",
            "CODE_SIGNING"
    );

    private final CertificateRepository certificateRepository;
    private final KeystorePasswordRepository keystorePasswordRepository;
    private final CertificateTemplateRepository templateRepository;
    private final UserRepository userRepository;
    private final KeystoreService keystoreService;
    private final KeystorePasswordService keystorePasswordService;
    private final AuditLogService auditLogService;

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
            String encryptedPassword = keystorePasswordService.encryptPasswordForOwner(keystorePassword, owner);

            keystoreService.saveToKeystore(alias, keyPair.getPrivate(), cert, keystorePassword);

            Certificate savedCertificate = certificateRepository.save(
                    buildCertificateEntity(request, owner, serialNumber, notBefore, notAfter, alias)
            );
            keystorePasswordRepository.save(
                    buildKeystorePasswordEntity(owner, alias, encryptedPassword)
            );

            auditLogService.log(
                    "CREATE_ROOT_CERTIFICATE",
                    adminEmail,
                    "SUCCESS",
                    "Serial=" + savedCertificate.getSerialNumber()
                            + ", CN=" + savedCertificate.getCommonName()
            );

            return toCertificateResponse(savedCertificate);
        } catch (Exception e) {
            auditLogService.log(
                    "CREATE_ROOT_CERTIFICATE",
                    adminEmail,
                    "FAILURE",
                    e.getMessage()
            );
            throw new RuntimeException("Greska pri kreiranju root sertifikata: " + e.getMessage(), e);
        }
    }

    @Transactional
    public CertificateResponse createIntermediateCertificate(
            CreateIntermediateCertificateRequest request, String adminEmail) {
        try {
            validateAdminOrCaUser(adminEmail);
            User owner = resolveOwner(adminEmail, request.getOwnerEmail());

            User currentUser = userRepository.findByEmail(adminEmail)
                    .orElseThrow(() -> new RuntimeException("Korisnik nije pronađen"));

            validateTemplatePolicy(
                    request.getTemplateId(),
                    request.getIssuerSerialNumber(),
                    request.getCommonName(),
                    request.getSan(),
                    request.getValidityYears(),
                    request.getKeyUsages(),
                    request.getExtendedKeyUsages(),
                    currentUser
            );

            Certificate issuerEntity = certificateRepository
                    .findBySerialNumber(request.getIssuerSerialNumber())
                    .orElseThrow(() -> new RuntimeException("Issuer sertifikat nije pronađen"));

            validateIssuer(issuerEntity);

            String issuerAlias = issuerEntity.getKeystoreAlias();
            KeystorePassword issuerKp = keystorePasswordRepository.findByKeystoreAlias(issuerAlias)
                    .orElseThrow(() -> new RuntimeException("Lozinka za issuer keystore nije pronađena"));
            String issuerPassword = keystorePasswordService.decryptPasswordForOwner(
                    issuerKp.getEncryptedPassword(),
                    issuerKp.getOwner()
            );

            KeyStore issuerKs = keystoreService.loadKeystore(issuerAlias, issuerPassword);
            PrivateKey issuerPrivateKey = (PrivateKey) issuerKs.getKey(issuerAlias, issuerPassword.toCharArray());
            X509Certificate issuerCert = (X509Certificate) issuerKs.getCertificate(issuerAlias);

            try {
                issuerCert.checkValidity();
            } catch (Exception e) {
                throw new RuntimeException("Issuer sertifikat nije validan");
            }

            KeyPair keyPair = generateKeyPair();
            X500Name subject = buildSubjectFromIntermediateRequest(request);
            X500Name issuerName = new X500Name(issuerCert.getSubjectX500Principal().getName());

            Date notBefore = new Date();
            Date notAfter = calculateNotAfter(request.getValidityYears(), issuerCert);
            BigInteger serialNumber = new BigInteger(160, new SecureRandom());

            X509Certificate newCert = generateSignedCertificate(
                    subject, issuerName, keyPair.getPublic(), issuerPrivateKey,
                    notBefore, notAfter, serialNumber,
                    request.getKeyUsages(), request.getExtendedKeyUsages(), request.getSan(),
                    true,
                    request.isSubjectKeyIdentifier(), request.isAuthorityKeyIdentifier(),
                    issuerCert,
                    issuerEntity.getSerialNumber());

            String alias = "intermediate-" + UUID.randomUUID().toString().substring(0, 8);
            String keystorePassword = keystorePasswordService.generateRandomPassword();
            String encryptedPassword = keystorePasswordService.encryptPasswordForOwner(keystorePassword, owner);
            X509Certificate[] issuerChain = keystoreService.loadCertificateChain(issuerAlias, issuerPassword);
            X509Certificate[] fullChain = new X509Certificate[issuerChain.length + 1];
            fullChain[0] = newCert;
            System.arraycopy(issuerChain, 0, fullChain, 1, issuerChain.length);

            keystoreService.saveToKeystoreWithChain(alias, keyPair.getPrivate(), fullChain, keystorePassword);

            Certificate savedCert = certificateRepository.save(
                    buildCertificateEntityGeneric(
                            request.getCommonName(), request.getOrganization(),
                            owner, serialNumber, notBefore, notAfter,
                            alias, "INTERMEDIATE", issuerEntity.getSerialNumber())
            );
            keystorePasswordRepository.save(
                    buildKeystorePasswordEntity(owner, alias, encryptedPassword));

            auditLogService.log(
                    "CREATE_INTERMEDIATE_CERTIFICATE",
                    adminEmail,
                    "SUCCESS",
                    "Serial=" + savedCert.getSerialNumber()
                            + ", CN=" + savedCert.getCommonName()
            );

            return toCertificateResponse(savedCert);
        } catch (Exception e) {
            auditLogService.log(
                    "CREATE_INTERMEDIATE_CERTIFICATE",
                    adminEmail,
                    "FAILURE",
                    e.getMessage()
            );
            throw new RuntimeException("Greška pri kreiranju intermediate sertifikata: " + e.getMessage(), e);
        }
    }

    @Transactional
    public CertificateResponse createEndEntityCertificate(
            CreateEndEntityCertificateRequest request, String adminEmail) {
        try {
            validateAdminOrCaUser(adminEmail);
            User owner = resolveOwner(adminEmail, request.getOwnerEmail());

            User currentUser = userRepository.findByEmail(adminEmail)
                    .orElseThrow(() -> new RuntimeException("Korisnik nije pronađen"));

            validateTemplatePolicy(
                    request.getTemplateId(),
                    request.getIssuerSerialNumber(),
                    request.getCommonName(),
                    request.getSan(),
                    request.getValidityYears(),
                    request.getKeyUsages(),
                    request.getExtendedKeyUsages(),
                    currentUser
            );

            Certificate issuerEntity = certificateRepository
                    .findBySerialNumber(request.getIssuerSerialNumber())
                    .orElseThrow(() -> new RuntimeException("Issuer sertifikat nije pronađen"));

            validateIssuer(issuerEntity);

            String issuerAlias = issuerEntity.getKeystoreAlias();
            KeystorePassword issuerKp = keystorePasswordRepository.findByKeystoreAlias(issuerAlias)
                    .orElseThrow(() -> new RuntimeException("Lozinka za issuer keystore nije pronađena"));
            String issuerPassword = keystorePasswordService.decryptPasswordForOwner(
                    issuerKp.getEncryptedPassword(),
                    issuerKp.getOwner()
            );

            KeyStore issuerKs = keystoreService.loadKeystore(issuerAlias, issuerPassword);
            PrivateKey issuerPrivateKey = (PrivateKey) issuerKs.getKey(issuerAlias, issuerPassword.toCharArray());
            X509Certificate issuerCert = (X509Certificate) issuerKs.getCertificate(issuerAlias);

            try {
                issuerCert.checkValidity();
            } catch (Exception e) {
                throw new RuntimeException("Issuer sertifikat nije validan");
            }

            KeyPair keyPair = generateKeyPair();
            X500Name subject = buildSubjectFromEndEntityRequest(request);
            X500Name issuerName = new X500Name(issuerCert.getSubjectX500Principal().getName());

            Date notBefore = new Date();
            Date notAfter = calculateNotAfter(request.getValidityYears(), issuerCert);
            BigInteger serialNumber = new BigInteger(160, new SecureRandom());

            X509Certificate newCert = generateSignedCertificate(
                    subject, issuerName, keyPair.getPublic(), issuerPrivateKey,
                    notBefore, notAfter, serialNumber,
                    request.getKeyUsages(), request.getExtendedKeyUsages(), request.getSan(),
                    false,
                    request.isSubjectKeyIdentifier(), request.isAuthorityKeyIdentifier(),
                    issuerCert,
                    issuerEntity.getSerialNumber());

            String alias = "ee-" + UUID.randomUUID().toString().substring(0, 8);
            String keystorePassword = keystorePasswordService.generateRandomPassword();
            String encryptedPassword = keystorePasswordService.encryptPasswordForOwner(keystorePassword, owner);

            keystoreService.saveEndEntityToKeystore(alias, newCert, keystorePassword);

            Certificate savedCert = certificateRepository.save(
                    buildCertificateEntityGeneric(
                            request.getCommonName(), request.getOrganization(),
                            owner, serialNumber, notBefore, notAfter,
                            alias, "END_ENTITY", issuerEntity.getSerialNumber())
            );
            keystorePasswordRepository.save(
                    buildKeystorePasswordEntity(owner, alias, encryptedPassword));

            auditLogService.log(
                    "CREATE_END_ENTITY_CERTIFICATE",
                    adminEmail,
                    "SUCCESS",
                    "Serial=" + savedCert.getSerialNumber()
                            + ", CN=" + savedCert.getCommonName()
            );

            return toCertificateResponse(savedCert);
        } catch (Exception e) {
            auditLogService.log(
                    "CREATE_END_ENTITY_CERTIFICATE",
                    adminEmail,
                    "FAILURE",
                    e.getMessage()
            );
            throw new RuntimeException("Greška pri kreiranju end-entity sertifikata: " + e.getMessage(), e);
        }
    }

    public List<CertificateResponse> getCertificatesForUser(String email) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("Korisnik nije pronađen"));

        return getVisibleCertificates(user).stream()
                .map(this::toCertificateResponse)
                .toList();
    }

    public List<CertificateResponse> getAllCertificates(String email) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("Korisnik nije pronađen"));

        return getVisibleCertificates(user).stream()
                .map(this::toCertificateResponse)
                .toList();
    }

    public List<CertificateResponse> getAvailableIssuers(String email) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("Korisnik nije pronađen"));

        if (user.getRole() == User.Role.USER) {
            throw new RuntimeException("Obični korisnik nema pristup issuer sertifikatima");
        }

        return getVisibleCertificates(user).stream()
                .filter(cert -> !cert.isRevoked())
                .filter(cert -> cert.getValidTo().isAfter(LocalDateTime.now()))
                .filter(cert -> "ROOT".equals(cert.getCertType()) || "INTERMEDIATE".equals(cert.getCertType()))
                .map(this::toCertificateResponse)
                .toList();
    }

    public CertificateResponse getCertificateDetails(String serialNumber, String email) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("Korisnik nije pronađen"));
        Certificate certificate = certificateRepository.findBySerialNumber(serialNumber)
                .orElseThrow(() -> new RuntimeException("Sertifikat nije pronađen"));

        if (!canUserAccessCertificate(user, certificate)) {
            throw new RuntimeException("Nemate pravo pristupa traženom sertifikatu");
        }

        return toDetailedCertificateResponse(certificate);
    }

    public byte[] downloadCertificate(String serialNumber, String email) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("Korisnik nije pronađen"));
        Certificate cert = certificateRepository.findBySerialNumber(serialNumber)
                .orElseThrow(() -> new RuntimeException("Sertifikat nije pronađen"));

        if (!canUserAccessCertificate(user, cert)) {
            auditLogService.log("DOWNLOAD_CERTIFICATE", email, "FAILURE", "Access denied");
            throw new RuntimeException("Nemate pravo pristupa traženom sertifikatu");
        }

        auditLogService.log("DOWNLOAD_CERTIFICATE", email, "SUCCESS", "Serial=" + serialNumber);

        return keystoreService.loadCertificateBytesFromKeystore(cert.getKeystoreAlias());
    }

    public IssuerKeyMaterial loadIssuerKeyMaterial(Certificate certificate) {
        return keystoreService.loadIssuerKeyMaterial(certificate);
    }

    public record IssuerKeyMaterial(
            PrivateKey privateKey,
            X509Certificate certificate
    ) {}

    public String saveTrustedCertificateToKeystore(X509Certificate cert, User owner) {
        return keystoreService.saveTrustedCertificateToKeystore(cert, owner);
    }

    private User resolveOwner(String currentUserEmail, String ownerEmail) {
        if (ownerEmail != null && !ownerEmail.isBlank()) {
            User owner = userRepository.findByEmail(ownerEmail)
                    .orElseThrow(() -> new RuntimeException("Vlasnik sertifikata nije pronađen"));
            if (owner.getRole() != User.Role.ADMIN && owner.getRole() != User.Role.CA_USER) {
                throw new RuntimeException("Vlasnik sertifikata mora biti admin ili CA korisnik");
            }
            return owner;
        }
        return userRepository.findByEmail(currentUserEmail)
                .orElseThrow(() -> new RuntimeException("Korisnik nije pronađen"));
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
        if (hasText(request.getOrganizationalUnit())) nameBuilder.addRDN(BCStyle.OU, request.getOrganizationalUnit());
        if (hasText(request.getCountry())) nameBuilder.addRDN(BCStyle.C, request.getCountry());
        return nameBuilder.build();
    }

    private X500Name buildSubjectFromIntermediateRequest(CreateIntermediateCertificateRequest request) {
        X500NameBuilder nameBuilder = new X500NameBuilder(BCStyle.INSTANCE);
        nameBuilder.addRDN(BCStyle.CN, request.getCommonName());
        nameBuilder.addRDN(BCStyle.O, request.getOrganization());
        if (hasText(request.getOrganizationalUnit())) nameBuilder.addRDN(BCStyle.OU, request.getOrganizationalUnit());
        if (hasText(request.getCountry())) nameBuilder.addRDN(BCStyle.C, request.getCountry());
        return nameBuilder.build();
    }

    private X500Name buildSubjectFromEndEntityRequest(CreateEndEntityCertificateRequest request) {
        X500NameBuilder nameBuilder = new X500NameBuilder(BCStyle.INSTANCE);
        nameBuilder.addRDN(BCStyle.CN, request.getCommonName());
        nameBuilder.addRDN(BCStyle.O, request.getOrganization());
        if (hasText(request.getOrganizationalUnit())) nameBuilder.addRDN(BCStyle.OU, request.getOrganizationalUnit());
        if (hasText(request.getCountry())) nameBuilder.addRDN(BCStyle.C, request.getCountry());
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
            List<String> extendedKeyUsages, String san,
            boolean isCA, boolean includeSubjectKeyIdentifier,
            boolean includeAuthorityKeyIdentifier,
            X509Certificate issuerCert,
            String issuerSerialNumber) throws Exception {

        X509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                issuer, serialNumber, notBefore, notAfter, subject, subjectPublicKey);

        certBuilder.addExtension(Extension.basicConstraints, true, new BasicConstraints(isCA));

        int keyUsageMask = buildKeyUsageMask(requestedKeyUsages);
        if (keyUsageMask != 0) {
            certBuilder.addExtension(Extension.keyUsage, true, new KeyUsage(keyUsageMask));
        }

        if (extendedKeyUsages != null && !extendedKeyUsages.isEmpty()) {
            KeyPurposeId[] ekuIds = extendedKeyUsages.stream()
                    .map(this::toKeyPurposeId)
                    .toArray(KeyPurposeId[]::new);
            certBuilder.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(ekuIds));
        }

        if (hasText(san)) {
            GeneralName[] sanNames = parseSan(san);
            if (sanNames.length > 0) {
                certBuilder.addExtension(Extension.subjectAlternativeName, false,
                        new GeneralNames(sanNames));
            }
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

        String crlUrl = "https://localhost:8443/api/certificates/crl/" + issuerSerialNumber;
        DistributionPointName dpName = new DistributionPointName(
                new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier, crlUrl)));
        DistributionPoint dp = new DistributionPoint(dpName, null, null);
        certBuilder.addExtension(Extension.cRLDistributionPoints, false,
                new CRLDistPoint(new DistributionPoint[]{dp}));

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

    private KeyPurposeId toKeyPurposeId(String eku) {
        return switch (eku.trim().toUpperCase(Locale.ROOT)) {
            case "SERVER_AUTH"      -> KeyPurposeId.id_kp_serverAuth;
            case "CLIENT_AUTH"      -> KeyPurposeId.id_kp_clientAuth;
            case "EMAIL_PROTECTION" -> KeyPurposeId.id_kp_emailProtection;
            case "CODE_SIGNING"     -> KeyPurposeId.id_kp_codeSigning;
            default -> throw new RuntimeException("Nepodržana Extended Key Usage vrednost: " + eku);
        };
    }

    private GeneralName[] parseSan(String san) {
        String[] parts = san.split(",");
        List<GeneralName> names = new ArrayList<>();
        for (String part : parts) {
            String trimmed = part.trim();
            if (trimmed.isEmpty()) continue;
            if (trimmed.startsWith("DNS:")) {
                names.add(new GeneralName(GeneralName.dNSName, trimmed.substring(4).trim()));
            } else if (trimmed.startsWith("IP:")) {
                names.add(new GeneralName(GeneralName.iPAddress, trimmed.substring(3).trim()));
            } else if (trimmed.startsWith("EMAIL:")) {
                names.add(new GeneralName(GeneralName.rfc822Name, trimmed.substring(6).trim()));
            } else {
                names.add(new GeneralName(GeneralName.dNSName, trimmed));
            }
        }
        return names.toArray(new GeneralName[0]);
    }

    private void addOptionalKeyIdentifierExtensions(X509v3CertificateBuilder certBuilder, KeyPair keyPair,
                                                    boolean includeSubjectKeyIdentifier,
                                                    boolean includeAuthorityKeyIdentifier) throws Exception {
        JcaX509ExtensionUtils extensionUtils = new JcaX509ExtensionUtils();
        if (includeSubjectKeyIdentifier) {
            certBuilder.addExtension(Extension.subjectKeyIdentifier, false,
                    extensionUtils.createSubjectKeyIdentifier(keyPair.getPublic()));
        }
        if (includeAuthorityKeyIdentifier) {
            certBuilder.addExtension(Extension.authorityKeyIdentifier, false,
                    extensionUtils.createAuthorityKeyIdentifier(keyPair.getPublic()));
        }
    }

    private int buildKeyUsageMask(List<String> requestedKeyUsages) {
        if (requestedKeyUsages == null || requestedKeyUsages.isEmpty()) return 0;
        int mask = 0;
        for (String keyUsage : requestedKeyUsages) {
            String normalized = normalizeKeyUsage(keyUsage);
            mask |= switch (normalized) {
                case "DIGITAL_SIGNATURE" -> KeyUsage.digitalSignature;
                case "KEY_ENCIPHERMENT"  -> KeyUsage.keyEncipherment;
                case "KEY_CERT_SIGN"     -> KeyUsage.keyCertSign;
                case "CRL_SIGN"          -> KeyUsage.cRLSign;
                default -> throw new RuntimeException("Nepodržana key usage ekstenzija: " + keyUsage);
            };
        }
        return mask;
    }

    private String normalizeKeyUsage(String keyUsage) {
        if (keyUsage == null) throw new RuntimeException("Key usage vrednost ne sme biti null");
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

    private KeystorePassword buildKeystorePasswordEntity(User owner, String alias, String encryptedPassword) {
        KeystorePassword keystorePassword = new KeystorePassword();
        keystorePassword.setOwner(owner);
        keystorePassword.setKeystoreAlias(alias);
        keystorePassword.setEncryptedPassword(encryptedPassword);
        return keystorePassword;
    }

    private boolean hasText(String value) {
        return value != null && !value.trim().isEmpty();
    }

    @Transactional
    public CertificateResponse revokeCertificate(String serialNumber, RevocationReason reason, String requesterEmail) {
        User requester = userRepository.findByEmail(requesterEmail)
                .orElseThrow(() -> new RuntimeException("Korisnik nije pronađen"));
        Certificate certificate = certificateRepository.findBySerialNumber(serialNumber)
                .orElseThrow(() -> new RuntimeException("Sertifikat nije pronađen"));

        if (!canRevoke(requester, certificate)) {
            throw new RuntimeException("Nemate pravo da povučete ovaj sertifikat");
        }
        if (certificate.isRevoked()) {
            throw new RuntimeException("Sertifikat je već povučen");
        }

        revokeRecursively(certificate, reason);

        auditLogService.log("REVOKE_CERTIFICATE", requesterEmail, "SUCCESS",
                "Serial=" + serialNumber + ", reason=" + reason);

        return toCertificateResponse(certificate);
    }

    private void revokeRecursively(Certificate certificate, RevocationReason reason) {
        if (certificate.isRevoked()) return;
        certificate.setRevoked(true);
        certificate.setRevocationReason(reason);
        certificate.setRevokedAt(LocalDateTime.now());
        certificateRepository.save(certificate);

        RevocationReason childReason =
                (reason == RevocationReason.KEY_COMPROMISE || reason == RevocationReason.CA_COMPROMISE)
                        ? RevocationReason.CA_COMPROMISE
                        : RevocationReason.CESSATION_OF_OPERATION;

        List<Certificate> children = certificateRepository.findByIssuerSerialNumber(certificate.getSerialNumber());
        for (Certificate child : children) {
            if (!child.getSerialNumber().equals(certificate.getSerialNumber())) {
                revokeRecursively(child, childReason);
            }
        }
    }

    public CertificateResponse getRevocationStatus(String serialNumber) {
        Certificate certificate = certificateRepository.findBySerialNumber(serialNumber)
                .orElseThrow(() -> new RuntimeException("Sertifikat nije pronađen"));
        return toCertificateResponse(certificate);
    }

    private boolean canRevoke(User requester, Certificate certificate) {
        if (requester.getRole() == User.Role.ADMIN) return true;
        if (certificate.getOwner() != null && certificate.getOwner().getId().equals(requester.getId())) return true;
        if (requester.getRole() == User.Role.CA_USER) {
            String issuerSerial = certificate.getIssuerSerialNumber();
            if (issuerSerial == null) return false;
            return certificateRepository.findBySerialNumber(issuerSerial)
                    .map(issuer -> issuer.getOwner() != null
                            && issuer.getOwner().getId().equals(requester.getId()))
                    .orElse(false);
        }
        return false;
    }

    public byte[] generateCrl(String caSerialNumber) {
        try {
            Certificate caEntity = certificateRepository.findBySerialNumber(caSerialNumber)
                    .orElseThrow(() -> new RuntimeException("CA sertifikat nije pronađen"));

            String caAlias = caEntity.getKeystoreAlias();
            KeystorePassword caKp = keystorePasswordRepository.findByKeystoreAlias(caAlias)
                    .orElseThrow(() -> new RuntimeException("Lozinka za CA keystore nije pronađena"));
            String caPassword = keystorePasswordService.decryptPasswordForOwner(
                    caKp.getEncryptedPassword(), caKp.getOwner());

            KeyStore caKs = keystoreService.loadKeystore(caAlias, caPassword);
            PrivateKey caPrivateKey = (PrivateKey) caKs.getKey(caAlias, caPassword.toCharArray());
            X509Certificate caCert = (X509Certificate) caKs.getCertificate(caAlias);

            Date now = new Date();
            JcaX509v2CRLBuilder crlBuilder = new JcaX509v2CRLBuilder(caCert.getSubjectX500Principal(), now);
            crlBuilder.setNextUpdate(new Date(now.getTime() + 7L * 24 * 60 * 60 * 1000));

            List<Certificate> issued = certificateRepository.findByIssuerSerialNumber(caSerialNumber);
            for (Certificate c : issued) {
                if (c.getSerialNumber().equals(caSerialNumber)) continue;
                if (c.isRevoked()) {
                    BigInteger serial = new BigInteger(c.getSerialNumber(), 16);
                    int reasonCode = c.getRevocationReason() != null
                            ? c.getRevocationReason().getCode()
                            : RevocationReason.UNSPECIFIED.getCode();
                    Date revDate = c.getRevokedAt() != null
                            ? Date.from(c.getRevokedAt().atZone(ZoneId.systemDefault()).toInstant())
                            : now;
                    crlBuilder.addCRLEntry(serial, revDate, reasonCode);
                }
            }

            ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSAEncryption")
                    .setProvider("BC").build(caPrivateKey);
            X509CRLHolder crlHolder = crlBuilder.build(signer);
            X509CRL crl = new JcaX509CRLConverter().setProvider("BC").getCRL(crlHolder);
            return crl.getEncoded();
        } catch (Exception e) {
            throw new RuntimeException("Greška pri generisanju CRL-a: " + e.getMessage(), e);
        }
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
        response.setRevocationReason(certificate.getRevocationReason() != null
                ? certificate.getRevocationReason().name() : null);
        response.setRevokedAt(certificate.getRevokedAt());
        response.setKeystoreAlias(certificate.getKeystoreAlias());
        response.setCreatedAt(certificate.getCreatedAt());
        return response;
    }

    private CertificateResponse toDetailedCertificateResponse(Certificate certificate) {
        CertificateResponse response = toCertificateResponse(certificate);
        X509Certificate x509Certificate = keystoreService.loadX509Certificate(certificate.getKeystoreAlias());

        response.setOrganizationalUnit(readX500Attribute(x509Certificate.getSubjectX500Principal().getName(), "OU"));
        response.setCountry(readX500Attribute(x509Certificate.getSubjectX500Principal().getName(), "C"));
        response.setIssuerCommonName(resolveIssuerCommonName(certificate, x509Certificate));
        response.setOwnerEmail(certificate.getOwner() != null ? certificate.getOwner().getEmail() : null);
        response.setOwnerFirstName(certificate.getOwner() != null ? certificate.getOwner().getFirstName() : null);
        response.setOwnerLastName(certificate.getOwner() != null ? certificate.getOwner().getLastName() : null);
        response.setOwnerOrganization(certificate.getOwner() != null ? certificate.getOwner().getOrganization() : null);
        response.setKeyUsages(extractKeyUsages(x509Certificate));
        response.setSubjectKeyIdentifier(x509Certificate.getExtensionValue(Extension.subjectKeyIdentifier.getId()) != null);
        response.setAuthorityKeyIdentifier(x509Certificate.getExtensionValue(Extension.authorityKeyIdentifier.getId()) != null);
        response.setPrivateKeyStored(!"END_ENTITY".equals(certificate.getCertType()));
        response.setChainPath(buildChainPath(certificate));

        return response;
    }

    private List<Certificate> getVisibleCertificates(User user) {
        List<Certificate> allCertificates = certificateRepository.findAll();

        if (user.getRole() == User.Role.ADMIN) return allCertificates;

        if (user.getRole() == User.Role.USER) {
            return allCertificates.stream()
                    .filter(c -> c.getOwner() != null)
                    .filter(c -> c.getOwner().getId().equals(user.getId()))
                    .filter(c -> "END_ENTITY".equals(c.getCertType()))
                    .toList();
        }

        Map<String, Certificate> certificatesBySerial = allCertificates.stream()
                .collect(Collectors.toMap(Certificate::getSerialNumber, c -> c));
        Set<String> ownedCaSerials = allCertificates.stream()
                .filter(c -> c.getOwner() != null)
                .filter(c -> c.getOwner().getId().equals(user.getId()))
                .filter(c -> "ROOT".equals(c.getCertType()) || "INTERMEDIATE".equals(c.getCertType()))
                .map(Certificate::getSerialNumber)
                .collect(Collectors.toSet());

        return allCertificates.stream()
                .filter(c -> isInUsersChain(c, ownedCaSerials, certificatesBySerial))
                .toList();
    }

    private boolean canUserAccessCertificate(User user, Certificate certificate) {
        if (user.getRole() == User.Role.ADMIN) return true;
        if (user.getRole() == User.Role.USER) {
            return certificate.getOwner() != null
                    && certificate.getOwner().getId().equals(user.getId())
                    && "END_ENTITY".equals(certificate.getCertType());
        }

        List<Certificate> allCertificates = certificateRepository.findAll();
        Map<String, Certificate> certificatesBySerial = allCertificates.stream()
                .collect(Collectors.toMap(Certificate::getSerialNumber, c -> c));
        Set<String> ownedCaSerials = allCertificates.stream()
                .filter(c -> c.getOwner() != null)
                .filter(c -> c.getOwner().getId().equals(user.getId()))
                .filter(c -> "ROOT".equals(c.getCertType()) || "INTERMEDIATE".equals(c.getCertType()))
                .map(Certificate::getSerialNumber)
                .collect(Collectors.toSet());

        return isInUsersChain(certificate, ownedCaSerials, certificatesBySerial);
    }

    private boolean isInUsersChain(Certificate target,
                                   Set<String> ownedCaSerials,
                                   Map<String, Certificate> certificatesBySerial) {
        if (ownedCaSerials.isEmpty()) return false;

        Set<String> targetLineage = buildLineage(target, certificatesBySerial);
        for (String ownedSerial : ownedCaSerials) {
            if (targetLineage.contains(ownedSerial)) return true;
            Certificate ownedCert = certificatesBySerial.get(ownedSerial);
            if (ownedCert != null) {
                Set<String> ownedLineage = buildLineage(ownedCert, certificatesBySerial);
                if (ownedLineage.contains(target.getSerialNumber())) return true;
            }
        }
        return false;
    }

    private Set<String> buildLineage(Certificate certificate, Map<String, Certificate> certificatesBySerial) {
        Set<String> lineage = new LinkedHashSet<>();
        Certificate current = certificate;
        while (current != null && lineage.add(current.getSerialNumber())) {
            String issuerSn = current.getIssuerSerialNumber();
            if (issuerSn == null || issuerSn.isBlank() || issuerSn.equals(current.getSerialNumber())) break;
            current = certificatesBySerial.get(issuerSn);
        }
        return lineage;
    }

    private String readX500Attribute(String distinguishedName, String attributeName) {
        try {
            LdapName ldapName = new LdapName(distinguishedName);
            for (Rdn rdn : ldapName.getRdns()) {
                if (attributeName.equalsIgnoreCase(rdn.getType())) {
                    Object value = rdn.getValue();
                    return value != null ? value.toString() : null;
                }
            }
        } catch (Exception ignored) {}
        return null;
    }

    private String resolveIssuerCommonName(Certificate certificate, X509Certificate x509Certificate) {
        if (certificate.getIssuerSerialNumber() != null && !certificate.getIssuerSerialNumber().isBlank()) {
            Certificate issuer = certificateRepository.findBySerialNumber(certificate.getIssuerSerialNumber()).orElse(null);
            if (issuer != null) return issuer.getCommonName();
        }
        return readX500Attribute(x509Certificate.getIssuerX500Principal().getName(), "CN");
    }

    private List<String> extractKeyUsages(X509Certificate certificate) {
        boolean[] flags = certificate.getKeyUsage();
        if (flags == null) return List.of();
        List<String> values = new ArrayList<>();
        if (flags.length > 0 && flags[0]) values.add("DIGITAL_SIGNATURE");
        if (flags.length > 2 && flags[2]) values.add("KEY_ENCIPHERMENT");
        if (flags.length > 5 && flags[5]) values.add("KEY_CERT_SIGN");
        if (flags.length > 6 && flags[6]) values.add("CRL_SIGN");
        return values;
    }

    private List<String> buildChainPath(Certificate certificate) {
        Map<String, Certificate> certificatesBySerial = certificateRepository.findAll().stream()
                .collect(Collectors.toMap(Certificate::getSerialNumber, c -> c));
        List<String> chainPath = new ArrayList<>();
        Certificate current = certificate;
        while (current != null) {
            chainPath.add(current.getCommonName() + " (" + current.getCertType() + ")");
            String issuerSn = current.getIssuerSerialNumber();
            if (issuerSn == null || issuerSn.isBlank() || issuerSn.equals(current.getSerialNumber())) break;
            current = certificatesBySerial.get(issuerSn);
        }
        return chainPath;
    }

    public String getUserEndEntityPublicKey(Long userId, String requesterEmail) {
        userRepository.findByEmail(requesterEmail)
                .orElseThrow(() -> new RuntimeException("Korisnik nije pronađen"));
        User targetUser = userRepository.findById(userId)
                .orElseThrow(() -> new RuntimeException("Korisnik za deljenje nije pronađen"));

        List<Certificate> certificates = certificateRepository
                .findByOwnerIdAndCertTypeAndIsRevokedFalse(targetUser.getId(), "END_ENTITY");

        Certificate certificate = certificates.stream()
                .filter(cert -> cert.getValidTo().isAfter(LocalDateTime.now()))
                .findFirst()
                .orElseThrow(() -> new RuntimeException("Korisnik nema validan end-entity sertifikat"));

        X509Certificate x509Certificate = keystoreService.loadX509Certificate(certificate.getKeystoreAlias());
        byte[] encodedPublicKey = x509Certificate.getPublicKey().getEncoded();

        return "-----BEGIN PUBLIC KEY-----\n" +
                Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(encodedPublicKey) +
                "\n-----END PUBLIC KEY-----";
    }

    private void validateTemplatePolicy(
            Long templateId,
            String issuerSerialNumber,
            String commonName,
            String san,
            int validityYears,
            List<String> requestedKeyUsages,
            List<String> requestedExtendedKeyUsages,
            User currentUser
    ) {
        if (templateId == null) return;

        CertificateTemplate template = templateRepository.findById(templateId)
                .orElseThrow(() -> new RuntimeException("Šablon nije pronađen"));

        if (currentUser.getRole() != User.Role.ADMIN &&
                !template.getOwner().getId().equals(currentUser.getId())) {
            throw new RuntimeException("Nemate pravo da koristite ovaj šablon");
        }

        if (!template.getIssuerSerialNumber().equals(issuerSerialNumber)) {
            throw new RuntimeException("Izabrani issuer se ne poklapa sa issuerom iz šablona");
        }

        if (template.getCnRegex() != null && !template.getCnRegex().isBlank()) {
            if (!commonName.matches(template.getCnRegex())) {
                throw new RuntimeException("Common Name ne odgovara politici šablona");
            }
        }

        if (template.getSanRegex() != null && !template.getSanRegex().isBlank()) {
            if (san == null || san.isBlank() || !san.matches(template.getSanRegex())) {
                throw new RuntimeException("Subject Alternative Name ne odgovara politici šablona");
            }
        }

        if (template.getMaxValidityYears() != null && validityYears > template.getMaxValidityYears()) {
            throw new RuntimeException("Trajanje sertifikata prevazilazi maksimalno trajanje iz šablona");
        }

        if (requestedKeyUsages != null && !requestedKeyUsages.isEmpty()) {
            for (String usage : requestedKeyUsages) {
                if (!template.getKeyUsages().contains(usage)) {
                    throw new RuntimeException("Key Usage nije dozvoljen šablonom: " + usage);
                }
            }
        }

        if (requestedExtendedKeyUsages != null && !requestedExtendedKeyUsages.isEmpty()) {
            for (String eku : requestedExtendedKeyUsages) {
                if (!template.getExtendedKeyUsages().contains(eku)) {
                    throw new RuntimeException("Extended Key Usage nije dozvoljen šablonom: " + eku);
                }
            }
        }
    }
}