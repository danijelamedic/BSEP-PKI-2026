package com.ftn.bseppki.service;

import com.ftn.bseppki.dto.CertificateResponse;
import com.ftn.bseppki.dto.CreateCsrRequestDTO;
import com.ftn.bseppki.dto.CsrResponseDTO;
import com.ftn.bseppki.model.Certificate;
import com.ftn.bseppki.model.CertificateSigningRequest;
import com.ftn.bseppki.model.CsrStatus;
import com.ftn.bseppki.model.User;
import com.ftn.bseppki.repository.CertificateRepository;
import com.ftn.bseppki.repository.CertificateSigningRequestRepository;
import com.ftn.bseppki.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;

import java.io.StringReader;

import java.time.LocalDateTime;
import java.util.List;
import java.math.BigInteger;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.ZoneId;
import java.util.Date;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.Extensions;


@Service
@RequiredArgsConstructor
public class CertificateSigningRequestService {

    private final CertificateSigningRequestRepository csrRepository;
    private final UserRepository userRepository;
    private final CertificateRepository certificateRepository;
    private final CertificateService certificateService;
    private final AuditLogService auditLogService;

    @Transactional
    public CsrResponseDTO createCsrRequest(CreateCsrRequestDTO request, String userEmail) {

        try {

            User user = userRepository.findByEmail(userEmail)
                    .orElseThrow(() -> new RuntimeException("Korisnik nije pronađen"));

            Certificate issuerCertificate = certificateRepository.findById(request.getIssuerCertificateId())
                    .orElseThrow(() -> new RuntimeException("Issuer sertifikat nije pronađen"));

            if (request.getValidityDays() == null || request.getValidityDays() <= 0) {
                throw new RuntimeException("Validity days mora biti veci od 0");
            }

            if (issuerCertificate.isRevoked()) {
                throw new RuntimeException("Nije moguće izabrati povučen sertifikat kao issuer");
            }

            CertificateSigningRequest csr = new CertificateSigningRequest();
            csr.setCsrPem(request.getCsrPem());
            csr.setRequestedBy(user);
            csr.setIssuerCertificate(issuerCertificate);
            csr.setValidityDays(request.getValidityDays());

            PKCS10CertificationRequest parsedCsr = parseCsr(request.getCsrPem());
            validateCsrSignature(parsedCsr);
            X500Name subject = parsedCsr.getSubject();

            csr.setCommonName(getX500Value(subject, BCStyle.CN));
            csr.setOrganization(getX500Value(subject, BCStyle.O));
            csr.setOrganizationalUnit(getX500Value(subject, BCStyle.OU));
            csr.setCountry(getX500Value(subject, BCStyle.C));
            csr.setLocality(getX500Value(subject, BCStyle.L));
            csr.setState(getX500Value(subject, BCStyle.ST));
            csr.setEmail(getX500Value(subject, BCStyle.EmailAddress));

            CertificateSigningRequest saved = csrRepository.save(csr);

            auditLogService.log(
                    "CREATE_CSR",
                    userEmail,
                    "SUCCESS",
                    "CSR ID=" + saved.getId()
                            + ", CN=" + saved.getCommonName()
            );

            return toResponse(saved);

        } catch (Exception e) {

            auditLogService.log(
                    "CREATE_CSR",
                    userEmail,
                    "FAILURE",
                    e.getMessage()
            );

            throw e;
        }
    }

    private PKCS10CertificationRequest parseCsr(String csrPem) {
        try (PEMParser pemParser = new PEMParser(new StringReader(csrPem))) {
            Object parsedObject = pemParser.readObject();

            if (!(parsedObject instanceof PKCS10CertificationRequest csr)) {
                throw new RuntimeException("Uploadovani fajl nije validan CSR");
            }

            return csr;
        } catch (Exception e) {
            throw new RuntimeException("Greška pri parsiranju CSR zahteva", e);
        }
    }

    private String getX500Value(X500Name subject, org.bouncycastle.asn1.ASN1ObjectIdentifier oid) {
        RDN[] rdns = subject.getRDNs(oid);

        if (rdns == null || rdns.length == 0) {
            return null;
        }

        return rdns[0].getFirst().getValue().toString();
    }

    private CsrResponseDTO toResponse(CertificateSigningRequest csr) {
        CsrResponseDTO response = new CsrResponseDTO();
        response.setId(csr.getId());
        response.setCommonName(csr.getCommonName());
        response.setOrganization(csr.getOrganization());
        response.setOrganizationalUnit(csr.getOrganizationalUnit());
        response.setCountry(csr.getCountry());
        response.setLocality(csr.getLocality());
        response.setState(csr.getState());
        response.setEmail(csr.getEmail());
        response.setStatus(csr.getStatus());
        response.setIssuerCertificateSerialNumber(csr.getIssuerCertificate().getSerialNumber());
        response.setCreatedAt(csr.getCreatedAt());
        response.setProcessedAt(csr.getProcessedAt());
        response.setRejectionReason(csr.getRejectionReason());
        response.setValidityDays(csr.getValidityDays());
        return response;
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

    @Transactional(readOnly = true)
    public List<CsrResponseDTO> getMyCsrRequests(String userEmail) {
        User user = userRepository.findByEmail(userEmail)
                .orElseThrow(() -> new RuntimeException("Korisnik nije pronađen"));

        return csrRepository.findByRequestedBy(user)
                .stream()
                .map(this::toResponse)
                .toList();
    }

    @Transactional(readOnly = true)
    public List<CertificateResponse> getAvailableIssuersForCsr(String userEmail) {
        userRepository.findByEmail(userEmail)
                .orElseThrow(() -> new RuntimeException("Korisnik nije pronađen"));

        return certificateRepository.findAll().stream()
                .filter(certificate -> !certificate.isRevoked())
                .filter(certificate -> certificate.getValidTo().isAfter(LocalDateTime.now()))
                .filter(certificate -> "ROOT".equals(certificate.getCertType())
                        || "INTERMEDIATE".equals(certificate.getCertType()))
                .map(this::toCertificateResponse)
                .toList();
    }

    @Transactional(readOnly = true)
    public List<CsrResponseDTO> getAllCsrRequests(String email) {
        validateCaOrAdmin(email);

        return csrRepository.findAll()
                .stream()
                .map(this::toResponse)
                .toList();
    }

    @Transactional
    public CsrResponseDTO reject(Long csrId, String reason, String email) {
        validateCaOrAdmin(email);

        CertificateSigningRequest csr = csrRepository.findById(csrId)
                .orElseThrow(() -> new RuntimeException("CSR not found"));

        if (csr.getStatus() != CsrStatus.PENDING) {
            throw new RuntimeException("CSR already processed");
        }

        csr.setStatus(CsrStatus.REJECTED);
        csr.setRejectionReason(reason);
        csr.setProcessedAt(LocalDateTime.now());

        csrRepository.save(csr);

        auditLogService.log(
                "REJECT_CSR",
                email,
                "SUCCESS",
                "CSR ID=" + csr.getId()
                        + ", reason=" + reason
        );

        return toResponse(csr);
    }

    @Transactional
    public CsrResponseDTO approve(Long csrId, String email) {
        validateCaOrAdmin(email);

        try {
            CertificateSigningRequest csr = csrRepository.findById(csrId)
                    .orElseThrow(() -> new RuntimeException("CSR not found"));

            if (csr.getStatus() != CsrStatus.PENDING) {
                throw new RuntimeException("CSR already processed");
            }

            Certificate issuer = csr.getIssuerCertificate();

            if (issuer.isRevoked()) {
                throw new RuntimeException("Issuer certificate is revoked");
            }

            if (issuer.getValidTo().isBefore(LocalDateTime.now())) {
                throw new RuntimeException("Issuer certificate is expired");
            }
            if (!issuer.getCertType().equals("ROOT") &&
                    !issuer.getCertType().equals("INTERMEDIATE")) {
                throw new RuntimeException("Selected issuer is not a CA certificate");
            }

            PKCS10CertificationRequest parsedCsr = parseCsr(csr.getCsrPem());
            validateCsrSignature(parsedCsr);

            CertificateService.IssuerKeyMaterial issuerKeyMaterial =
                    certificateService.loadIssuerKeyMaterial(issuer);

            X509Certificate issuerX509 = issuerKeyMaterial.certificate();

            Date notBefore = new Date();

            Date requestedNotAfter = Date.from(
                    LocalDateTime.now()
                            .plusDays(csr.getValidityDays())
                            .atZone(ZoneId.systemDefault())
                            .toInstant()
            );

            Date issuerNotAfter = issuerX509.getNotAfter();

            if (requestedNotAfter.after(issuerNotAfter)) {
                throw new RuntimeException("Requested certificate validity exceeds issuer certificate validity");
            }

            Date notAfter = requestedNotAfter;

            BigInteger serialNumber = new BigInteger(160, new SecureRandom());

            PublicKey subjectPublicKey = new JcaPEMKeyConverter()
                    .setProvider("BC")
                    .getPublicKey(parsedCsr.getSubjectPublicKeyInfo());

            JcaX509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                    issuerX509,
                    serialNumber,
                    notBefore,
                    notAfter,
                    parsedCsr.getSubject(),
                    subjectPublicKey
            );

            certBuilder.addExtension(
                    Extension.basicConstraints,
                    true,
                    new BasicConstraints(false)
            );

            certBuilder.addExtension(
                    Extension.keyUsage,
                    true,
                    new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment)
            );

            Extensions requestedExtensions = parsedCsr.getRequestedExtensions();

            if (requestedExtensions != null) {
                Extension sanExtension = requestedExtensions.getExtension(Extension.subjectAlternativeName);

                if (sanExtension != null) {
                    certBuilder.addExtension(
                            Extension.subjectAlternativeName,
                            sanExtension.isCritical(),
                            sanExtension.getParsedValue()
                    );
                }
            }

            ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA")
                    .setProvider("BC")
                    .build(issuerKeyMaterial.privateKey());

            X509Certificate issuedCertificate = new JcaX509CertificateConverter()
                    .setProvider("BC")
                    .getCertificate(certBuilder.build(signer));

            issuedCertificate.checkValidity();
            issuedCertificate.verify(issuerX509.getPublicKey());

            String alias = certificateService.saveTrustedCertificateToKeystore(
                    issuedCertificate,
                    csr.getRequestedBy()
            );

            Certificate savedCertificate = new Certificate();
            savedCertificate.setSerialNumber(serialNumber.toString(16));
            savedCertificate.setCommonName(csr.getCommonName());
            savedCertificate.setOrganization(csr.getOrganization());
            savedCertificate.setIssuerSerialNumber(issuer.getSerialNumber());
            savedCertificate.setCertType("END_ENTITY");
            savedCertificate.setValidFrom(LocalDateTime.ofInstant(notBefore.toInstant(), ZoneId.systemDefault()));
            savedCertificate.setValidTo(LocalDateTime.ofInstant(notAfter.toInstant(), ZoneId.systemDefault()));
            savedCertificate.setOwner(csr.getRequestedBy());
            savedCertificate.setKeystoreAlias(alias);

            certificateRepository.save(savedCertificate);

            csr.setStatus(CsrStatus.APPROVED);
            csr.setProcessedAt(LocalDateTime.now());

            csrRepository.save(csr);

            auditLogService.log(
                    "APPROVE_CSR",
                    email,
                    "SUCCESS",
                    "CSR ID=" + csr.getId()
                            + ", serial="
                            + savedCertificate.getSerialNumber()
            );

            return toResponse(csr);

        } catch (Exception e) {

            auditLogService.log(
                    "APPROVE_CSR",
                    email,
                    "FAILURE",
                    e.getMessage()
            );

            throw new RuntimeException(
                    "Greška pri odobravanju CSR zahteva",
                    e
            );
        }
    }

    private void validateCaOrAdmin(String email) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("Korisnik nije pronađen"));

        if (user.getRole() != User.Role.ADMIN && user.getRole() != User.Role.CA_USER) {
            throw new RuntimeException("Samo ADMIN ili CA korisnik može da obrađuje CSR zahteve");
        }
    }

    private void validateCsrSignature(PKCS10CertificationRequest csr) {
        try {
            boolean valid = csr.isSignatureValid(
                    new JcaContentVerifierProviderBuilder()
                            .setProvider("BC")
                            .build(csr.getSubjectPublicKeyInfo())
            );

            if (!valid) {
                throw new RuntimeException("CSR potpis nije validan");
            }
        } catch (Exception e) {
            throw new RuntimeException("Greška pri validaciji CSR potpisa", e);
        }
    }
}
