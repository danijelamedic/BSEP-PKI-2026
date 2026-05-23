package com.ftn.bseppki.service;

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

import java.io.StringReader;

import java.time.LocalDateTime;
import java.util.List;

@Service
@RequiredArgsConstructor
public class CertificateSigningRequestService {

    private final CertificateSigningRequestRepository csrRepository;
    private final UserRepository userRepository;
    private final CertificateRepository certificateRepository;

    @Transactional
    public CsrResponseDTO createCsrRequest(CreateCsrRequestDTO request, String userEmail) {
        User user = userRepository.findByEmail(userEmail)
                .orElseThrow(() -> new RuntimeException("Korisnik nije pronađen"));

        Certificate issuerCertificate = certificateRepository.findById(request.getIssuerCertificateId())
                .orElseThrow(() -> new RuntimeException("Issuer sertifikat nije pronađen"));

        if (issuerCertificate.isRevoked()) {
            throw new RuntimeException("Nije moguće izabrati povučen sertifikat kao issuer");
        }

        CertificateSigningRequest csr = new CertificateSigningRequest();
        csr.setCsrPem(request.getCsrPem());
        csr.setRequestedBy(user);
        csr.setIssuerCertificate(issuerCertificate);

        PKCS10CertificationRequest parsedCsr = parseCsr(request.getCsrPem());
        X500Name subject = parsedCsr.getSubject();

        csr.setCommonName(getX500Value(subject, BCStyle.CN));
        csr.setOrganization(getX500Value(subject, BCStyle.O));
        csr.setOrganizationalUnit(getX500Value(subject, BCStyle.OU));
        csr.setCountry(getX500Value(subject, BCStyle.C));
        csr.setLocality(getX500Value(subject, BCStyle.L));
        csr.setState(getX500Value(subject, BCStyle.ST));
        csr.setEmail(getX500Value(subject, BCStyle.EmailAddress));

        CertificateSigningRequest saved = csrRepository.save(csr);
        return toResponse(saved);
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
    public List<CsrResponseDTO> getAllCsrRequests() {
        return csrRepository.findAll()
                .stream()
                .map(this::toResponse)
                .toList();
    }

    @Transactional
    public CsrResponseDTO reject(Long csrId, String reason) {

        CertificateSigningRequest csr = csrRepository.findById(csrId)
                .orElseThrow(() -> new RuntimeException("CSR not found"));

        if (csr.getStatus() != CsrStatus.PENDING) {
            throw new RuntimeException("CSR already processed");
        }

        csr.setStatus(CsrStatus.REJECTED);
        csr.setRejectionReason(reason);
        csr.setProcessedAt(LocalDateTime.now());

        csrRepository.save(csr);

        return toResponse(csr);
    }
}