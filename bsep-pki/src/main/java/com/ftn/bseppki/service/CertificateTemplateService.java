package com.ftn.bseppki.service;

import com.ftn.bseppki.dto.CertificateTemplateResponseDTO;
import com.ftn.bseppki.dto.CreateCertificateTemplateRequestDTO;
import com.ftn.bseppki.model.Certificate;
import com.ftn.bseppki.model.CertificateTemplate;
import com.ftn.bseppki.model.User;
import com.ftn.bseppki.repository.CertificateRepository;
import com.ftn.bseppki.repository.CertificateTemplateRepository;
import com.ftn.bseppki.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;

@Service
@RequiredArgsConstructor
public class CertificateTemplateService {

    private final CertificateTemplateRepository templateRepository;
    private final UserRepository userRepository;
    private final CertificateRepository certificateRepository;
    private final AuditLogService auditLogService;

    public CertificateTemplateResponseDTO create(CreateCertificateTemplateRequestDTO request, String email) {
        try {
            User user = validateCaOrAdmin(email);

            Certificate issuer = certificateRepository.findBySerialNumber(request.getIssuerSerialNumber())
                    .orElseThrow(() -> new RuntimeException("Issuer sertifikat nije pronađen"));

            if (issuer.isRevoked()) {
                throw new RuntimeException("Issuer sertifikat je povučen");
            }

            if (issuer.getValidTo().isBefore(LocalDateTime.now())) {
                throw new RuntimeException("Issuer sertifikat je istekao");
            }

            if (!"ROOT".equals(issuer.getCertType()) && !"INTERMEDIATE".equals(issuer.getCertType())) {
                throw new RuntimeException("Issuer mora biti CA sertifikat");
            }

            CertificateTemplate template = new CertificateTemplate();
            template.setName(request.getName());
            template.setIssuerSerialNumber(request.getIssuerSerialNumber());
            template.setCnRegex(request.getCnRegex());
            template.setSanRegex(request.getSanRegex());
            template.setMaxValidityYears(request.getMaxValidityYears());
            template.setKeyUsages(request.getKeyUsages());
            template.setExtendedKeyUsages(request.getExtendedKeyUsages());
            template.setOwner(user);

            CertificateTemplate savedTemplate =
                    templateRepository.save(template);

            auditLogService.log(
                    "CREATE_TEMPLATE",
                    email,
                    "SUCCESS",
                    "Template ID=" + savedTemplate.getId()
                            + ", name=" + savedTemplate.getName()
            );

            return toResponse(savedTemplate);
        } catch (Exception e) {
            auditLogService.log(
                    "CREATE_TEMPLATE",
                    email,
                    "FAILURE",
                    e.getMessage()
            );

            throw e;
        }
    }

    public List<CertificateTemplateResponseDTO> getMyTemplates(String email) {
        User user = validateCaOrAdmin(email);

//        auditLogService.log(
//                "VIEW_TEMPLATES",
//                email,
//                "SUCCESS",
//                "User viewed certificate templates"
//        );

        if (user.getRole() == User.Role.ADMIN) {
            return templateRepository.findAll()
                    .stream()
                    .map(this::toResponse)
                    .toList();
        }

        return templateRepository.findByOwner(user)
                .stream()
                .map(this::toResponse)
                .toList();
    }

    public CertificateTemplateResponseDTO getById(Long id, String email) {
        User user = validateCaOrAdmin(email);

        CertificateTemplate template = templateRepository.findById(id)
                .orElseThrow(() -> new RuntimeException("Šablon nije pronađen"));

        if (user.getRole() != User.Role.ADMIN &&
                !template.getOwner().getId().equals(user.getId())) {

            auditLogService.log(
                    "VIEW_TEMPLATE",
                    email,
                    "FAILURE",
                    "Unauthorized access, templateId=" + id
            );

            throw new RuntimeException("Nemate pravo pristupa ovom šablonu");
        }

        auditLogService.log(
                "VIEW_TEMPLATE",
                email,
                "SUCCESS",
                "Template ID=" + template.getId()
        );

        return toResponse(template);
    }

    private User validateCaOrAdmin(String email) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("Korisnik nije pronađen"));

        if (user.getRole() != User.Role.ADMIN && user.getRole() != User.Role.CA_USER) {
            throw new RuntimeException("Samo ADMIN ili CA korisnik može da koristi šablone");
        }

        return user;
    }

    private CertificateTemplateResponseDTO toResponse(CertificateTemplate template) {
        CertificateTemplateResponseDTO response = new CertificateTemplateResponseDTO();
        response.setId(template.getId());
        response.setName(template.getName());
        response.setIssuerSerialNumber(template.getIssuerSerialNumber());
        response.setCnRegex(template.getCnRegex());
        response.setSanRegex(template.getSanRegex());
        response.setMaxValidityYears(template.getMaxValidityYears());
        response.setKeyUsages(template.getKeyUsages());
        response.setExtendedKeyUsages(template.getExtendedKeyUsages());
        response.setCreatedAt(template.getCreatedAt());
        return response;
    }
}