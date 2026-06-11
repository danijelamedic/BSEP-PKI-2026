package com.ftn.bseppki.controller;

import com.ftn.bseppki.dto.CertificateTemplateResponseDTO;
import com.ftn.bseppki.dto.CreateCertificateTemplateRequestDTO;
import com.ftn.bseppki.service.CertificateTemplateService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/templates")
@RequiredArgsConstructor
public class CertificateTemplateController {

    private final CertificateTemplateService templateService;

    @PostMapping
    public ResponseEntity<CertificateTemplateResponseDTO> create(
            @RequestBody CreateCertificateTemplateRequestDTO request,
            Authentication authentication
    ) {
        return ResponseEntity.ok(
                templateService.create(request, authentication.getName())
        );
    }

    @GetMapping("/my")
    public ResponseEntity<List<CertificateTemplateResponseDTO>> getMyTemplates(
            Authentication authentication
    ) {
        return ResponseEntity.ok(
                templateService.getMyTemplates(authentication.getName())
        );
    }

    @GetMapping("/{id}")
    public ResponseEntity<CertificateTemplateResponseDTO> getById(
            @PathVariable Long id,
            Authentication authentication
    ) {
        return ResponseEntity.ok(
                templateService.getById(id, authentication.getName())
        );
    }
}