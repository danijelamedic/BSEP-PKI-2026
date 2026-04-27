package com.ftn.bseppki.controller;

import com.ftn.bseppki.dto.CreateRootCertificateRequest;
import com.ftn.bseppki.model.Certificate;
import com.ftn.bseppki.service.CertificateService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/certificates")
@RequiredArgsConstructor
public class CertificateController {

    private final CertificateService certificateService;

    @PostMapping("/root")
    public ResponseEntity<?> createRootCertificate(
            @Valid @RequestBody CreateRootCertificateRequest request,
            Authentication authentication) {
        try {
            Certificate cert = certificateService.createRootCertificate(
                    request, authentication.getName());
            return ResponseEntity.ok(cert);
        } catch (Exception e) {
            return ResponseEntity.badRequest().body(e.getMessage());
        }
    }

    @GetMapping
    public ResponseEntity<List<Certificate>> getAllCertificates() {
        return ResponseEntity.ok(certificateService.getAllCertificates());
    }
}