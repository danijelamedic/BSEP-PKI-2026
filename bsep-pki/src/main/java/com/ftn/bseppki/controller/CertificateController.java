package com.ftn.bseppki.controller;

import com.ftn.bseppki.dto.CertificateResponse;
import com.ftn.bseppki.dto.CreateRootCertificateRequest;
import com.ftn.bseppki.service.CertificateService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import com.ftn.bseppki.dto.CreateEndEntityCertificateRequest;
import com.ftn.bseppki.dto.CreateIntermediateCertificateRequest;


import java.util.List;

@RestController
@RequestMapping("/api/certificates")
@RequiredArgsConstructor
public class CertificateController {

    private final CertificateService certificateService;

    @PostMapping("/root")
    public ResponseEntity<CertificateResponse> createRootCertificate(
            @Valid @RequestBody CreateRootCertificateRequest request,
            Authentication authentication) {
        CertificateResponse cert = certificateService.createRootCertificate(
                request, authentication.getName());
        return ResponseEntity.ok(cert);
    }

    @GetMapping("/my")
    public ResponseEntity<List<CertificateResponse>> getMyCertificates(Authentication authentication) {
        return ResponseEntity.ok(certificateService.getCertificatesForUser(authentication.getName()));
    }

    @GetMapping("/issuers")
    public ResponseEntity<List<CertificateResponse>> getAvailableIssuers() {
        return ResponseEntity.ok(
                certificateService.getAllCertificates()
                        .stream()
                        .filter(cert -> !cert.isRevoked())
                        .filter(cert -> cert.getCertType().equals("ROOT")
                                || cert.getCertType().equals("INTERMEDIATE"))
                        .toList()
        );
    }

    @GetMapping("/{serialNumber}/download")
    public ResponseEntity<byte[]> downloadCertificate(@PathVariable String serialNumber,
                                                      Authentication authentication) {
        byte[] certBytes = certificateService.downloadCertificate(serialNumber, authentication.getName());
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        "attachment; filename=\"" + serialNumber + ".crt\"")
                .contentType(MediaType.parseMediaType("application/x-x509-ca-cert"))
                .body(certBytes);
    }

    @GetMapping
    public ResponseEntity<List<CertificateResponse>> getAllCertificates() {
        return ResponseEntity.ok(certificateService.getAllCertificates());
    }

    @PostMapping("/intermediate")
    public ResponseEntity<CertificateResponse> createIntermediateCertificate(
            @Valid @RequestBody CreateIntermediateCertificateRequest request,
            Authentication authentication) {
        CertificateResponse cert = certificateService.createIntermediateCertificate(
                request, authentication.getName());
        return ResponseEntity.ok(cert);
    }

    @PostMapping("/end-entity")
    public ResponseEntity<CertificateResponse> createEndEntityCertificate(
            @Valid @RequestBody CreateEndEntityCertificateRequest request,
            Authentication authentication) {
        CertificateResponse cert = certificateService.createEndEntityCertificate(
                request, authentication.getName());
        return ResponseEntity.ok(cert);
    }

}