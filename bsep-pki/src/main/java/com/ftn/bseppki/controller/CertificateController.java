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
import com.ftn.bseppki.dto.RevokeCertificateRequest;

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
    public ResponseEntity<List<CertificateResponse>> getAvailableIssuers(Authentication authentication) {
        return ResponseEntity.ok(certificateService.getAvailableIssuers(authentication.getName()));
    }

    @GetMapping("/{serialNumber}")
    public ResponseEntity<CertificateResponse> getCertificateBySerial(@PathVariable String serialNumber,
                                                                      Authentication authentication) {
        return ResponseEntity.ok(certificateService.getCertificateDetails(serialNumber, authentication.getName()));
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
    public ResponseEntity<List<CertificateResponse>> getAllCertificates(Authentication authentication) {
        return ResponseEntity.ok(certificateService.getAllCertificates(authentication.getName()));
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

    @PostMapping("/revoke")
    public ResponseEntity<CertificateResponse> revokeCertificate(
            @Valid @RequestBody RevokeCertificateRequest request,
            Authentication authentication) {
        return ResponseEntity.ok(certificateService.revokeCertificate(
                request.getSerialNumber(), request.getReason(), authentication.getName()));
    }

    @GetMapping("/{serialNumber}/status")
    public ResponseEntity<CertificateResponse> getRevocationStatus(@PathVariable String serialNumber) {
        return ResponseEntity.ok(certificateService.getRevocationStatus(serialNumber));
    }

    @GetMapping("/crl/{caSerialNumber}")
    public ResponseEntity<byte[]> downloadCrl(@PathVariable String caSerialNumber) {
        byte[] crl = certificateService.generateCrl(caSerialNumber);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        "attachment; filename=\"" + caSerialNumber + ".crl\"")
                .contentType(MediaType.parseMediaType("application/pkix-crl"))
                .body(crl);
    }

    @GetMapping("/users/{userId}/public-key")
    public ResponseEntity<String> getUserPublicKey(
            @PathVariable Long userId,
            Authentication authentication) {

        String publicKeyPem = certificateService.getUserEndEntityPublicKey(
                userId,
                authentication.getName()
        );

        return ResponseEntity.ok(publicKeyPem);
    }
}