package com.ftn.bseppki.controller;

import com.ftn.bseppki.dto.CertificateResponse;
import com.ftn.bseppki.dto.CreateCsrRequestDTO;
import com.ftn.bseppki.dto.CsrResponseDTO;
import com.ftn.bseppki.dto.RejectCsrRequestDTO;
import com.ftn.bseppki.service.CertificateSigningRequestService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/csr")
@RequiredArgsConstructor
public class CertificateSigningRequestController {

    private final CertificateSigningRequestService csrService;

    @PostMapping
    public ResponseEntity<CsrResponseDTO> createCsrRequest(
            @Valid @RequestBody CreateCsrRequestDTO request,
            Authentication authentication
    ) {
        return ResponseEntity.ok(
                csrService.createCsrRequest(request, authentication.getName())
        );
    }

    @GetMapping("/my")
    public ResponseEntity<List<CsrResponseDTO>> getMyCsrRequests(Authentication authentication) {
        return ResponseEntity.ok(
                csrService.getMyCsrRequests(authentication.getName())
        );
    }

    @GetMapping("/issuers")
    public ResponseEntity<List<CertificateResponse>> getAvailableIssuers(Authentication authentication) {
        return ResponseEntity.ok(
                csrService.getAvailableIssuersForCsr(authentication.getName())
        );
    }

    @GetMapping
    public ResponseEntity<List<CsrResponseDTO>> getAllCsrRequests(Authentication authentication) {
        return ResponseEntity.ok(
                csrService.getAllCsrRequests(authentication.getName())
        );
    }

    @PostMapping("/{id}/reject")
    public ResponseEntity<CsrResponseDTO> reject(
            @PathVariable Long id,
            @Valid @RequestBody RejectCsrRequestDTO request,
            Authentication authentication
    ) {
        return ResponseEntity.ok(
                csrService.reject(id, request.getReason(), authentication.getName())
        );
    }

    @PostMapping("/{id}/approve")
    public ResponseEntity<CsrResponseDTO> approve(
            @PathVariable Long id,
            Authentication authentication
    ) {
        return ResponseEntity.ok(
                csrService.approve(id, authentication.getName())
        );
    }
}
