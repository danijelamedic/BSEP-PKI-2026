package com.ftn.bseppki.model;

import jakarta.persistence.*;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@Entity
@Table(name = "certificate_signing_requests")
public class CertificateSigningRequest {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "csr_pem", nullable = false, columnDefinition = "TEXT")
    private String csrPem;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "requested_by_id", nullable = false)
    private User requestedBy;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "issuer_certificate_id", nullable = false)
    private Certificate issuerCertificate;

    @Column(name = "validity_days", nullable = false)
    private Integer validityDays;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private CsrStatus status = CsrStatus.PENDING;

    @Column(name = "common_name")
    private String commonName;

    @Column(name = "organization")
    private String organization;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt = LocalDateTime.now();

    @Column(name = "processed_at")
    private LocalDateTime processedAt;

    @Column(name = "rejection_reason", columnDefinition = "TEXT")
    private String rejectionReason;

    @Column(name = "organizational_unit")
    private String organizationalUnit;

    @Column(name = "country")
    private String country;

    @Column(name = "locality")
    private String locality;

    @Column(name = "state")
    private String state;

    @Column(name = "email")
    private String email;

}