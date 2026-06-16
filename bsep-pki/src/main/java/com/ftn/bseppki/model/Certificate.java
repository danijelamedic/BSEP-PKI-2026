package com.ftn.bseppki.model;

import jakarta.persistence.*;
import lombok.Data;
import java.time.LocalDateTime;

@Data
@Entity
@Table(name = "certificates")
public class Certificate {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "serial_number", nullable = false, unique = true)
    private String serialNumber;

    @Column(name = "common_name", nullable = false)
    private String commonName;

    @Column(name = "organization")
    private String organization;

    @Column(name = "issuer_serial_number")
    private String issuerSerialNumber;

    @Column(name = "cert_type", nullable = false)
    private String certType;

    @Column(name = "valid_from", nullable = false)
    private LocalDateTime validFrom;

    @Column(name = "valid_to", nullable = false)
    private LocalDateTime validTo;

    @Column(name = "is_revoked")
    private boolean isRevoked = false;

    @Enumerated(EnumType.STRING)
    @Column(name = "revocation_reason")
    private RevocationReason revocationReason;

    @Column(name = "revoked_at")
    private LocalDateTime revokedAt;

    @ManyToOne
    @JoinColumn(name = "owner_id")
    private User owner;

    @Column(name = "keystore_alias")
    private String keystoreAlias;

    @Column(name = "created_at")
    private LocalDateTime createdAt = LocalDateTime.now();
}