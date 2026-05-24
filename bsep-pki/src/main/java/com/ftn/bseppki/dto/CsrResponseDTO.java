package com.ftn.bseppki.dto;

import com.ftn.bseppki.model.CsrStatus;
import lombok.Data;

import java.time.LocalDateTime;

@Data
public class CsrResponseDTO {

    private Long id;

    private String commonName;
    private String organization;
    private String organizationalUnit;
    private String country;
    private String locality;
    private String state;
    private String email;
    private Integer validityDays;

    private CsrStatus status;

    private String issuerCertificateSerialNumber;

    private LocalDateTime createdAt;
    private LocalDateTime processedAt;

    private String rejectionReason;
}