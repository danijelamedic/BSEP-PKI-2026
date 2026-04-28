package com.ftn.bseppki.dto;

import lombok.Data;

import java.time.LocalDateTime;

@Data
public class CertificateResponse {
    private Long id;
    private String serialNumber;
    private String commonName;
    private String organization;
    private String issuerSerialNumber;
    private String certType;
    private LocalDateTime validFrom;
    private LocalDateTime validTo;
    private boolean revoked;
    private String keystoreAlias;
    private LocalDateTime createdAt;
}
