package com.ftn.bseppki.dto;

import lombok.Data;

import java.time.LocalDateTime;
import java.util.List;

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
    private String revocationReason;
    private LocalDateTime revokedAt;
    private String keystoreAlias;
    private LocalDateTime createdAt;
    private String organizationalUnit;
    private String country;
    private String issuerCommonName;
    private String ownerEmail;
    private String ownerFirstName;
    private String ownerLastName;
    private String ownerOrganization;
    private List<String> keyUsages;
    private boolean subjectKeyIdentifier;
    private boolean authorityKeyIdentifier;
    private boolean privateKeyStored;
    private List<String> chainPath;
}
