package com.ftn.bseppki.dto;

import lombok.Data;

import java.time.LocalDateTime;
import java.util.List;

@Data
public class CertificateTemplateResponseDTO {

    private Long id;
    private String name;
    private String issuerSerialNumber;
    private String cnRegex;
    private String sanRegex;
    private Integer maxValidityYears;
    private List<String> keyUsages;
    private List<String> extendedKeyUsages;
    private LocalDateTime createdAt;
}