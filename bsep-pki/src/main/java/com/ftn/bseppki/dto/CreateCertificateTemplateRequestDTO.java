package com.ftn.bseppki.dto;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

@Data
public class CreateCertificateTemplateRequestDTO {

    private String name;
    private String issuerSerialNumber;
    private String cnRegex;
    private String sanRegex;
    private Integer maxValidityYears;
    private List<String> keyUsages = new ArrayList<>();
    private List<String> extendedKeyUsages = new ArrayList<>();
}