package com.ftn.bseppki.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Positive;
import lombok.Data;

@Data
public class CreateRootCertificateRequest {

    @NotBlank
    private String commonName;

    @NotBlank
    private String organization;

    private String organizationalUnit;

    private String country;

    @Positive
    private int validityYears = 10;
}