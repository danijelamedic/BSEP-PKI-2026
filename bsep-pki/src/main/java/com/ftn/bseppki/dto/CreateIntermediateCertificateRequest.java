package com.ftn.bseppki.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.Size;
import jakarta.validation.constraints.Pattern;
import lombok.Data;

import java.util.ArrayList;
import java.util.List;

@Data
public class CreateIntermediateCertificateRequest {

    @NotBlank
    @Size(max = 255)
    private String commonName;

    @NotBlank
    @Size(max = 255)
    private String organization;

    @Size(max = 255)
    private String organizationalUnit;

    @Pattern(regexp = "^$|^[A-Z]{2}$", message = "Ukoliko unosite državu mora biti uneta kao dvoslovni kod, na primer RS.")
    private String country;

    @Positive
    private int validityYears = 5;

    @NotBlank
    private String issuerSerialNumber;

    private Long templateId;

    private List<String> keyUsages = new ArrayList<>();

    private String san;

    private List<String> extendedKeyUsages = new ArrayList<>();

    private boolean subjectKeyIdentifier;

    private boolean authorityKeyIdentifier;

    private String ownerEmail;
}