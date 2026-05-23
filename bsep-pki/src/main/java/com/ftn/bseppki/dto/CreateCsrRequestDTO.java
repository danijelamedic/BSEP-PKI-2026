package com.ftn.bseppki.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.Data;

@Data
public class CreateCsrRequestDTO {

    @NotBlank
    private String csrPem;

    @NotNull
    private Long issuerCertificateId;
}