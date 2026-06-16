package com.ftn.bseppki.dto;

import com.ftn.bseppki.model.RevocationReason;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.Data;

@Data
public class RevokeCertificateRequest {

    @NotBlank
    private String serialNumber;

    @NotNull
    private RevocationReason reason;
}