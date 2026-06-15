package com.ftn.bseppki.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import lombok.Data;

@Data
public class TwoFactorVerifyRequest {

    @NotBlank
    @Pattern(regexp = "\\d{6}", message = "2FA kod mora imati tačno 6 cifara")
    private String code;
}
