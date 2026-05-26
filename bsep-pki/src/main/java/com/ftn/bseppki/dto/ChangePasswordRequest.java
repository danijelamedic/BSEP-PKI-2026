package com.ftn.bseppki.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;

@Data
public class ChangePasswordRequest {

    @NotBlank
    @Size(min = 8, message = "Lozinka mora imati najmanje 8 karaktera")
    private String newPassword;
}