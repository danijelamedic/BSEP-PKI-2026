package com.ftn.bseppki.dto;

import lombok.AllArgsConstructor;
import lombok.Data;

@Data
@AllArgsConstructor
public class LoginResponse {
    private boolean requires2fa;
    private String token;
    private String twoFactorToken;
}
