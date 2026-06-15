package com.ftn.bseppki.dto;

import lombok.AllArgsConstructor;
import lombok.Data;

@Data
@AllArgsConstructor
public class TwoFactorSetupResponse {
    private boolean enabled;
    private String qrCodeUri;
    private String qrCodeImage;
}
