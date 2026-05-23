package com.ftn.bseppki.dto;

import jakarta.validation.constraints.NotBlank;

public class RejectCsrRequestDTO {

    @NotBlank
    private String reason;

    public String getReason() {
        return reason;
    }

    public void setReason(String reason) {
        this.reason = reason;
    }
}
