package com.ftn.bseppki.dto;

import lombok.Data;
import java.time.LocalDateTime;

@Data
public class SessionResponse {
    private Long id;
    private String jti;
    private String ipAddress;
    private String userAgent;
    private String deviceInfo;
    private LocalDateTime lastActivity;
    private LocalDateTime createdAt;
    private LocalDateTime expiresAt;
    private boolean current;
}