package com.ftn.bseppki.controller;

import com.ftn.bseppki.dto.TwoFactorSetupResponse;
import com.ftn.bseppki.dto.TwoFactorStatusResponse;
import com.ftn.bseppki.dto.TwoFactorVerifyRequest;
import com.ftn.bseppki.service.TwoFactorService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/2fa")
@RequiredArgsConstructor
public class TwoFactorController {

    private final TwoFactorService twoFactorService;

    @GetMapping("/status")
    public ResponseEntity<TwoFactorStatusResponse> status(Authentication authentication) {
        return ResponseEntity.ok(twoFactorService.status(authentication.getName()));
    }

    @PostMapping("/setup")
    public ResponseEntity<TwoFactorSetupResponse> setup(Authentication authentication) {
        return ResponseEntity.ok(twoFactorService.setup(authentication.getName()));
    }

    @PostMapping("/enable")
    public ResponseEntity<?> enable(
            Authentication authentication,
            @Valid @RequestBody TwoFactorVerifyRequest request
    ) {
        twoFactorService.enable(authentication.getName(), request.getCode());
        return ResponseEntity.ok(Map.of("message", "2FA je uključen"));
    }

    @PostMapping("/disable")
    public ResponseEntity<?> disable(
            Authentication authentication,
            @Valid @RequestBody TwoFactorVerifyRequest request
    ) {
        twoFactorService.disable(authentication.getName(), request.getCode());
        return ResponseEntity.ok(Map.of("message", "2FA je isključen"));
    }
}
