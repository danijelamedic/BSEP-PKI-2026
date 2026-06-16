package com.ftn.bseppki.controller;

import com.ftn.bseppki.dto.ForgotPasswordRequest;
import com.ftn.bseppki.dto.LoginResponse;
import com.ftn.bseppki.dto.LoginRequest;
import com.ftn.bseppki.dto.RegisterRequest;
import com.ftn.bseppki.dto.ResetPasswordRequest;
import com.ftn.bseppki.dto.TwoFactorLoginRequest;
import com.ftn.bseppki.service.AuthService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import com.ftn.bseppki.dto.ChangePasswordRequest;
import org.springframework.security.core.Authentication;
import jakarta.servlet.http.HttpServletRequest;

import java.util.Map;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;

    @PostMapping("/register")
    public ResponseEntity<?> register(@Valid @RequestBody RegisterRequest request) {
        authService.register(request);
        return ResponseEntity.ok(Map.of("message", "Registracija uspešna, proverite email"));
    }

    @GetMapping("/activate")
    public ResponseEntity<?> activate(@RequestParam String token) {
        authService.activate(token);
        return ResponseEntity.ok(Map.of("message", "Nalog aktiviran"));
    }

   @PostMapping("/login")
    public ResponseEntity<LoginResponse> login(@Valid @RequestBody LoginRequest request,
                                               HttpServletRequest httpRequest) {
        return ResponseEntity.ok(authService.login(request, httpRequest));
    }

    @PostMapping("/login/2fa")
    public ResponseEntity<LoginResponse> loginWithTwoFactor(@Valid @RequestBody TwoFactorLoginRequest request,
                                                            HttpServletRequest httpRequest) {
        return ResponseEntity.ok(authService.loginWithTwoFactor(request, httpRequest));
    }

    @PostMapping("/forgot-password")
    public ResponseEntity<?> forgotPassword(@Valid @RequestBody ForgotPasswordRequest request) {
        authService.requestPasswordReset(request);
        return ResponseEntity.ok(Map.of("message", "Link za oporavak lozinke je poslat."));
    }

    @PostMapping("/reset-password")
    public ResponseEntity<?> resetPassword(@Valid @RequestBody ResetPasswordRequest request) {
        authService.resetPassword(request);
        return ResponseEntity.ok(Map.of("message", "Lozinka je uspešno promenjena."));
    }

    @PostMapping("/change-password")
    public ResponseEntity<?> changePassword(
            @Valid @RequestBody ChangePasswordRequest request,
            Authentication authentication) {
        authService.changePassword(authentication.getName(), request.getNewPassword());
        return ResponseEntity.ok(Map.of("message", "Lozinka uspešno promenjena"));
    }

    @PostMapping("/logout")
    public ResponseEntity<?> logout(HttpServletRequest httpRequest, Authentication authentication) {
        if (authentication != null) {
            authService.logout(httpRequest);
        }
        return ResponseEntity.ok(Map.of("message", "Uspešno odjavljivanje"));
    }
}