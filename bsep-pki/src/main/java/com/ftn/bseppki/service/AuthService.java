package com.ftn.bseppki.service;

import com.ftn.bseppki.dto.ForgotPasswordRequest;
import com.ftn.bseppki.dto.LoginResponse;
import com.ftn.bseppki.dto.LoginRequest;
import com.ftn.bseppki.dto.RegisterRequest;
import com.ftn.bseppki.dto.ResetPasswordRequest;
import com.ftn.bseppki.dto.TwoFactorLoginRequest;
import com.ftn.bseppki.model.ActivationToken;
import com.ftn.bseppki.model.User;
import com.ftn.bseppki.repository.ActivationTokenRepository;
import com.ftn.bseppki.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestTemplate;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;
import java.time.temporal.ChronoUnit;
import jakarta.servlet.http.HttpServletRequest;

@Service
@RequiredArgsConstructor
public class AuthService {

    private final UserRepository userRepository;
    private final ActivationTokenRepository activationTokenRepository;
    private final PasswordEncoder passwordEncoder;
    private final EmailService emailService;
    private final JwtService jwtService;
    private final RestTemplate restTemplate;
    private final AuditLogService auditLogService;
    private final TwoFactorService twoFactorService;
    private final SessionService sessionService;

    @Value("${recaptcha.secret-key}")
    private String recaptchaSecretKey;

    @Value("${recaptcha.bypass:false}")
    private boolean recaptchaBypass;

    @Value("${jwt.expiration}")
    private long jwtExpiration;

    private static final int RESET_TOKEN_BYTES = 32;

    public void register(RegisterRequest request) {
        if (userRepository.existsByEmail(request.getEmail())) {
            auditLogService.log(
                    "REGISTER",
                    request.getEmail(),
                    "FAILURE",
                    "Email already exists"
            );
            throw new RuntimeException("Email već postoji");
        }

        User user = new User();
        user.setEmail(request.getEmail());
        user.setPassword(passwordEncoder.encode(request.getPassword()));
        user.setFirstName(request.getFirstName());
        user.setLastName(request.getLastName());
        user.setOrganization(request.getOrganization());
        user.setRole(User.Role.USER);
        user.setActive(false);
        userRepository.save(user);

        String token = UUID.randomUUID().toString();
        ActivationToken activationToken = new ActivationToken();
        activationToken.setToken(token);
        activationToken.setUser(user);
        activationToken.setExpiresAt(LocalDateTime.now().plusHours(24));
        activationTokenRepository.save(activationToken);

        emailService.sendActivationEmail(user.getEmail(), token);

        auditLogService.log(
                "REGISTER",
                user.getEmail(),
                "SUCCESS",
                "User registered and activation email sent"
        );
    }

    public void activate(String token) {
        ActivationToken activationToken = activationTokenRepository.findByToken(token)
                .orElseThrow(() -> {
                    auditLogService.log(
                            "ACTIVATE_ACCOUNT",
                            "UNKNOWN",
                            "FAILURE",
                            "Activation token not found"
                    );
                    return new RuntimeException("Token nije pronađen");
                });

        if (activationToken.isUsed()) {
            auditLogService.log(
                    "ACTIVATE_ACCOUNT",
                    activationToken.getUser().getEmail(),
                    "FAILURE",
                    "Activation token already used"
            );
            throw new RuntimeException("Token je već iskorišćen");
        }

        if (activationToken.getExpiresAt().isBefore(LocalDateTime.now())) {
            auditLogService.log(
                    "ACTIVATE_ACCOUNT",
                    activationToken.getUser().getEmail(),
                    "FAILURE",
                    "Activation token expired"
            );
            throw new RuntimeException("Token je istekao");
        }

        User user = activationToken.getUser();
        user.setActive(true);
        userRepository.save(user);

        activationToken.setUsed(true);
        activationTokenRepository.save(activationToken);

        auditLogService.log(
                "ACTIVATE_ACCOUNT",
                user.getEmail(),
                "SUCCESS",
                "User account activated"
        );
    }

    public LoginResponse login(LoginRequest request, HttpServletRequest httpRequest) {
        try {
            verifyRecaptcha(request.getRecaptchaToken());

            User user = userRepository.findByEmail(request.getEmail())
                    .orElseThrow(() -> new RuntimeException("Pogrešan email ili lozinka"));

            if (!user.isActive()) {
                auditLogService.log(
                        "LOGIN",
                        request.getEmail(),
                        "FAILURE",
                        "Account is not activated"
                );
                throw new RuntimeException("Nalog nije aktiviran");
            }

            if (!passwordEncoder.matches(request.getPassword(), user.getPassword())) {
                auditLogService.log(
                        "LOGIN",
                        request.getEmail(),
                        "FAILURE",
                        "Invalid password"
                );
                throw new RuntimeException("Pogrešan email ili lozinka");
            }

            if (user.isTwoFactorEnabled()) {
                String twoFactorToken = jwtService.generateTwoFactorToken(user);

                auditLogService.log(
                        "LOGIN",
                        user.getEmail(),
                        "SUCCESS",
                        "Password accepted, 2FA required"
                );

                return new LoginResponse(true, null, twoFactorToken);
            }

           String jti = UUID.randomUUID().toString();
            String jwt = jwtService.generateToken(user, jti);
            sessionService.createSession(
                    user, jti,
                    extractClientIp(httpRequest),
                    httpRequest.getHeader("User-Agent"),
                    LocalDateTime.now().plus(jwtExpiration, ChronoUnit.MILLIS)
            );

            auditLogService.log(
                    "LOGIN",
                    user.getEmail(),
                    "SUCCESS",
                    "User logged in successfully"
            );

            return new LoginResponse(false, jwt, null);

        } catch (RuntimeException e) {
            if (!"Nalog nije aktiviran".equals(e.getMessage())
                    && !"Pogrešan email ili lozinka".equals(e.getMessage())) {
                auditLogService.log(
                        "LOGIN",
                        request.getEmail(),
                        "FAILURE",
                        e.getMessage()
                );
            }
            throw e;
        }
    }

    public void logout(HttpServletRequest httpRequest) {
        String authHeader = httpRequest.getHeader("Authorization");
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            String jti = jwtService.extractJti(authHeader.substring(7));
            if (jti != null) {
                sessionService.revokeByJti(jti);
            }
        }
    }

    public LoginResponse loginWithTwoFactor(TwoFactorLoginRequest request, HttpServletRequest httpRequest) {
        String email = jwtService.extractTwoFactorEmail(request.getTwoFactorToken());
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("Korisnik nije pronađen"));

        if (!user.isActive()) {
            throw new RuntimeException("Nalog nije aktiviran");
        }

        if (!user.isTwoFactorEnabled()) {
            throw new RuntimeException("2FA nije uključen za ovaj nalog");
        }

        if (!twoFactorService.verifyCode(user, request.getCode())) {
            auditLogService.log("2FA_LOGIN", user.getEmail(), "FAILURE", "Invalid 2FA code");
            throw new RuntimeException("2FA kod nije validan");
        }

       String jti = UUID.randomUUID().toString();
        String jwt = jwtService.generateToken(user, jti);
        sessionService.createSession(
                user, jti,
                extractClientIp(httpRequest),
                httpRequest.getHeader("User-Agent"),
                LocalDateTime.now().plus(jwtExpiration, ChronoUnit.MILLIS)
        );
        auditLogService.log("2FA_LOGIN", user.getEmail(), "SUCCESS", "2FA login completed");
        return new LoginResponse(false, jwt, null);
    }

private String extractClientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            return forwarded.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }
    private void verifyRecaptcha(String token) {
        if (recaptchaBypass) return;
        String url = "https://challenges.cloudflare.com/turnstile/v0/siteverify";

        org.springframework.http.HttpHeaders headers = new org.springframework.http.HttpHeaders();
        headers.setContentType(org.springframework.http.MediaType.APPLICATION_FORM_URLENCODED);

        String body = "secret=" + recaptchaSecretKey + "&response=" + token;

        org.springframework.http.HttpEntity<String> request = new org.springframework.http.HttpEntity<>(body, headers);

        Map response = restTemplate.postForObject(url, request, Map.class);

        if (response == null || !Boolean.TRUE.equals(response.get("success"))) {
            throw new RuntimeException("reCAPTCHA validacija nije uspela");
        }
    }

    @Transactional
    public void changePassword(String email, String newPassword) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> {
                    auditLogService.log(
                            "CHANGE_PASSWORD",
                            email,
                            "FAILURE",
                            "User not found"
                    );
                    return new RuntimeException("Korisnik nije pronađen");
                });

        user.setPassword(passwordEncoder.encode(newPassword));
        user.setMustChangePassword(false);
        userRepository.save(user);

        auditLogService.log(
                "CHANGE_PASSWORD",
                user.getEmail(),
                "SUCCESS",
                "Password changed"
        );
    }

    @Transactional
    public void requestPasswordReset(ForgotPasswordRequest request) {
        User user = userRepository.findByEmail(request.getEmail())
                .orElseThrow(() -> {
                    auditLogService.log(
                            "REQUEST_PASSWORD_RESET",
                            request.getEmail(),
                            "FAILURE",
                            "User not found"
                    );
                    return new RuntimeException("Ne postoji nalog u sistemu.");
                });

        String token = generatePasswordResetToken();
        user.setResetPasswordToken(hashToken(token));
        user.setResetPasswordTokenExpiresAt(LocalDateTime.now().plusMinutes(30));
        userRepository.save(user);
        emailService.sendPasswordResetEmail(user.getEmail(), token);

        auditLogService.log(
                "REQUEST_PASSWORD_RESET",
                user.getEmail(),
                "SUCCESS",
                "Password reset email sent"
        );
    }

    @Transactional
    public void resetPassword(ResetPasswordRequest request) {
        String tokenHash = hashToken(request.getToken());
        User user = userRepository.findByResetPasswordToken(tokenHash)
                .orElseThrow(() -> {
                    auditLogService.log(
                            "RESET_PASSWORD",
                            "UNKNOWN",
                            "FAILURE",
                            "Invalid password reset token"
                    );
                    return new RuntimeException("Link za oporavak lozinke nije validan.");
                });

        if (user.getResetPasswordTokenExpiresAt() == null ||
                user.getResetPasswordTokenExpiresAt().isBefore(LocalDateTime.now())) {
            clearPasswordResetToken(user);
            userRepository.save(user);

            auditLogService.log(
                    "RESET_PASSWORD",
                    user.getEmail(),
                    "FAILURE",
                    "Password reset token expired"
            );

            throw new RuntimeException("Link za oporavak lozinke je istekao.");
        }

        user.setPassword(passwordEncoder.encode(request.getNewPassword()));
        user.setMustChangePassword(false);
        clearPasswordResetToken(user);
        userRepository.save(user);

        auditLogService.log(
                "RESET_PASSWORD",
                user.getEmail(),
                "SUCCESS",
                "Password reset completed"
        );
    }

    private String generatePasswordResetToken() {
        byte[] bytes = new byte[RESET_TOKEN_BYTES];
        new SecureRandom().nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private String hashToken(String token) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(token.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(hash);
        } catch (Exception e) {
            throw new RuntimeException("Greška pri obradi tokena za oporavak lozinke", e);
        }
    }

    private void clearPasswordResetToken(User user) {
        user.setResetPasswordToken(null);
        user.setResetPasswordTokenExpiresAt(null);
    }
}
