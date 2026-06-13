package com.ftn.bseppki.service;

import com.ftn.bseppki.dto.ForgotPasswordRequest;
import com.ftn.bseppki.dto.LoginRequest;
import com.ftn.bseppki.dto.RegisterRequest;
import com.ftn.bseppki.dto.ResetPasswordRequest;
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

@Service
@RequiredArgsConstructor
public class AuthService {

    private final UserRepository userRepository;
    private final ActivationTokenRepository activationTokenRepository;
    private final PasswordEncoder passwordEncoder;
    private final EmailService emailService;
    private final JwtService jwtService;
    private final RestTemplate restTemplate;

    @Value("${recaptcha.secret-key}")
    private String recaptchaSecretKey;

    @Value("${recaptcha.bypass:false}")
    private boolean recaptchaBypass;

    private static final int RESET_TOKEN_BYTES = 32;

    public void register(RegisterRequest request) {
        if (userRepository.existsByEmail(request.getEmail())) {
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
    }

    public void activate(String token) {
        ActivationToken activationToken = activationTokenRepository.findByToken(token)
                .orElseThrow(() -> new RuntimeException("Token nije pronađen"));

        if (activationToken.isUsed()) {
            throw new RuntimeException("Token je već iskorišćen");
        }
        if (activationToken.getExpiresAt().isBefore(LocalDateTime.now())) {
            throw new RuntimeException("Token je istekao");
        }

        User user = activationToken.getUser();
        user.setActive(true);
        userRepository.save(user);

        activationToken.setUsed(true);
        activationTokenRepository.save(activationToken);
    }

    public String login(LoginRequest request) {
        verifyRecaptcha(request.getRecaptchaToken());

        User user = userRepository.findByEmail(request.getEmail())
                .orElseThrow(() -> new RuntimeException("Pogrešan email ili lozinka"));


        if (!user.isActive()) {
            throw new RuntimeException("Nalog nije aktiviran");
        }

        if (!passwordEncoder.matches(request.getPassword(), user.getPassword())) {
            throw new RuntimeException("Pogrešan email ili lozinka");
        }

        return jwtService.generateToken(user);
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
                .orElseThrow(() -> new RuntimeException("Korisnik nije pronađen"));
        user.setPassword(passwordEncoder.encode(newPassword));
        user.setMustChangePassword(false);
        userRepository.save(user);
    }

    @Transactional
    public void requestPasswordReset(ForgotPasswordRequest request) {
        User user = userRepository.findByEmail(request.getEmail())
                .orElseThrow(() -> new RuntimeException("Ne postoji nalog u sistemu."));

        String token = generatePasswordResetToken();
        user.setResetPasswordToken(hashToken(token));
        user.setResetPasswordTokenExpiresAt(LocalDateTime.now().plusMinutes(30));
        userRepository.save(user);
        emailService.sendPasswordResetEmail(user.getEmail(), token);
    }

    @Transactional
    public void resetPassword(ResetPasswordRequest request) {
        String tokenHash = hashToken(request.getToken());
        User user = userRepository.findByResetPasswordToken(tokenHash)
                .orElseThrow(() -> new RuntimeException("Link za oporavak lozinke nije validan."));

        if (user.getResetPasswordTokenExpiresAt() == null ||
                user.getResetPasswordTokenExpiresAt().isBefore(LocalDateTime.now())) {
            clearPasswordResetToken(user);
            userRepository.save(user);
            throw new RuntimeException("Link za oporavak lozinke je istekao.");
        }

        user.setPassword(passwordEncoder.encode(request.getNewPassword()));
        user.setMustChangePassword(false);
        clearPasswordResetToken(user);
        userRepository.save(user);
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