package com.ftn.bseppki.service;

import com.ftn.bseppki.dto.LoginRequest;
import com.ftn.bseppki.dto.RegisterRequest;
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

import java.time.LocalDateTime;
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

        System.out.println("User found: " + user.getEmail());
        System.out.println("Is active: " + user.isActive());
        System.out.println("Password matches: " + passwordEncoder.matches(request.getPassword(), user.getPassword()));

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
        System.out.println("Turnstile response: " + response);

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
}