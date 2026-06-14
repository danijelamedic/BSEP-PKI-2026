package com.ftn.bseppki.service;

import com.ftn.bseppki.dto.CreateCaUserRequest;
import com.ftn.bseppki.model.User;
import com.ftn.bseppki.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.security.SecureRandom;

@Service
@RequiredArgsConstructor
public class AdminService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final EmailService emailService;
    private final KeystorePasswordService keystorePasswordService;
    private final AuditLogService auditLogService;

    private static final String CHARSET =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%";

    public void createCaUser(CreateCaUserRequest request) {
        if (userRepository.existsByEmail(request.getEmail())) {
            auditLogService.log(
                    "CREATE_CA_USER",
                    request.getEmail(),
                    "FAILURE",
                    "Email already exists"
            );

            throw new RuntimeException("Korisnik sa tim emailom već postoji");
        }

        String rawPassword = generateRandomPassword(16);

        User user = new User();
        user.setEmail(request.getEmail());
        user.setFirstName(request.getFirstName());
        user.setLastName(request.getLastName());
        user.setOrganization(request.getOrganization());
        user.setPassword(passwordEncoder.encode(rawPassword));
        user.setRole(User.Role.CA_USER);
        user.setActive(true);
        user.setMustChangePassword(true);
        userRepository.save(user);
        keystorePasswordService.ensureUserKeystoreKey(user);

        emailService.sendCaUserWelcomeEmail(user.getEmail(), rawPassword);

        auditLogService.log(
                "CREATE_CA_USER",
                request.getEmail(),
                "SUCCESS",
                "Created CA user ID="
                        + user.getId()
                        + ", email="
                        + user.getEmail()
        );
    }

    private String generateRandomPassword(int length) {
        SecureRandom random = new SecureRandom();
        StringBuilder sb = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            sb.append(CHARSET.charAt(random.nextInt(CHARSET.length())));
        }
        return sb.toString();
    }
}
