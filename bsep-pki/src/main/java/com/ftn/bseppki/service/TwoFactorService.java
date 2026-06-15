package com.ftn.bseppki.service;

import com.ftn.bseppki.dto.TwoFactorSetupResponse;
import com.ftn.bseppki.dto.TwoFactorStatusResponse;
import com.ftn.bseppki.model.User;
import com.ftn.bseppki.repository.UserRepository;
import dev.samstevens.totp.code.CodeVerifier;
import dev.samstevens.totp.code.DefaultCodeGenerator;
import dev.samstevens.totp.code.DefaultCodeVerifier;
import dev.samstevens.totp.qr.QrData;
import dev.samstevens.totp.qr.QrGenerator;
import dev.samstevens.totp.qr.ZxingPngQrGenerator;
import dev.samstevens.totp.secret.DefaultSecretGenerator;
import dev.samstevens.totp.secret.SecretGenerator;
import dev.samstevens.totp.time.SystemTimeProvider;
import dev.samstevens.totp.util.Utils;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class TwoFactorService {

    private static final String ISSUER = "CertAegis BSEP";

    private final UserRepository userRepository;
    private final AuditLogService auditLogService;
    private final KeystorePasswordService keystorePasswordService;

    @Transactional(readOnly = true)
    public TwoFactorStatusResponse status(String email) {
        User user = findUser(email);
        return new TwoFactorStatusResponse(user.isTwoFactorEnabled());
    }

    @Transactional
    public TwoFactorSetupResponse setup(String email) {
        User user = findUser(email);

        if (user.isTwoFactorEnabled()) {
            return new TwoFactorSetupResponse(true, null, null);
        }

        SecretGenerator secretGenerator = new DefaultSecretGenerator();
        String secret = secretGenerator.generate();
        try {
            user.setTwoFactorSecret(keystorePasswordService.encryptApplicationProtectedValue(secret));
        } catch (Exception e) {
            throw new RuntimeException("Greška pri zaštiti 2FA tajne", e);
        }
        userRepository.save(user);

        String qrCodeUri = buildQrData(user, secret).getUri();
        String qrCodeImage = generateQrCodeImage(user, secret);

        auditLogService.log("2FA_SETUP_STARTED", user.getEmail(), "SUCCESS", "2FA setup secret generated");
        return new TwoFactorSetupResponse(false, qrCodeUri, qrCodeImage);
    }

    @Transactional
    public void enable(String email, String code) {
        User user = findUser(email);

        if (user.getTwoFactorSecret() == null || user.getTwoFactorSecret().isBlank()) {
            auditLogService.log("2FA_ENABLE", user.getEmail(), "FAILURE", "2FA setup was not started");
            throw new RuntimeException("Prvo pokrenite 2FA podešavanje");
        }

        if (!verifyCode(user, code)) {
            auditLogService.log("2FA_ENABLE", user.getEmail(), "FAILURE", "Invalid 2FA code");
            throw new RuntimeException("2FA kod nije validan");
        }

        user.setTwoFactorEnabled(true);
        userRepository.save(user);
        auditLogService.log("2FA_ENABLE", user.getEmail(), "SUCCESS", "2FA enabled");
    }

    @Transactional
    public void disable(String email, String code) {
        User user = findUser(email);

        if (!user.isTwoFactorEnabled()) {
            throw new RuntimeException("2FA nije uključen");
        }

        if (!verifyCode(user, code)) {
            auditLogService.log("2FA_DISABLE", user.getEmail(), "FAILURE", "Invalid 2FA code");
            throw new RuntimeException("2FA kod nije validan");
        }

        user.setTwoFactorEnabled(false);
        user.setTwoFactorSecret(null);
        userRepository.save(user);
        auditLogService.log("2FA_DISABLE", user.getEmail(), "SUCCESS", "2FA disabled");
    }

    public boolean verifyCode(User user, String code) {
        if (user.getTwoFactorSecret() == null || user.getTwoFactorSecret().isBlank()) {
            return false;
        }

        String secret = keystorePasswordService.decryptApplicationProtectedValue(user.getTwoFactorSecret());
        CodeVerifier verifier = new DefaultCodeVerifier(new DefaultCodeGenerator(), new SystemTimeProvider());
        return verifier.isValidCode(secret, code);
    }

    private User findUser(String email) {
        return userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("Korisnik nije pronađen"));
    }

    private QrData buildQrData(User user, String secret) {
        return new QrData.Builder()
                .label(user.getEmail())
                .secret(secret)
                .issuer(ISSUER)
                .build();
    }

    private String generateQrCodeImage(User user, String secret) {
        try {
            QrGenerator generator = new ZxingPngQrGenerator();
            byte[] imageData = generator.generate(buildQrData(user, secret));
            return Utils.getDataUriForImage(imageData, generator.getImageMimeType());
        } catch (Exception e) {
            throw new RuntimeException("Greška pri generisanju 2FA QR koda", e);
        }
    }
}
