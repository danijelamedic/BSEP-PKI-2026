package com.ftn.bseppki.service;

import com.ftn.bseppki.model.User;
import com.ftn.bseppki.repository.UserRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

@Service
public class KeystorePasswordService {
    private static final int GCM_IV_LENGTH = 12;
    private static final int GCM_TAG_LENGTH_BITS = 128;
    private static final int KEYSTORE_PASSWORD_LENGTH = 32;
    private static final String PASSWORD_CHARSET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

    private final UserRepository userRepository;

    @Value("${keystore.master-key}")
    private String masterKey;

    public KeystorePasswordService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    public String generateRandomPassword() {
        SecureRandom secureRandom = new SecureRandom();
        StringBuilder password = new StringBuilder(KEYSTORE_PASSWORD_LENGTH);
        for (int i = 0; i < KEYSTORE_PASSWORD_LENGTH; i++) {
            int index = secureRandom.nextInt(PASSWORD_CHARSET.length());
            password.append(PASSWORD_CHARSET.charAt(index));
        }
        return password.toString();
    }

    public String ensureUserKeystoreKey(User user) {
        if (user.getEncryptedKeystoreKey() != null && !user.getEncryptedKeystoreKey().isBlank()) {
            return decryptApplicationProtectedValue(user.getEncryptedKeystoreKey());
        }

        String userKey = generateRandomPassword();
        try {
            user.setEncryptedKeystoreKey(encryptApplicationProtectedValue(userKey));
            userRepository.save(user);
            return userKey;
        } catch (Exception e) {
            throw new RuntimeException("Greška pri inicijalizaciji korisničkog ključa za keystore", e);
        }
    }

    public String encryptPasswordForOwner(String password, User owner) throws Exception {
        String ownerKey = ensureUserKeystoreKey(owner);
        return encryptWithKey(password, ownerKey);
    }

    public String decryptPasswordForOwner(String encryptedBase64, User owner) throws Exception {
        if (owner == null) {
            throw new IllegalArgumentException("Vlasnik keystore-a mora postojati");
        }

        String ownerKey = ensureUserKeystoreKey(owner);
        return decryptWithKey(encryptedBase64, ownerKey);
    }

    public String encryptApplicationProtectedValue(String value) throws Exception {
        return encryptWithKey(value, getApplicationKeyMaterial());
    }

    public String decryptApplicationProtectedValue(String encryptedBase64) {
        try {
            return decryptWithKey(encryptedBase64, getApplicationKeyMaterial());
        } catch (Exception e) {
            throw new RuntimeException("Greška pri dešifrovanju aplikaciono zaštićene vrednosti", e);
        }
    }

    private String encryptWithKey(String value, String keyMaterial) throws Exception {
        validateMasterKey();
        byte[] keyBytes = normalizeKey(keyMaterial);
        SecretKeySpec key = new SecretKeySpec(keyBytes, "AES");
        byte[] iv = new byte[GCM_IV_LENGTH];
        new SecureRandom().nextBytes(iv);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv);
        cipher.init(Cipher.ENCRYPT_MODE, key, gcmSpec);
        byte[] encrypted = cipher.doFinal(value.getBytes(StandardCharsets.UTF_8));

        byte[] combined = new byte[iv.length + encrypted.length];
        System.arraycopy(iv, 0, combined, 0, iv.length);
        System.arraycopy(encrypted, 0, combined, iv.length, encrypted.length);

        return Base64.getEncoder().encodeToString(combined);
    }

    private String decryptWithKey(String encryptedBase64, String keyMaterial) throws Exception {
        byte[] keyBytes = normalizeKey(keyMaterial);
        SecretKeySpec key = new SecretKeySpec(keyBytes, "AES");

        byte[] combined = Base64.getDecoder().decode(encryptedBase64);
        byte[] iv = new byte[GCM_IV_LENGTH];
        byte[] encrypted = new byte[combined.length - GCM_IV_LENGTH];
        System.arraycopy(combined, 0, iv, 0, GCM_IV_LENGTH);
        System.arraycopy(combined, GCM_IV_LENGTH, encrypted, 0, encrypted.length);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
        return new String(cipher.doFinal(encrypted), StandardCharsets.UTF_8);
    }

    private byte[] normalizeKey(String keyMaterial) {
        return keyMaterial.substring(0, 32).getBytes(StandardCharsets.UTF_8);
    }

    private String getApplicationKeyMaterial() {
        validateMasterKey();
        return masterKey;
    }

    public void validateMasterKey() {
        if (masterKey == null || masterKey.length() < 32) {
            throw new IllegalStateException("keystore.master-key mora imati najmanje 32 karaktera");
        }
    }
}
