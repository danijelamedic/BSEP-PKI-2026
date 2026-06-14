package com.ftn.bseppki.controller;

import com.ftn.bseppki.dto.*;
import com.ftn.bseppki.service.PasswordManagerService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/password-manager")
public class PasswordManagerController {

    private final PasswordManagerService passwordManagerService;

    public PasswordManagerController(PasswordManagerService passwordManagerService) {
        this.passwordManagerService = passwordManagerService;
    }

    @PostMapping("/entries")
    public ResponseEntity<CreatePasswordEntryResponseDTO> createPasswordEntry(
            Authentication authentication,
            @Valid @RequestBody CreatePasswordEntryRequestDTO request) {

        String email = authentication.getName();

        CreatePasswordEntryResponseDTO response =
                passwordManagerService.createPasswordEntry(email, request);

        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    @GetMapping("/entries")
    public ResponseEntity<List<PasswordEntryResponseDTO>> getMyEntries(Authentication authentication) {
        String email = authentication.getName();

        List<PasswordEntryResponseDTO> response =
                passwordManagerService.getEntriesByOwner(email);

        return ResponseEntity.ok(response);
    }

    @GetMapping("/entries/{entryId}")
    public ResponseEntity<PasswordEntryResponseDTO> getEntryById(
            Authentication authentication,
            @PathVariable Long entryId) {

        String email = authentication.getName();

        PasswordEntryResponseDTO response =
                passwordManagerService.getEntryById(entryId, email);

        return ResponseEntity.ok(response);
    }

    @PostMapping("/entries/{entryId}/share")
    public ResponseEntity<Void> sharePassword(
            Authentication authentication,
            @PathVariable Long entryId,
            @Valid @RequestBody SharePasswordRequestDTO request) {

        String email = authentication.getName();
        passwordManagerService.sharePassword(entryId, email, request);
        return ResponseEntity.ok().build();
    }

    @GetMapping("/entries/{entryId}/shares")
    public ResponseEntity<List<PasswordShareResponseDTO>> getSharesByEntryId(
            Authentication authentication,
            @PathVariable Long entryId) {

        String email = authentication.getName();
        List<PasswordShareResponseDTO> response =
                passwordManagerService.getSharesByEntryId(entryId, email);

        return ResponseEntity.ok(response);
    }

    @GetMapping("/shared-entries")
    public ResponseEntity<List<PasswordEntryResponseDTO>> getSharedEntriesByUserId(Authentication authentication) {
        String email = authentication.getName();

        List<PasswordEntryResponseDTO> response =
                passwordManagerService.getSharedEntriesByUserId(email);

        return ResponseEntity.ok(response);
    }

    @DeleteMapping("/entries/{entryId}/share/{userId}")
    public ResponseEntity<Void> deleteShare(
            Authentication authentication,
            @PathVariable Long entryId,
            @PathVariable Long userId) {

        String email = authentication.getName();
        passwordManagerService.deleteShare(entryId, userId, email);
        return ResponseEntity.noContent().build();
    }
}