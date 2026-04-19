package com.ftn.bseppki.controller;

import com.ftn.bseppki.dto.*;
import com.ftn.bseppki.service.PasswordManagerService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import jakarta.validation.Valid;
import java.util.List;

@RestController
@RequestMapping("/api/password-manager")
public class PasswordManagerController {

    private final PasswordManagerService passwordManagerService;

    public PasswordManagerController(PasswordManagerService passwordManagerService) {
        this.passwordManagerService = passwordManagerService;
    }

    @PostMapping("/users/{ownerId}/entries")
    public ResponseEntity<CreatePasswordEntryResponseDTO> createPasswordEntry(
            @PathVariable Long ownerId,
            @Valid @RequestBody CreatePasswordEntryRequestDTO request) {

        CreatePasswordEntryResponseDTO response =
                passwordManagerService.createPasswordEntry(ownerId, request);

        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    @GetMapping("/users/{ownerId}/entries")
    public ResponseEntity<List<PasswordEntryResponseDTO>> getEntriesByOwner(@PathVariable Long ownerId) {
        List<PasswordEntryResponseDTO> response = passwordManagerService.getEntriesByOwner(ownerId);
        return ResponseEntity.ok(response);
    }

    @GetMapping("/entries/{entryId}")
    public ResponseEntity<PasswordEntryResponseDTO> getEntryById(@PathVariable Long entryId) {
        PasswordEntryResponseDTO response = passwordManagerService.getEntryById(entryId);
        return ResponseEntity.ok(response);
    }

    @PostMapping("/entries/{entryId}/share")
    public ResponseEntity<Void> sharePassword(
            @PathVariable Long entryId,
            @Valid @RequestBody SharePasswordRequestDTO request) {

        passwordManagerService.sharePassword(entryId, request);
        return ResponseEntity.ok().build();
    }

    @GetMapping("/entries/{entryId}/shares")
    public ResponseEntity<List<PasswordShareResponseDTO>> getSharesByEntryId(@PathVariable Long entryId) {
        List<PasswordShareResponseDTO> response = passwordManagerService.getSharesByEntryId(entryId);
        return ResponseEntity.ok(response);
    }

    @GetMapping("/users/{userId}/shared-entries")
    public ResponseEntity<List<PasswordEntryResponseDTO>> getSharedEntriesByUserId(@PathVariable Long userId) {
        List<PasswordEntryResponseDTO> response = passwordManagerService.getSharedEntriesByUserId(userId);
        return ResponseEntity.ok(response);
    }

    @DeleteMapping("/entries/{entryId}/share/{userId}")
    public ResponseEntity<Void> deleteShare(
            @PathVariable Long entryId,
            @PathVariable Long userId) {

        passwordManagerService.deleteShare(entryId, userId);
        return ResponseEntity.noContent().build();
    }
}