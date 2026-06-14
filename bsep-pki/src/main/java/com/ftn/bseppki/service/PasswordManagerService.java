package com.ftn.bseppki.service;

import com.ftn.bseppki.dto.*;
import com.ftn.bseppki.model.PasswordEntry;
import com.ftn.bseppki.model.PasswordShare;
import com.ftn.bseppki.model.User;
import com.ftn.bseppki.repository.PasswordEntryRepository;
import com.ftn.bseppki.repository.PasswordShareRepository;
import com.ftn.bseppki.repository.UserRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;
import lombok.extern.slf4j.Slf4j;

@Slf4j
@Service
public class PasswordManagerService {

    private final UserRepository userRepository;
    private final PasswordEntryRepository passwordEntryRepository;
    private final PasswordShareRepository passwordShareRepository;
    private final AuditLogService auditLogService;

    public PasswordManagerService(UserRepository userRepository,
                                  PasswordEntryRepository passwordEntryRepository,
                                  PasswordShareRepository passwordShareRepository,
                                  AuditLogService auditLogService) {
        this.userRepository = userRepository;
        this.passwordEntryRepository = passwordEntryRepository;
        this.passwordShareRepository = passwordShareRepository;
        this.auditLogService = auditLogService;
    }

    @Transactional
    public CreatePasswordEntryResponseDTO createPasswordEntry(String email, CreatePasswordEntryRequestDTO request){
        if (request.getEncryptedPassword() == null || request.getEncryptedPassword().isBlank()) {
            throw new RuntimeException("Encrypted password is required");
        }

        log.info("Creating password entry for user={}", email);

        User owner = userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("User not found with email: " + email));

        validateEncryptionAlgorithm(request.getEncryptionAlgorithm());
        log.info("Encryption algorithm validated for create: {}", request.getEncryptionAlgorithm());

        PasswordEntry entry = new PasswordEntry();
        entry.setSiteName(request.getSiteName());
        entry.setSiteUrl(request.getSiteUrl());
        entry.setUsername(request.getUsername());
        entry.setNotes(request.getNotes());
        entry.setOwner(owner);
        entry.setCreatedBy(owner);

        PasswordEntry savedEntry = passwordEntryRepository.save(entry);
        log.info("Password entry created successfully, entryId={}, ownerId={}", savedEntry.getId(), owner.getId());

        PasswordShare ownerShare = new PasswordShare();
        ownerShare.setPasswordEntry(savedEntry);
        ownerShare.setUser(owner);
        ownerShare.setEncryptedPassword(request.getEncryptedPassword());
        ownerShare.setEncryptionAlgorithm(request.getEncryptionAlgorithm());
        ownerShare.setCreatedBy(owner);

        PasswordShare savedShare = passwordShareRepository.save(ownerShare);
        log.info("Password entry created successfully, entryId={}, ownerId={}", savedEntry.getId(), owner.getId());

        PasswordShareResponseDTO shareResponse = mapToPasswordShareResponse(savedShare);

        CreatePasswordEntryResponseDTO response = new CreatePasswordEntryResponseDTO();
        response.setId(savedEntry.getId());
        response.setSiteName(savedEntry.getSiteName());
        response.setSiteUrl(savedEntry.getSiteUrl());
        response.setUsername(savedEntry.getUsername());
        response.setNotes(savedEntry.getNotes());
        response.setOwnerId(savedEntry.getOwner().getId());
        response.setCreatedAt(savedEntry.getCreatedAt());
        response.setUpdatedAt(savedEntry.getUpdatedAt());
        response.setShares(List.of(shareResponse));

        auditLogService.log(
                "CREATE_PASSWORD_ENTRY",
                email,
                "SUCCESS",
                "Entry ID=" + savedEntry.getId()
                        + ", site=" + savedEntry.getSiteName()
        );

        return response;
    }

    private PasswordShareResponseDTO mapToPasswordShareResponse(PasswordShare share) {
        PasswordShareResponseDTO dto = new PasswordShareResponseDTO();
        dto.setId(share.getId());
        dto.setUserId(share.getUser().getId());
        dto.setEncryptedPassword(share.getEncryptedPassword());
        dto.setEncryptionAlgorithm(share.getEncryptionAlgorithm());
        return dto;
    }

    @Transactional(readOnly = true)
    public List<PasswordEntryResponseDTO> getEntriesByOwner(String email) {
        User owner = userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("User not found with email: " + email));

        log.info("Fetching all entries for ownerId={}", owner.getId());

        List<PasswordEntry> entries = passwordEntryRepository.findByOwnerId(owner.getId());

        log.info("Fetched {} entries for ownerId={}", entries.size(), owner.getId());

        return entries.stream()
                .map(this::mapToPasswordEntryResponse)
                .toList();
    }

    private PasswordEntryResponseDTO mapToPasswordEntryResponse(PasswordEntry entry) {
        PasswordEntryResponseDTO dto = new PasswordEntryResponseDTO();
        dto.setId(entry.getId());
        dto.setSiteName(entry.getSiteName());
        dto.setSiteUrl(entry.getSiteUrl());
        dto.setUsername(entry.getUsername());
        dto.setNotes(entry.getNotes());
        dto.setOwnerId(entry.getOwner().getId());
        dto.setCreatedAt(entry.getCreatedAt());
        dto.setUpdatedAt(entry.getUpdatedAt());

        List<PasswordShareResponseDTO> shareDtos = entry.getShares().stream()
                .map(this::mapToPasswordShareResponse)
                .toList();

        dto.setShares(shareDtos);
        return dto;
    }

    @Transactional(readOnly = true)
    public PasswordEntryResponseDTO getEntryById(Long entryId, String email) {
        log.info("Fetching password entry by entryId={} for user={}", entryId, email);

        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("User not found with email: " + email));

        PasswordEntry entry = passwordEntryRepository.findById(entryId)
                .orElseThrow(() -> new RuntimeException("Password entry not found with id: " + entryId));

        boolean hasAccess = entry.getShares().stream()
                .anyMatch(share -> share.getUser().getId().equals(user.getId()));

        if (!hasAccess) {
            auditLogService.log(
                    "VIEW_PASSWORD_ENTRY",
                    email,
                    "FAILURE",
                    "Unauthorized access attempt, entryId=" + entryId
            );

            log.warn("Unauthorized access attempt to password entryId={} by userId={}", entryId, user.getId());
            throw new RuntimeException("You do not have access to this password entry");
        }

        log.info("Password entry found, entryId={}, userId={}", entryId, user.getId());
        return mapToPasswordEntryResponse(entry);
    }

    @Transactional
    public void sharePassword(Long entryId, String ownerEmail, SharePasswordRequestDTO request) {

        log.info("Sharing password entryId={} with userId={}", entryId, request.getUserId());

        validateEncryptionAlgorithm(request.getEncryptionAlgorithm());

        User owner = userRepository.findByEmail(ownerEmail)
                .orElseThrow(() -> new RuntimeException("User not found with email: " + ownerEmail));

        PasswordEntry entry = passwordEntryRepository.findById(entryId)
                .orElseThrow(() -> new RuntimeException("Entry not found"));

        if (!entry.getOwner().getId().equals(owner.getId())) {
            auditLogService.log(
                    "SHARE_PASSWORD",
                    ownerEmail,
                    "FAILURE",
                    "Unauthorized share attempt, entryId=" + entryId
            );

            log.warn("Unauthorized share attempt. entryId={}, userId={}", entryId, owner.getId());
            throw new RuntimeException("Only the owner can share this password");
        }

        User targetUser = userRepository.findById(request.getUserId())
                .orElseThrow(() -> new RuntimeException("User not found"));

        if (targetUser.getId().equals(owner.getId())) {
            throw new RuntimeException("Password is already available to owner");
        }

        Optional<PasswordShare> existing = passwordShareRepository
                .findByPasswordEntryIdAndUserId(entryId, request.getUserId());

        if (existing.isPresent()) {
            throw new RuntimeException("User already has access to this password");
        }

        PasswordShare share = new PasswordShare();
        share.setPasswordEntry(entry);
        share.setUser(targetUser);
        share.setEncryptedPassword(request.getEncryptedPassword());
        share.setEncryptionAlgorithm(request.getEncryptionAlgorithm());
        share.setCreatedBy(owner);

        passwordShareRepository.save(share);

        auditLogService.log(
                "SHARE_PASSWORD",
                ownerEmail,
                "SUCCESS",
                "Entry ID=" + entryId
                        + ", sharedWithUserId=" + request.getUserId()
        );

        log.info("Password shared successfully, entryId={}, ownerId={}, sharedWithUserId={}",
                entryId, owner.getId(), request.getUserId());
    }

    @Transactional(readOnly = true)
    public List<PasswordShareResponseDTO> getSharesByEntryId(Long entryId, String email) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("User not found with email: " + email));

        PasswordEntry entry = passwordEntryRepository.findById(entryId)
                .orElseThrow(() -> new RuntimeException("Entry not found"));

        if (!entry.getOwner().getId().equals(user.getId())) {
            throw new RuntimeException("Only the owner can view password shares");
        }

        List<PasswordShare> shares = passwordShareRepository.findByPasswordEntryId(entryId);

        return shares.stream()
                .map(this::mapToPasswordShareResponse)
                .toList();
    }
    @Transactional(readOnly = true)
    public List<PasswordEntryResponseDTO> getSharedEntriesByUserId(String email) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("User not found with email: " + email));

        log.info("Fetching shared entries for userId={}", user.getId());

        List<PasswordShare> shares = passwordShareRepository.findByUserId(user.getId());

        log.info("Fetched {} shared entries for userId={}", shares.size(), user.getId());

        return shares.stream()
                .map(PasswordShare::getPasswordEntry)
                .map(this::mapToPasswordEntryResponse)
                .toList();
    }

    @Transactional
    public void deleteShare(Long entryId, Long userId, String ownerEmail) {
        User owner = userRepository.findByEmail(ownerEmail)
                .orElseThrow(() -> new RuntimeException("User not found with email: " + ownerEmail));

        PasswordEntry entry = passwordEntryRepository.findById(entryId)
                .orElseThrow(() -> new RuntimeException("Entry not found"));

        if (!entry.getOwner().getId().equals(owner.getId())) {
            auditLogService.log(
                    "DELETE_PASSWORD_SHARE",
                    ownerEmail,
                    "FAILURE",
                    "Unauthorized delete share attempt, entryId=" + entryId
            );

            throw new RuntimeException("Only the owner can remove password shares");
        }

        if (entry.getOwner().getId().equals(userId)) {
            throw new RuntimeException("Owner share cannot be deleted");
        }

        PasswordShare share = passwordShareRepository.findByPasswordEntryIdAndUserId(entryId, userId)
                .orElseThrow(() -> new RuntimeException(
                        "Share not found for entry id: " + entryId + " and user id: " + userId
                ));

        passwordShareRepository.delete(share);

        auditLogService.log(
                "DELETE_PASSWORD_SHARE",
                ownerEmail,
                "SUCCESS",
                "Entry ID=" + entryId
                        + ", removedUserId=" + userId
        );

        log.info("Share deleted successfully for entryId={} and userId={}", entryId, userId);
    }

    private void validateEncryptionAlgorithm(String algorithm) {
        log.debug("Validating encryption algorithm={}", algorithm);
        if (algorithm == null) {
            throw new RuntimeException("Encryption algorithm is required");
        }

        if (!algorithm.equalsIgnoreCase("RSA") && !algorithm.equalsIgnoreCase("AES") && !algorithm.equalsIgnoreCase("RSA-OAEP")) {
            log.warn("Unsupported encryption algorithm received: {}", algorithm);
            throw new RuntimeException("Unsupported encryption algorithm: " + algorithm);
        }
    }
}