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

    public PasswordManagerService(UserRepository userRepository,
                                  PasswordEntryRepository passwordEntryRepository,
                                  PasswordShareRepository passwordShareRepository) {
        this.userRepository = userRepository;
        this.passwordEntryRepository = passwordEntryRepository;
        this.passwordShareRepository = passwordShareRepository;
    }

    @Transactional
    public CreatePasswordEntryResponseDTO createPasswordEntry(Long ownerId, CreatePasswordEntryRequestDTO request) {
        log.info("Creating password entry for ownerId={}", ownerId);

        User owner = userRepository.findById(ownerId)
                .orElseThrow(() -> new RuntimeException("User not found with id: " + ownerId));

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
        log.info("Password entry created successfully, entryId={}, ownerId={}", savedEntry.getId(), ownerId);

        PasswordShare ownerShare = new PasswordShare();
        ownerShare.setPasswordEntry(savedEntry);
        ownerShare.setUser(owner);
        ownerShare.setEncryptedPassword(request.getEncryptedPassword());
        ownerShare.setEncryptionAlgorithm(request.getEncryptionAlgorithm());
        ownerShare.setCreatedBy(owner);

        PasswordShare savedShare = passwordShareRepository.save(ownerShare);
        log.info("Owner share created for entryId={}, userId={}", savedEntry.getId(), ownerId);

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
    public List<PasswordEntryResponseDTO> getEntriesByOwner(Long ownerId) {
        log.info("Fetching all entries for ownerId={}", ownerId);
        List<PasswordEntry> entries = passwordEntryRepository.findByOwnerId(ownerId);
        log.info("Fetched {} entries for ownerId={}", entries.size(), ownerId);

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
    public PasswordEntryResponseDTO getEntryById(Long entryId) {
        log.info("Fetching password entry by entryId={}", entryId);
        PasswordEntry entry = passwordEntryRepository.findById(entryId)
                .orElseThrow(() -> new RuntimeException("Password entry not found with id: " + entryId));

        log.info("Password entry found, entryId={}", entryId);
        return mapToPasswordEntryResponse(entry);
    }

    public void sharePassword(Long entryId, SharePasswordRequestDTO request) {

        log.info("Sharing password entryId={} with userId={}", entryId, request.getUserId());
        validateEncryptionAlgorithm(request.getEncryptionAlgorithm());
        log.info("Encryption algorithm validated for share: {}", request.getEncryptionAlgorithm());

        PasswordEntry entry = passwordEntryRepository.findById(entryId)
                .orElseThrow(() -> new RuntimeException("Entry not found"));

        User user = userRepository.findById(request.getUserId())
                .orElseThrow(() -> new RuntimeException("User not found"));

        // PROVERA: da li već postoji share
        Optional<PasswordShare> existing = passwordShareRepository
                .findByPasswordEntryIdAndUserId(entryId, request.getUserId());

        if (existing.isPresent()) {
            log.warn("Share already exists for entryId={} and userId={}", entryId, request.getUserId());
            throw new RuntimeException("User already has access to this password");
        }

        PasswordShare share = new PasswordShare();
        share.setPasswordEntry(entry);
        share.setUser(user);
        share.setEncryptedPassword(request.getEncryptedPassword());
        share.setEncryptionAlgorithm(request.getEncryptionAlgorithm());
        share.setCreatedBy(entry.getOwner());

        passwordShareRepository.save(share);
        log.info("Password shared successfully, entryId={}, sharedWithUserId={}", entryId, request.getUserId());
    }

    @Transactional(readOnly = true)
    public List<PasswordShareResponseDTO> getSharesByEntryId(Long entryId) {
        log.info("Fetching shares for entryId={}", entryId);
        List<PasswordShare> shares = passwordShareRepository.findByPasswordEntryId(entryId);
        log.info("Fetched {} shares for entryId={}", shares.size(), entryId);

        return shares.stream()
                .map(this::mapToPasswordShareResponse)
                .toList();
    }

    @Transactional(readOnly = true)
    public List<PasswordEntryResponseDTO> getSharedEntriesByUserId(Long userId) {
        log.info("Fetching shared entries for userId={}", userId);
        List<PasswordShare> shares = passwordShareRepository.findByUserId(userId);
        log.info("Fetched {} shared entries for userId={}", shares.size(), userId);

        return shares.stream()
                .map(PasswordShare::getPasswordEntry)
                .map(this::mapToPasswordEntryResponse)
                .toList();
    }

    @Transactional
    public void deleteShare(Long entryId, Long userId) {
        log.info("Deleting share for entryId={} and userId={}", entryId, userId);
        PasswordShare share = passwordShareRepository.findByPasswordEntryIdAndUserId(entryId, userId)
                .orElseThrow(() -> new RuntimeException(
                        "Share not found for entry id: " + entryId + " and user id: " + userId
                ));


        PasswordEntry entry = share.getPasswordEntry();

        if (entry.getOwner().getId().equals(userId)) {
            log.warn("Attempt to delete owner share blocked for entryId={} and userId={}", entryId, userId);
            throw new RuntimeException("Owner share cannot be deleted");
        }

        passwordShareRepository.delete(share);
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