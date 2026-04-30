package com.ftn.bseppki.repository;

import com.ftn.bseppki.model.PasswordShare;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface PasswordShareRepository extends JpaRepository<PasswordShare, Long> {
    List<PasswordShare> findByUserId(Long userId);
    List<PasswordShare> findByPasswordEntryId(Long passwordEntryId);
    Optional<PasswordShare> findByPasswordEntryIdAndUserId(Long passwordEntryId, Long userId);
}