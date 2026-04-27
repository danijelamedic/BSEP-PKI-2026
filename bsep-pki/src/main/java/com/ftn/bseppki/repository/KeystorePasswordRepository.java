package com.ftn.bseppki.repository;

import com.ftn.bseppki.model.KeystorePassword;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface KeystorePasswordRepository extends JpaRepository<KeystorePassword, Long> {
    Optional<KeystorePassword> findByKeystoreAlias(String keystoreAlias);
}
