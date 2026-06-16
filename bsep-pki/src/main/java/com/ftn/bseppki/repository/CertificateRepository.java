package com.ftn.bseppki.repository;

import com.ftn.bseppki.model.Certificate;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;
import java.util.Optional;
import com.ftn.bseppki.model.User;

public interface CertificateRepository extends JpaRepository<Certificate, Long> {
    Optional<Certificate> findBySerialNumber(String serialNumber);
    List<Certificate> findByIssuerSerialNumber(String issuerSerialNumber);
    List<Certificate> findByOwnerId(Long ownerId);
    List<Certificate> findByOwner(User owner);
    List<Certificate> findByOwnerIdAndCertTypeAndIsRevokedFalse(Long ownerId, String certType);
}