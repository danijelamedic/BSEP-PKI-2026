package com.ftn.bseppki.repository;

import com.ftn.bseppki.model.CertificateSigningRequest;
import com.ftn.bseppki.model.User;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface CertificateSigningRequestRepository extends JpaRepository<CertificateSigningRequest, Long> {
    List<CertificateSigningRequest> findByRequestedBy(User requestedBy);
}