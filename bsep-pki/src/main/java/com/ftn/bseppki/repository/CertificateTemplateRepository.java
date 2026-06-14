package com.ftn.bseppki.repository;

import com.ftn.bseppki.model.CertificateTemplate;
import com.ftn.bseppki.model.User;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface CertificateTemplateRepository extends JpaRepository<CertificateTemplate, Long> {

    List<CertificateTemplate> findByOwner(User owner);
}