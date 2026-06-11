package com.ftn.bseppki.model;

import jakarta.persistence.*;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

@Data
@Entity
@Table(name = "certificate_templates")
public class CertificateTemplate {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private String name;

    @Column(nullable = false)
    private String issuerSerialNumber;

    @Column(nullable = false)
    private String cnRegex;

    private String sanRegex;

    @Column(nullable = false)
    private Integer maxValidityYears;

    @ElementCollection
    private List<String> keyUsages = new ArrayList<>();

    @ElementCollection
    private List<String> extendedKeyUsages = new ArrayList<>();

    @ManyToOne
    @JoinColumn(name = "owner_id")
    private User owner;

    private LocalDateTime createdAt = LocalDateTime.now();
}