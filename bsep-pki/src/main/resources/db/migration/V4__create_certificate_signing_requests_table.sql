CREATE TABLE certificate_signing_requests (
                                              id BIGSERIAL PRIMARY KEY,

                                              csr_pem TEXT NOT NULL,

                                              requested_by_id BIGINT NOT NULL,
                                              issuer_certificate_id BIGINT NOT NULL,

                                              status VARCHAR(50) NOT NULL,

                                              common_name VARCHAR(255),
                                              organization VARCHAR(255),

                                              created_at TIMESTAMP NOT NULL,
                                              processed_at TIMESTAMP,
                                              rejection_reason TEXT,

                                              CONSTRAINT fk_csr_requested_by
                                                  FOREIGN KEY (requested_by_id)
                                                      REFERENCES users(id),

                                              CONSTRAINT fk_csr_issuer_certificate
                                                  FOREIGN KEY (issuer_certificate_id)
                                                      REFERENCES certificates(id)
);