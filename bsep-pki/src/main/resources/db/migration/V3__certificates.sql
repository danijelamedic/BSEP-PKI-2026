CREATE TABLE certificates (
                              id BIGSERIAL PRIMARY KEY,
                              serial_number VARCHAR(255) NOT NULL UNIQUE,
                              common_name VARCHAR(255) NOT NULL,
                              organization VARCHAR(255),
                              issuer_serial_number VARCHAR(255),
                              cert_type VARCHAR(50) NOT NULL,
                              valid_from TIMESTAMP NOT NULL,
                              valid_to TIMESTAMP NOT NULL,
                              is_revoked BOOLEAN NOT NULL DEFAULT FALSE,
                              owner_id BIGINT REFERENCES users(id),
                              keystore_alias VARCHAR(255),
                              created_at TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE TABLE keystore_passwords (
                                    id BIGSERIAL PRIMARY KEY,
                                    owner_id BIGINT NOT NULL REFERENCES users(id),
                                    keystore_alias VARCHAR(255) NOT NULL UNIQUE,
                                    encrypted_password TEXT NOT NULL,
                                    created_at TIMESTAMP NOT NULL DEFAULT NOW()
);
