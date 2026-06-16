ALTER TABLE certificates
    ADD COLUMN revocation_reason VARCHAR(50),
    ADD COLUMN revoked_at TIMESTAMP;