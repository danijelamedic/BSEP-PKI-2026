ALTER TABLE certificate_signing_requests
    ADD COLUMN validity_days INTEGER NOT NULL DEFAULT 365;