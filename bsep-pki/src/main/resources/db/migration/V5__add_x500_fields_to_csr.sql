ALTER TABLE certificate_signing_requests
    ADD COLUMN organizational_unit VARCHAR(255);

ALTER TABLE certificate_signing_requests
    ADD COLUMN country VARCHAR(100);

ALTER TABLE certificate_signing_requests
    ADD COLUMN locality VARCHAR(255);

ALTER TABLE certificate_signing_requests
    ADD COLUMN state VARCHAR(255);

ALTER TABLE certificate_signing_requests
    ADD COLUMN email VARCHAR(255);