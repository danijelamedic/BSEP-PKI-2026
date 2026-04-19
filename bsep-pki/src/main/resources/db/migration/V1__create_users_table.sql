CREATE TABLE users (
                       id BIGSERIAL PRIMARY KEY,
                       email VARCHAR(255) NOT NULL,
                       password_hash VARCHAR(255) NOT NULL,
                       first_name VARCHAR(100) NOT NULL,
                       last_name VARCHAR(100) NOT NULL,
                       organization VARCHAR(150) NOT NULL,
                       role VARCHAR(30) NOT NULL,
                       is_active BOOLEAN NOT NULL DEFAULT FALSE,
                       must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
                       activation_token VARCHAR(255),
                       activation_token_expires_at TIMESTAMP,
                       activated_at TIMESTAMP,
                       reset_password_token VARCHAR(255),
                       reset_password_token_expires_at TIMESTAMP,
                       created_at TIMESTAMP NOT NULL,
                       updated_at TIMESTAMP
);

ALTER TABLE users
    ADD CONSTRAINT uk_users_email UNIQUE (email);