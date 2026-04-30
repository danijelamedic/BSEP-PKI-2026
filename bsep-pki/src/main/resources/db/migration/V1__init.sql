CREATE TYPE user_role AS ENUM ('ADMIN', 'CA_USER', 'USER');

CREATE TABLE users (
                       id BIGSERIAL PRIMARY KEY,
                       email VARCHAR(255) NOT NULL UNIQUE,
                       password VARCHAR(255) NOT NULL,
                       first_name VARCHAR(100) NOT NULL,
                       last_name VARCHAR(100) NOT NULL,
                       organization VARCHAR(255),
                       role user_role NOT NULL DEFAULT 'USER',
                       is_active BOOLEAN NOT NULL DEFAULT FALSE,
                       must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
                       reset_password_token VARCHAR(255),
                       reset_password_token_expires_at TIMESTAMP,
                       created_at TIMESTAMP NOT NULL DEFAULT NOW(),
                       updated_at TIMESTAMP
);

CREATE TABLE activation_tokens (
                                   id BIGSERIAL PRIMARY KEY,
                                   token VARCHAR(255) NOT NULL UNIQUE,
                                   user_id BIGINT NOT NULL REFERENCES users(id),
                                   expires_at TIMESTAMP NOT NULL,
                                   used BOOLEAN NOT NULL DEFAULT FALSE,
                                   created_at TIMESTAMP NOT NULL DEFAULT NOW()
);

INSERT INTO users (email, password, first_name, last_name, organization, role, is_active)
VALUES (
           'admin@bsep.com',
           '$2a$10$lYFUpNcRpPcw/5BsOmJbaeOq5fqKMAlT/uupPVXiV4iSsazXg4.Sm',
           'Admin',
           'Admin',
           'FTN',
           'ADMIN',
           TRUE
       );
