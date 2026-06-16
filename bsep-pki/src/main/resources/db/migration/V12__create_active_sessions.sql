CREATE TABLE active_sessions (
                                 id            BIGSERIAL PRIMARY KEY,
                                 jti           VARCHAR(36)  NOT NULL UNIQUE,
                                 user_id       BIGINT       NOT NULL REFERENCES users(id),
                                 ip_address    VARCHAR(64),
                                 user_agent    TEXT,
                                 device_info   VARCHAR(255),
                                 last_activity TIMESTAMP    NOT NULL,
                                 created_at    TIMESTAMP    NOT NULL,
                                 expires_at    TIMESTAMP    NOT NULL,
                                 revoked       BOOLEAN      NOT NULL DEFAULT FALSE
);