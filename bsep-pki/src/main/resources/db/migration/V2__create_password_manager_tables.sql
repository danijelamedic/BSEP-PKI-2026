CREATE TABLE password_entries (
                                  id BIGSERIAL PRIMARY KEY,
                                  site_name VARCHAR(255) NOT NULL,
                                  site_url VARCHAR(500),
                                  username VARCHAR(255) NOT NULL,
                                  notes TEXT,
                                  owner_id BIGINT NOT NULL,
                                  created_at TIMESTAMP NOT NULL,
                                  updated_at TIMESTAMP,
                                  created_by BIGINT NOT NULL,
                                  updated_by BIGINT,

                                  CONSTRAINT fk_password_entries_owner
                                      FOREIGN KEY (owner_id) REFERENCES users(id),

                                  CONSTRAINT fk_password_entries_created_by
                                      FOREIGN KEY (created_by) REFERENCES users(id),

                                  CONSTRAINT fk_password_entries_updated_by
                                      FOREIGN KEY (updated_by) REFERENCES users(id)
);

CREATE TABLE password_shares (
                                 id BIGSERIAL PRIMARY KEY,
                                 password_entry_id BIGINT NOT NULL,
                                 user_id BIGINT NOT NULL,
                                 encrypted_password TEXT NOT NULL,
                                 encryption_algorithm VARCHAR(100),
                                 created_at TIMESTAMP NOT NULL,
                                 updated_at TIMESTAMP,
                                 created_by BIGINT NOT NULL,
                                 updated_by BIGINT,

                                 CONSTRAINT fk_password_shares_entry
                                     FOREIGN KEY (password_entry_id) REFERENCES password_entries(id) ON DELETE CASCADE,

                                 CONSTRAINT fk_password_shares_user
                                     FOREIGN KEY (user_id) REFERENCES users(id),

                                 CONSTRAINT fk_password_shares_created_by
                                     FOREIGN KEY (created_by) REFERENCES users(id),

                                 CONSTRAINT fk_password_shares_updated_by
                                     FOREIGN KEY (updated_by) REFERENCES users(id),

                                 CONSTRAINT uk_password_shares_entry_user
                                     UNIQUE (password_entry_id, user_id)
);