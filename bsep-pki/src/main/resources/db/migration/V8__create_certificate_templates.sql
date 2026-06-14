CREATE TABLE certificate_templates (
                                       id BIGSERIAL PRIMARY KEY,
                                       name VARCHAR(255) NOT NULL,
                                       issuer_serial_number VARCHAR(255) NOT NULL,
                                       cn_regex VARCHAR(255) NOT NULL,
                                       san_regex VARCHAR(255),
                                       max_validity_years INTEGER NOT NULL,
                                       owner_id BIGINT,
                                       created_at TIMESTAMP,

                                       CONSTRAINT fk_certificate_templates_owner
                                           FOREIGN KEY (owner_id)
                                               REFERENCES users(id)
);

CREATE TABLE certificate_template_key_usages (
                                                 certificate_template_id BIGINT NOT NULL,
                                                 key_usages VARCHAR(255),

                                                 CONSTRAINT fk_template_key_usages_template
                                                     FOREIGN KEY (certificate_template_id)
                                                         REFERENCES certificate_templates(id)
                                                         ON DELETE CASCADE
);

CREATE TABLE certificate_template_extended_key_usages (
                                                          certificate_template_id BIGINT NOT NULL,
                                                          extended_key_usages VARCHAR(255),

                                                          CONSTRAINT fk_template_extended_key_usages_template
                                                              FOREIGN KEY (certificate_template_id)
                                                                  REFERENCES certificate_templates(id)
                                                                  ON DELETE CASCADE
);