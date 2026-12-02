CREATE TABLE IF NOT EXISTS auth_pre_authentication_admission (
    id TINYINT PRIMARY KEY CHECK (id = 1),
    lock_version BIGINT UNSIGNED NOT NULL DEFAULT 0,
    window_ends_at BIGINT NOT NULL DEFAULT 0,
    request_count INT UNSIGNED NOT NULL DEFAULT 0
) ENGINE=InnoDB;

INSERT INTO auth_pre_authentication_admission (id) VALUES (1)
ON DUPLICATE KEY UPDATE id = 1;
