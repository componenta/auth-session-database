CREATE TABLE IF NOT EXISTS auth_pre_authentication_admission (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    lock_version INTEGER NOT NULL DEFAULT 0,
    window_ends_at INTEGER NOT NULL DEFAULT 0,
    request_count INTEGER NOT NULL DEFAULT 0 CHECK (request_count >= 0)
);

INSERT INTO auth_pre_authentication_admission (id) VALUES (1)
ON CONFLICT (id) DO NOTHING;
