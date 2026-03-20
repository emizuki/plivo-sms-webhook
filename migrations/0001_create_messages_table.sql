CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY,
    from_number TEXT NOT NULL,
    to_number TEXT NOT NULL,
    text TEXT NOT NULL,
    received_at TEXT NOT NULL
);
