-- ============================================================
--  Honeypot Cowrie – Schéma SQLite
-- ============================================================

-- Chaque tentative de connexion SSH/Telnet
CREATE TABLE IF NOT EXISTS sessions (
    id            TEXT PRIMARY KEY,   -- session ID Cowrie (ex: "abc123")
    ip            TEXT NOT NULL,
    port          INTEGER,
    protocol      TEXT,               -- "ssh" ou "telnet"
    start_time    TEXT,               -- ISO 8601
    end_time      TEXT,
    duration_sec  REAL DEFAULT 0,
    success       INTEGER DEFAULT 0,  -- 1 si login "réussi" (accepté par le leurre)
    score         INTEGER DEFAULT 0,  -- score de dangerosité calculé
    badge         TEXT                -- badge attribué
);

-- Tentatives de login (username + password)
CREATE TABLE IF NOT EXISTS login_attempts (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT REFERENCES sessions(id),
    username   TEXT,
    password   TEXT,
    success    INTEGER DEFAULT 0,
    timestamp  TEXT
);

-- Commandes exécutées dans le shell Cowrie
CREATE TABLE IF NOT EXISTS commands (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT REFERENCES sessions(id),
    command    TEXT,
    timestamp  TEXT,
    dangerous  INTEGER DEFAULT 0  -- 1 si commande sensible
);

-- Fichiers téléchargés / uploadés
CREATE TABLE IF NOT EXISTS file_transfers (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT REFERENCES sessions(id),
    filename   TEXT,
    url        TEXT,
    shasum     TEXT,
    direction  TEXT,   -- "download" ou "upload"
    timestamp  TEXT
);
