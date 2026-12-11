-- LokasiBareng — migrasi DB lama (single-user) -> multi-user + admin.
-- Idempoten: aman dijalankan berkali-kali. (Kolom owner_email ditambah lewat
-- perintah terpisah di README/deploy karena SQLite tak punya ADD COLUMN IF NOT EXISTS.)

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT UNIQUE,
  name TEXT,
  picture TEXT,
  created_at INTEGER,
  last_login_at INTEGER,
  login_count INTEGER DEFAULT 0,
  blocked INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at INTEGER,
  type TEXT,
  email TEXT,
  req_id TEXT,
  ip TEXT,
  ua TEXT,
  detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_at ON events(at);
CREATE INDEX IF NOT EXISTS idx_events_email ON events(email, at);
CREATE INDEX IF NOT EXISTS idx_events_req ON events(req_id, at);

CREATE TABLE IF NOT EXISTS settings (
  k TEXT PRIMARY KEY,
  v TEXT
);

CREATE TABLE IF NOT EXISTS login_fails (
  ip TEXT PRIMARY KEY,
  count INTEGER,
  first_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_req_owner ON requests(owner_email, created_at);

-- Pendaftaran terbuka secara default (admin bisa menutupnya dari panel).
INSERT INTO settings(k, v) VALUES ('signups_open', '1')
  ON CONFLICT(k) DO NOTHING;
