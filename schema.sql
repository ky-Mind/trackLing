-- LokasiBareng — skema D1 (multi-user + admin).
-- Fresh install: jalankan file ini. Untuk DB lama yang sudah berisi data,
-- pakai migrate.sql (idempoten) supaya data lama tidak hilang.

-- Link check-in milik tiap user (owner_email).
CREATE TABLE IF NOT EXISTS requests (
  id TEXT PRIMARY KEY,
  owner_email TEXT,
  label TEXT,
  reason TEXT,
  note TEXT,
  color TEXT,
  mode TEXT,
  created_at INTEGER,
  expires_at INTEGER,
  active INTEGER DEFAULT 1,
  revoked INTEGER DEFAULT 0,
  completed INTEGER DEFAULT 0,
  sharing INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_req_owner ON requests(owner_email, created_at);

-- Titik lokasi dari penerima.
CREATE TABLE IF NOT EXISTS locations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  req_id TEXT,
  lat REAL,
  lng REAL,
  accuracy REAL,
  at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_loc_req ON locations(req_id, at);

-- Pengguna yang login lewat Google.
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

-- Catatan aktivitas: login, buat link, buka/klik link penerima, berbagi lokasi, dll.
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

-- Setelan yang dikontrol admin (mis. signups_open = "1"/"0").
CREATE TABLE IF NOT EXISTS settings (
  k TEXT PRIMARY KEY,
  v TEXT
);

-- Rate-limit login (anti brute force pada /auth/google per IP).
CREATE TABLE IF NOT EXISTS login_fails (
  ip TEXT PRIMARY KEY,
  count INTEGER,
  first_at INTEGER
);
