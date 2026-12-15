-- SnapKit activation server - D1 schema. Developed by Anis Ansari (anis.ansari1991@gmail.com).
-- npx wrangler d1 execute snapkit-activation --remote --file=schema.sql
CREATE TABLE IF NOT EXISTS keys (serial INTEGER PRIMARY KEY, data TEXT NOT NULL, updated INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, t INTEGER NOT NULL, serial INTEGER NOT NULL DEFAULT 0, kind TEXT NOT NULL, info TEXT);
CREATE INDEX IF NOT EXISTS events_serial ON events (serial, id);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
