import { DatabaseSync } from "node:sqlite";

export function openDatabase(dbFile) {
  const db = new DatabaseSync(dbFile);
  db.exec("PRAGMA journal_mode = WAL;");
  db.exec("PRAGMA synchronous = NORMAL;");
  db.exec(`
    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      token_hash TEXT NOT NULL,
      username TEXT NOT NULL,
      fingerprint TEXT,
      installation_id TEXT,
      device_json TEXT,
      client_ip TEXT,
      created_at INTEGER NOT NULL,
      ended_at INTEGER,
      last_event_at INTEGER
    );

    CREATE TABLE IF NOT EXISTS events (
      id TEXT PRIMARY KEY,
      session_id TEXT NOT NULL,
      local_session_id TEXT,
      at INTEGER NOT NULL,
      type TEXT NOT NULL,
      name TEXT,
      level TEXT NOT NULL,
      detail TEXT,
      url TEXT,
      tab_id INTEGER,
      received_at INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_events_session_id ON events(session_id, at);
    CREATE INDEX IF NOT EXISTS idx_sessions_username ON sessions(username);
    CREATE INDEX IF NOT EXISTS idx_sessions_installation ON sessions(installation_id);

    CREATE TABLE IF NOT EXISTS screenshots (
      session_id TEXT NOT NULL,
      seq INTEGER NOT NULL,
      event_id TEXT,
      burst_index INTEGER,
      captured_at INTEGER,
      url TEXT,
      file TEXT NOT NULL,
      bytes INTEGER NOT NULL,
      received_at INTEGER NOT NULL,
      UNIQUE(session_id, seq)
    );

    CREATE INDEX IF NOT EXISTS idx_screenshots_session_id ON screenshots(session_id, seq);
  `);
  return db;
}
