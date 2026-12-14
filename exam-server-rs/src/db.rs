use crate::integrity::ChecksumBaseline;
use rusqlite::Connection;
use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const SQLITE_BUSY_TIMEOUT_MS: u64 = 5000;

#[derive(Clone)]
pub struct DbPool {
    conn: Arc<Mutex<Connection>>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct CleanupCounts {
    pub deleted_sessions: usize,
    pub deleted_events: usize,
    pub deleted_screenshots: usize,
}

const INITIAL_SCHEMA_SQL: &str = r#"
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    PRAGMA busy_timeout = 5000;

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
      last_event_at INTEGER,
      client_sha256 TEXT,
      client_version TEXT,
      client_platform TEXT,
      checksum_status TEXT,
      integrity_nonce TEXT
    );

    CREATE TABLE IF NOT EXISTS checksum_baselines (
      platform TEXT NOT NULL,
      sha256 TEXT NOT NULL,
      source TEXT NOT NULL,
      label TEXT,
      updated_at INTEGER NOT NULL,
      PRIMARY KEY (platform, sha256)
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

    CREATE TABLE IF NOT EXISTS admin_sessions (
      token_hash TEXT PRIMARY KEY,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires_at ON admin_sessions(expires_at);
"#;

const ADMIN_SESSIONS_MIGRATION_SQL: &str = r#"
    CREATE TABLE IF NOT EXISTS admin_sessions (
      token_hash TEXT PRIMARY KEY,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires_at ON admin_sessions(expires_at);
"#;

const SESSION_ADDITIVE_COLUMNS: &[(&str, &str)] = &[
    ("client_sha256", "TEXT"),
    ("client_version", "TEXT"),
    ("client_platform", "TEXT"),
    ("checksum_status", "TEXT"),
    ("integrity_nonce", "TEXT"),
];

fn read_table_columns(conn: &Connection, table_name: &str) -> HashSet<String> {
    let mut existing_columns = HashSet::new();
    let pragma_sql = format!("PRAGMA table_info({table_name})");
    let Ok(mut stmt) = conn.prepare(&pragma_sql) else {
        return existing_columns;
    };
    let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(1)) else {
        return existing_columns;
    };
    for column_name in rows.flatten() {
        existing_columns.insert(column_name);
    }
    existing_columns
}

fn apply_session_migrations(conn: &Connection) {
    let existing_columns = read_table_columns(conn, "sessions");
    for &(column_name, column_type) in SESSION_ADDITIVE_COLUMNS {
        if !existing_columns.contains(column_name) {
            let alter_sql = format!("ALTER TABLE sessions ADD COLUMN {column_name} {column_type}");
            let _ = conn.execute(&alter_sql, []);
        }
    }
    let _ = conn.execute_batch(ADMIN_SESSIONS_MIGRATION_SQL);
}

impl DbPool {
    pub fn open(db_file: &Path) -> Result<Self, String> {
        let conn = Connection::open(db_file)
            .map_err(|err| format!("Failed to open SQLite DB: {err}"))?;
        conn.busy_timeout(Duration::from_millis(SQLITE_BUSY_TIMEOUT_MS))
            .map_err(|err| format!("Failed to set SQLite busy_timeout: {err}"))?;
        conn.execute_batch(INITIAL_SCHEMA_SQL)
            .map_err(|err| format!("Failed to initialize SQLite schema: {err}"))?;
        apply_session_migrations(&conn);
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn with_conn<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut Connection) -> R,
    {
        let mut guard = self.conn.lock().expect("SQLite mutex poisoned");
        f(&mut guard)
    }

    pub fn delete_sessions_by_ids(&self, session_ids: &[String]) -> Result<CleanupCounts, String> {
        if session_ids.is_empty() {
            return Ok(CleanupCounts::default());
        }
        self.with_conn(|conn| {
            let transaction = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|err| format!("开启清理事务失败：{err}"))?;
            let mut counts = CleanupCounts::default();
            for session_id in session_ids {
                counts.deleted_screenshots += transaction
                    .execute("DELETE FROM screenshots WHERE session_id = ?1", [session_id])
                    .map_err(|err| format!("清理截图记录失败：{err}"))?;
                counts.deleted_events += transaction
                    .execute("DELETE FROM events WHERE session_id = ?1", [session_id])
                    .map_err(|err| format!("清理事件记录失败：{err}"))?;
                counts.deleted_sessions += transaction
                    .execute("DELETE FROM sessions WHERE id = ?1", [session_id])
                    .map_err(|err| format!("清理会话记录失败：{err}"))?;
            }
            transaction
                .commit()
                .map_err(|err| format!("提交清理事务失败：{err}"))?;
            Ok(counts)
        })
    }

    pub fn clear_all_screenshots(&self) -> Result<usize, String> {
        self.with_conn(|conn| {
            conn.execute("DELETE FROM screenshots", [])
                .map_err(|err| format!("清理全部截图记录失败：{err}"))
        })
    }

    pub fn clear_all_data(&self) -> Result<CleanupCounts, String> {
        self.with_conn(|conn| {
            let transaction = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|err| format!("开启清空事务失败：{err}"))?;
            let deleted_screenshots = transaction
                .execute("DELETE FROM screenshots", [])
                .map_err(|err| format!("清空截图表失败：{err}"))?;
            let deleted_events = transaction
                .execute("DELETE FROM events", [])
                .map_err(|err| format!("清空事件表失败：{err}"))?;
            let deleted_sessions = transaction
                .execute("DELETE FROM sessions", [])
                .map_err(|err| format!("清空会话表失败：{err}"))?;
            transaction
                .commit()
                .map_err(|err| format!("提交清空事务失败：{err}"))?;
            Ok(CleanupCounts {
                deleted_sessions,
                deleted_events,
                deleted_screenshots,
            })
        })
    }

    pub fn checkpoint_and_vacuum(&self, vacuum: bool) {
        self.with_conn(|conn| {
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
            if vacuum {
                let _ = conn.execute_batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE);");
            }
        });
    }

    pub fn list_checksum_baselines(&self) -> Vec<ChecksumBaseline> {
        self.with_conn(|conn| {
            let mut baselines = Vec::new();
            let Ok(mut stmt) = conn.prepare(
                "SELECT platform, sha256, source, label, updated_at
                 FROM checksum_baselines
                 ORDER BY source ASC, platform ASC, updated_at DESC",
            ) else {
                return baselines;
            };
            let Ok(rows) = stmt.query_map([], |row| {
                Ok(ChecksumBaseline {
                    platform: row.get(0)?,
                    sha256: row.get(1)?,
                    source: row.get(2)?,
                    label: row.get::<_, Option<String>>(3)?.unwrap_or_default(),
                    updated_at: row.get(4)?,
                })
            }) else {
                return baselines;
            };
            baselines.extend(rows.flatten());
            baselines
        })
    }

    pub fn upsert_checksum_baseline(
        &self,
        platform: &str,
        sha256: &str,
        source: &str,
        label: &str,
        now: i64,
    ) {
        let _ = self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO checksum_baselines (platform, sha256, source, label, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(platform, sha256) DO UPDATE SET
                   source = excluded.source,
                   label = excluded.label,
                   updated_at = excluded.updated_at",
                rusqlite::params![platform, sha256, source, label, now],
            )
        });
    }

    pub fn delete_checksum_baseline(&self, platform: &str, sha256: &str) -> usize {
        self.with_conn(|conn| {
            conn.execute(
                "DELETE FROM checksum_baselines WHERE platform = ?1 AND sha256 = ?2",
                rusqlite::params![platform, sha256],
            )
            .unwrap_or(0)
        })
    }

    pub fn clear_baselines_by_source(&self, source: &str) -> usize {
        self.with_conn(|conn| {
            conn.execute("DELETE FROM checksum_baselines WHERE source = ?1", [source])
                .unwrap_or(0)
        })
    }

    pub fn insert_admin_session(
        &self,
        token_hash: &str,
        created_at: i64,
        expires_at: i64,
    ) -> Result<(), String> {
        self.with_conn(|conn| {
            conn.execute(
                "INSERT OR REPLACE INTO admin_sessions (token_hash, created_at, expires_at)
                 VALUES (?1, ?2, ?3)",
                rusqlite::params![token_hash, created_at, expires_at],
            )
            .map(|_| ())
            .map_err(|err| format!("保存管理员会话失败：{err}"))
        })
    }

    pub fn has_valid_admin_session(&self, token_hash: &str, now: i64) -> bool {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT 1 FROM admin_sessions WHERE token_hash = ?1 AND expires_at > ?2 LIMIT 1",
                rusqlite::params![token_hash, now],
                |row| row.get::<_, i64>(0),
            )
            .is_ok()
        })
    }

    pub fn delete_admin_session(&self, token_hash: &str) {
        let _ = self.with_conn(|conn| {
            conn.execute("DELETE FROM admin_sessions WHERE token_hash = ?1", [token_hash])
        });
    }

    pub fn prune_expired_admin_sessions(&self, now: i64) {
        let _ = self.with_conn(|conn| {
            conn.execute("DELETE FROM admin_sessions WHERE expires_at <= ?1", [now])
        });
    }
}
