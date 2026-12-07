use crate::integrity::ChecksumBaseline;
use rusqlite::Connection;
use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex};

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

impl DbPool {
    pub fn open(db_file: &Path) -> Result<Self, String> {
        let conn = Connection::open(db_file).map_err(|e| format!("Failed to open SQLite DB: {e}"))?;
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;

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
            "#,
        )
        .map_err(|e| format!("Failed to initialize SQLite schema: {e}"))?;

        // Safe additive migrations for existing SQLite databases
        let mut existing_cols = HashSet::new();
        if let Ok(mut stmt) = conn.prepare("PRAGMA table_info(sessions)") {
            if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(1)) {
                for name in rows.flatten() {
                    existing_cols.insert(name);
                }
            }
        }
        for (col, col_def) in [
            ("client_sha256", "TEXT"),
            ("client_version", "TEXT"),
            ("client_platform", "TEXT"),
            ("checksum_status", "TEXT"),
            ("integrity_nonce", "TEXT"),
        ] {
            if !existing_cols.contains(col) {
                let _ = conn.execute(
                    &format!("ALTER TABLE sessions ADD COLUMN {col} {col_def}"),
                    [],
                );
            }
        }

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
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| format!("开启清理事务失败：{e}"))?;
            let mut counts = CleanupCounts::default();
            for sid in session_ids {
                counts.deleted_screenshots += tx
                    .execute("DELETE FROM screenshots WHERE session_id = ?1", [sid])
                    .map_err(|e| format!("清理截图记录失败：{e}"))?;
                counts.deleted_events += tx
                    .execute("DELETE FROM events WHERE session_id = ?1", [sid])
                    .map_err(|e| format!("清理事件记录失败：{e}"))?;
                counts.deleted_sessions += tx
                    .execute("DELETE FROM sessions WHERE id = ?1", [sid])
                    .map_err(|e| format!("清理会话记录失败：{e}"))?;
            }
            tx.commit().map_err(|e| format!("提交清理事务失败：{e}"))?;
            Ok(counts)
        })
    }

    pub fn clear_all_screenshots(&self) -> Result<usize, String> {
        self.with_conn(|conn| {
            conn.execute("DELETE FROM screenshots", [])
                .map_err(|e| format!("清理全部截图记录失败：{e}"))
        })
    }

    pub fn clear_all_data(&self) -> Result<CleanupCounts, String> {
        self.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| format!("开启清空事务失败：{e}"))?;
            let deleted_screenshots = tx
                .execute("DELETE FROM screenshots", [])
                .map_err(|e| format!("清空截图表失败：{e}"))?;
            let deleted_events = tx
                .execute("DELETE FROM events", [])
                .map_err(|e| format!("清空事件表失败：{e}"))?;
            let deleted_sessions = tx
                .execute("DELETE FROM sessions", [])
                .map_err(|e| format!("清空会话表失败：{e}"))?;
            tx.commit().map_err(|e| format!("提交清空事务失败：{e}"))?;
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
            let mut out = Vec::new();
            if let Ok(mut stmt) = conn.prepare(
                "SELECT platform, sha256, source, label, updated_at
                 FROM checksum_baselines
                 ORDER BY source ASC, platform ASC, updated_at DESC",
            ) {
                if let Ok(rows) = stmt.query_map([], |r| {
                    Ok(ChecksumBaseline {
                        platform: r.get(0)?,
                        sha256: r.get(1)?,
                        source: r.get(2)?,
                        label: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                        updated_at: r.get(4)?,
                    })
                }) {
                    out.extend(rows.flatten());
                }
            }
            out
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
}
