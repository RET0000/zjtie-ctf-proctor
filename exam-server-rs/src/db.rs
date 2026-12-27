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

#[derive(Debug, Clone)]
pub struct ProctorRecord {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub password_salt: String,
    pub password_hash: String,
    pub role: String,
    pub enabled: bool,
    pub created_at: i64,
    pub last_login_at: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct AdminSessionInfo {
    pub proctor_id: String,
    pub username: String,
    pub display_name: String,
    pub role: String,
}

impl AdminSessionInfo {
    pub fn is_admin(&self) -> bool {
        self.role == "admin"
    }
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
      integrity_nonce TEXT,
      assigned_proctor_id TEXT,
      assigned_proctor_name TEXT,
      assigned_at INTEGER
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
    CREATE INDEX IF NOT EXISTS idx_recent_alerts ON events(at)
      WHERE type IN ('ai_traffic','ai_window','stealth_window','checksum_mismatch');
    -- Each direction supports both ordered group scans and endpoint seeks.
    CREATE INDEX IF NOT EXISTS idx_sessions_by_account ON sessions(username, installation_id)
      WHERE installation_id IS NOT NULL AND installation_id != '';
    CREATE INDEX IF NOT EXISTS idx_sessions_by_device ON sessions(installation_id, username)
      WHERE installation_id IS NOT NULL AND installation_id != '';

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

    -- New databases already have the UNIQUE(session_id, seq) lookup index.

    CREATE TABLE IF NOT EXISTS admin_sessions (
      token_hash TEXT PRIMARY KEY,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      proctor_id TEXT NOT NULL DEFAULT 'admin',
      proctor_username TEXT NOT NULL DEFAULT 'admin',
      proctor_display_name TEXT NOT NULL DEFAULT '主管理员',
      proctor_role TEXT NOT NULL DEFAULT 'admin'
    );

    CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires_at ON admin_sessions(expires_at);

    CREATE TABLE IF NOT EXISTS proctors (
      id TEXT PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      display_name TEXT NOT NULL,
      password_salt TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'proctor',
      enabled INTEGER NOT NULL DEFAULT 1,
      created_at INTEGER NOT NULL,
      last_login_at INTEGER
    );
"#;

const SESSION_ADDITIVE_COLUMNS: &[(&str, &str)] = &[
    ("client_sha256", "TEXT"),
    ("client_version", "TEXT"),
    ("client_platform", "TEXT"),
    ("checksum_status", "TEXT"),
    ("integrity_nonce", "TEXT"),
    ("assigned_proctor_id", "TEXT"),
    ("assigned_proctor_name", "TEXT"),
    ("assigned_at", "INTEGER"),
];

const ADMIN_SESSION_ADDITIVE_COLUMNS: &[(&str, &str)] = &[
    ("proctor_id", "TEXT NOT NULL DEFAULT 'admin'"),
    ("proctor_username", "TEXT NOT NULL DEFAULT 'admin'"),
    ("proctor_display_name", "TEXT NOT NULL DEFAULT '主管理员'"),
    ("proctor_role", "TEXT NOT NULL DEFAULT 'admin'"),
];

fn apply_session_migrations(conn: &Connection) -> rusqlite::Result<()> {
    for (table, columns) in [("sessions", SESSION_ADDITIVE_COLUMNS), ("admin_sessions", ADMIN_SESSION_ADDITIVE_COLUMNS)] {
        let existing = conn.prepare(&format!("PRAGMA table_info({table})"))?
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<rusqlite::Result<HashSet<_>>>()?;
        for &(name, ty) in columns {
            if !existing.contains(name) {
                conn.execute(&format!("ALTER TABLE {table} ADD COLUMN {name} {ty}"), [])?;
            }
        }
    }
    Ok(())
}

const PROCTOR_SELECT: &str = "SELECT id, username, display_name, password_salt, password_hash,
                             role, enabled, created_at, last_login_at FROM proctors";

fn map_proctor(row: &rusqlite::Row<'_>) -> rusqlite::Result<ProctorRecord> {
    Ok(ProctorRecord {
        id: row.get(0)?, username: row.get(1)?, display_name: row.get(2)?,
        password_salt: row.get(3)?, password_hash: row.get(4)?, role: row.get(5)?,
        enabled: row.get(6)?, created_at: row.get(7)?, last_login_at: row.get(8)?,
    })
}

impl DbPool {
    pub fn open(db_file: &Path) -> Result<Self, String> {
        let mut conn = Connection::open(db_file)
            .map_err(|err| format!("Failed to open SQLite DB: {err}"))?;
        conn.busy_timeout(Duration::from_millis(SQLITE_BUSY_TIMEOUT_MS))
            .map_err(|err| format!("Failed to set SQLite busy_timeout: {err}"))?;
        conn.execute_batch(INITIAL_SCHEMA_SQL)
            .map_err(|err| format!("Failed to initialize SQLite schema: {err}"))?;
        apply_session_migrations(&conn).map_err(|err| format!("Failed to migrate SQLite schema: {err}"))?;
        crate::session_stats::install(&mut conn)
            .and_then(|_| crate::session_stats::install_history_versions(&conn))
            .map_err(|err| format!("初始化会话统计失败：{err}"))?;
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
        self.insert_admin_session_for_proctor(
            token_hash,
            created_at,
            expires_at,
            &AdminSessionInfo {
                proctor_id: "admin".to_string(),
                username: "admin".to_string(),
                display_name: "主管理员".to_string(),
                role: "admin".to_string(),
            },
        )
    }

    pub fn insert_admin_session_for_proctor(
        &self,
        token_hash: &str,
        created_at: i64,
        expires_at: i64,
        proctor: &AdminSessionInfo,
    ) -> Result<(), String> {
        self.with_conn(|conn| {
            conn.execute(
                "INSERT OR REPLACE INTO admin_sessions (
                    token_hash, created_at, expires_at, proctor_id, proctor_username, proctor_display_name, proctor_role
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                rusqlite::params![
                    token_hash,
                    created_at,
                    expires_at,
                    proctor.proctor_id,
                    proctor.username,
                    proctor.display_name,
                    proctor.role,
                ],
            )
            .map(|_| ())
            .map_err(|err| format!("保存管理员会话失败：{err}"))
        })
    }

    pub fn get_valid_admin_session(&self, token_hash: &str, now: i64) -> Option<AdminSessionInfo> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT proctor_id, proctor_username, proctor_display_name, proctor_role
                 FROM admin_sessions
                 WHERE token_hash = ?1 AND expires_at > ?2
                 LIMIT 1",
                rusqlite::params![token_hash, now],
                |row| {
                    Ok(AdminSessionInfo {
                        proctor_id: row.get::<_, String>(0)?,
                        username: row.get::<_, String>(1)?,
                        display_name: row.get::<_, String>(2)?,
                        role: row.get::<_, String>(3)?,
                    })
                },
            )
            .ok()
        })
    }

    pub fn has_valid_admin_session(&self, token_hash: &str, now: i64) -> bool {
        self.get_valid_admin_session(token_hash, now).is_some()
    }

    pub fn delete_admin_session(&self, token_hash: &str) {
        let _ = self.with_conn(|conn| {
            conn.execute("DELETE FROM admin_sessions WHERE token_hash = ?1", [token_hash])
        });
    }

    pub fn delete_admin_sessions_by_proctor(&self, proctor_id: &str) {
        let _ = self.with_conn(|conn| {
            conn.execute("DELETE FROM admin_sessions WHERE proctor_id = ?1", [proctor_id])
        });
    }

    pub fn prune_expired_admin_sessions(&self, now: i64) {
        let _ = self.with_conn(|conn| {
            conn.execute("DELETE FROM admin_sessions WHERE expires_at <= ?1", [now])
        });
    }

    pub fn list_proctors(&self) -> Vec<ProctorRecord> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare_cached(&format!("{PROCTOR_SELECT} ORDER BY created_at ASC"))?;
            stmt.query_map([], map_proctor)?.collect::<rusqlite::Result<_>>()
        }).unwrap_or_default()
    }

    pub fn get_proctor_by_username(&self, username: &str) -> Option<ProctorRecord> {
        self.with_conn(|conn| conn.query_row(
            &format!("{PROCTOR_SELECT} WHERE username = ?1"), [username], map_proctor,
        ).ok())
    }

    pub fn get_proctor_by_id(&self, id: &str) -> Option<ProctorRecord> {
        self.with_conn(|conn| conn.query_row(
            &format!("{PROCTOR_SELECT} WHERE id = ?1"), [id], map_proctor,
        ).ok())
    }

    pub fn create_proctor(&self, record: &ProctorRecord) -> Result<(), String> {
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO proctors (id, username, display_name, password_salt, password_hash, role, enabled, created_at, last_login_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                rusqlite::params![
                    record.id,
                    record.username,
                    record.display_name,
                    record.password_salt,
                    record.password_hash,
                    record.role,
                    if record.enabled { 1i64 } else { 0i64 },
                    record.created_at,
                    record.last_login_at,
                ],
            )
            .map(|_| ())
            .map_err(|err| {
                let text = err.to_string();
                if text.contains("UNIQUE") {
                    "该监考员账号已存在".to_string()
                } else {
                    format!("创建监考员账号失败：{text}")
                }
            })
        })
    }

    pub fn update_proctor(
        &self,
        id: &str,
        display_name: &str,
        role: &str,
        enabled: bool,
        password_update: Option<(&str, &str)>,
    ) -> Result<bool, String> {
        self.with_conn(|conn| {
            let changed = if let Some((salt, hash)) = password_update {
                conn.execute(
                    "UPDATE proctors
                     SET display_name = ?1, role = ?2, enabled = ?3, password_salt = ?4, password_hash = ?5
                     WHERE id = ?6",
                    rusqlite::params![display_name, role, if enabled { 1i64 } else { 0i64 }, salt, hash, id],
                )
            } else {
                conn.execute(
                    "UPDATE proctors
                     SET display_name = ?1, role = ?2, enabled = ?3
                     WHERE id = ?4",
                    rusqlite::params![display_name, role, if enabled { 1i64 } else { 0i64 }, id],
                )
            }
            .map_err(|err| format!("更新监考员账号失败：{err}"))?;
            if changed > 0 {
                let _ = conn.execute(
                    "UPDATE admin_sessions SET proctor_display_name = ?1, proctor_role = ?2 WHERE proctor_id = ?3",
                    rusqlite::params![display_name, role, id],
                );
                let _ = conn.execute(
                    "UPDATE sessions SET assigned_proctor_name = ?1 WHERE assigned_proctor_id = ?2",
                    rusqlite::params![display_name, id],
                );
            }
            Ok(changed > 0)
        })
    }

    pub fn touch_proctor_login(&self, id: &str, now: i64) {
        let _ = self.with_conn(|conn| {
            conn.execute(
                "UPDATE proctors SET last_login_at = ?1 WHERE id = ?2",
                rusqlite::params![now, id],
            )
        });
    }

    pub fn delete_proctor(&self, id: &str) -> Result<usize, String> {
        self.with_conn(|conn| {
            let _ = conn.execute("DELETE FROM admin_sessions WHERE proctor_id = ?1", [id]);
            let _ = conn.execute(
                "UPDATE sessions SET assigned_proctor_id = NULL, assigned_proctor_name = NULL, assigned_at = NULL WHERE assigned_proctor_id = ?1",
                [id],
            );
            conn.execute("DELETE FROM proctors WHERE id = ?1", [id])
                .map_err(|err| format!("删除监考员账号失败：{err}"))
        })
    }

    pub fn assign_session_proctor(
        &self,
        session_id: &str,
        proctor_id: Option<&str>,
        proctor_name: Option<&str>,
        assigned_at: Option<i64>,
    ) -> Result<bool, String> {
        self.with_conn(|conn| {
            let changed = conn
                .execute(
                    "UPDATE sessions
                     SET assigned_proctor_id = ?1, assigned_proctor_name = ?2, assigned_at = ?3
                     WHERE id = ?4",
                    rusqlite::params![proctor_id, proctor_name, assigned_at, session_id],
                )
                .map_err(|err| format!("更新监考分配失败：{err}"))?;
            Ok(changed > 0)
        })
    }
}
