//! Maintain the overview counters in the same SQLite transaction as the events.
//! The HTTP and WebSocket writers both use INSERT OR IGNORE. AFTER INSERT runs
//! only for new rows, so a retried batch cannot inflate the totals.
use crate::risk::{AI_EVENT_TYPES, FOCUS_EVENT_TYPES, STEALTH_EVENT_TYPES};
use rusqlite::{Connection, TransactionBehavior};

fn sql_types(types: &[&str]) -> String {
    format!("'{}'", types.join("','"))
}

// Keep only validators for sessions actually viewed on this connection. TEMP
// triggers run in the writer's transaction, including rollback and reassignment.
pub fn install_history_versions(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TEMP TABLE detail_versions (
            id TEXT PRIMARY KEY, events TEXT NOT NULL DEFAULT (hex(randomblob(16))),
            screenshots TEXT NOT NULL DEFAULT (hex(randomblob(16)))
         ) WITHOUT ROWID;
         CREATE TEMP TRIGGER forget_detail AFTER DELETE ON main.sessions BEGIN
            DELETE FROM detail_versions WHERE id=OLD.id;
         END;",
    )?;
    for table in ["events", "screenshots"] {
        for (change, ids) in [
            ("INSERT", "NEW.session_id"),
            ("DELETE", "OLD.session_id"),
            ("UPDATE", "OLD.session_id, NEW.session_id"),
        ] {
            conn.execute_batch(&format!(
                "CREATE TEMP TRIGGER version_{table}_{change} AFTER {change} ON main.{table} BEGIN
                    UPDATE detail_versions SET {table}=hex(randomblob(16)) WHERE id IN ({ids});
                 END;"
            ))?;
        }
    }
    Ok(())
}

pub fn history_versions(tx: &rusqlite::Transaction<'_>, id: &str) -> rusqlite::Result<(String, String)> {
    tx.prepare_cached("INSERT OR IGNORE INTO detail_versions(id) VALUES(?1)")?.execute([id])?;
    // Commits from other connections cannot run our TEMP triggers. Invalidate
    // both histories conservatively on any such commit to the main database.
    tx.prepare_cached(
        "SELECT events || '-' || data_version, screenshots || '-' || data_version
         FROM detail_versions, pragma_data_version WHERE id=?1",
    )?.query_row([id], |row| Ok((row.get(0)?, row.get(1)?)))
}

pub fn install(conn: &mut Connection) -> rusqlite::Result<()> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // Version the trigger together with the counters. A rule change requires
    // rebuilding both, including rows written before the first upgrade.
    let installed: bool = tx.query_row(
        "SELECT COUNT(*) = 4 FROM sqlite_master
         WHERE (type='table' AND name='session_event_stats') OR
               (type='trigger' AND tbl_name='events' AND name IN
                ('event_stats_insert_v1','event_stats_delete_v1','event_stats_update_v1'))",
        [],
        |row| row.get(0),
    )?;
    if installed {
        return tx.commit();
    }

    let focus = sql_types(FOCUS_EVENT_TYPES);
    let ai = sql_types(AI_EVENT_TYPES);
    let stealth = sql_types(STEALTH_EVENT_TYPES);
    let add = format!(
        "INSERT INTO session_event_stats VALUES (
            NEW.session_id, 1, NEW.level='warning', NEW.type='screen_switch',
            NEW.type='screen_stop', NEW.type IN ({focus}), NEW.type IN ({ai}), NEW.type IN ({stealth})
         ) ON CONFLICT(session_id) DO UPDATE SET
            total_count = total_count + 1,
            warning_count = warning_count + excluded.warning_count,
            switch_count = switch_count + excluded.switch_count,
            screen_stop_count = screen_stop_count + excluded.screen_stop_count,
            focus_count = focus_count + excluded.focus_count,
            ai_count = ai_count + excluded.ai_count,
            stealth_count = stealth_count + excluded.stealth_count;"
    );
    let remove = format!(
        "UPDATE session_event_stats SET
            total_count = total_count - 1,
            warning_count = warning_count - (OLD.level='warning'),
            switch_count = switch_count - (OLD.type='screen_switch'),
            screen_stop_count = screen_stop_count - (OLD.type='screen_stop'),
            focus_count = focus_count - (OLD.type IN ({focus})),
            ai_count = ai_count - (OLD.type IN ({ai})),
            stealth_count = stealth_count - (OLD.type IN ({stealth}))
         WHERE session_id = OLD.session_id;
         DELETE FROM session_event_stats WHERE session_id = OLD.session_id AND total_count = 0;"
    );
    tx.execute_batch(&format!(
        "DROP TRIGGER IF EXISTS event_stats_insert_v1;
         DROP TRIGGER IF EXISTS event_stats_delete_v1;
         DROP TRIGGER IF EXISTS event_stats_update_v1;
         CREATE TABLE IF NOT EXISTS session_event_stats (
            session_id TEXT PRIMARY KEY, total_count INTEGER NOT NULL, warning_count INTEGER NOT NULL,
            switch_count INTEGER NOT NULL, screen_stop_count INTEGER NOT NULL, focus_count INTEGER NOT NULL,
            ai_count INTEGER NOT NULL, stealth_count INTEGER NOT NULL
         ) WITHOUT ROWID;
         DELETE FROM session_event_stats;
         INSERT INTO session_event_stats
         SELECT session_id, COUNT(*), SUM(level='warning'), SUM(type='screen_switch'),
                SUM(type='screen_stop'), SUM(type IN ({focus})), SUM(type IN ({ai})), SUM(type IN ({stealth}))
         FROM events GROUP BY session_id;
         CREATE TRIGGER event_stats_insert_v1 AFTER INSERT ON events BEGIN {add} END;
         CREATE TRIGGER event_stats_delete_v1 AFTER DELETE ON events BEGIN {remove} END;
         CREATE TRIGGER event_stats_update_v1 AFTER UPDATE OF session_id, level, type ON events
         BEGIN {remove} {add} END;"
    ))?;
    tx.commit()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_versions_follow_the_read_snapshot_and_do_not_survive_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("snapshot.db");
        let db = crate::db::DbPool::open(&path).unwrap();
        let versions = db.with_conn(|conn| {
            conn.execute_batch(
                "INSERT INTO sessions(id,token_hash,username,created_at) VALUES('a','stub','a',0);
                 INSERT INTO events(id,session_id,at,type,level,received_at) VALUES('e','a',0,'info','info',0);"
            ).unwrap();
            let writer = Connection::open(&path).unwrap();
            let mut last = None;
            for i in 0..32 {
                let tx = conn.transaction().unwrap();
                let value: i64 = tx.query_row("SELECT at FROM events WHERE id='e'", [], |r| r.get(0)).unwrap();
                assert_eq!(value, i);
                let start = history_versions(&tx, "a").unwrap();
                assert_ne!(last.as_ref(), Some(&start));
                writer.execute("UPDATE events SET at=at+1 WHERE id='e'", []).unwrap();
                assert_eq!(history_versions(&tx, "a").unwrap(), start);
                let end: i64 = tx.query_row("SELECT at FROM events WHERE id='e'", [], |r| r.get(0)).unwrap();
                assert_eq!(end, value);
                tx.commit().unwrap();
                last = Some(start);
            }
            let tx = conn.transaction().unwrap();
            let versions = history_versions(&tx, "a").unwrap();
            tx.commit().unwrap();
            versions
        });
        drop(db);
        crate::db::DbPool::open(&path).unwrap().with_conn(|conn| {
            let tx = conn.transaction().unwrap();
            let fresh = history_versions(&tx, "a").unwrap();
            assert_ne!(versions.0.split('-').next(), fresh.0.split('-').next());
            assert_ne!(versions.1.split('-').next(), fresh.1.split('-').next());
        });
    }

    fn counters(db: &Connection, id: &str) -> [i64; 7] {
        db.query_row(
            "SELECT * FROM session_event_stats WHERE session_id = ?1",
            [id],
            |row| {
                Ok([
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                ])
            },
        )
        .unwrap()
    }

    #[test]
    fn upgrade_retry_rollback_reassign_and_cleanup() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE events (id TEXT PRIMARY KEY, session_id TEXT, level TEXT, type TEXT);
             INSERT INTO events VALUES ('1','a','info','screen_switch'), ('2','a','warning','ai_window');"
        ).unwrap();
        install(&mut db).unwrap();
        install(&mut db).unwrap();
        assert_eq!(counters(&db, "a"), [2, 1, 1, 0, 1, 1, 0]);
        db.execute_batch(
            "INSERT OR IGNORE INTO events VALUES ('2','a','warning','ai_window'), ('3','a','warning','stealth_window');
             BEGIN; DELETE FROM events; ROLLBACK;"
        ).unwrap();
        assert_eq!(counters(&db, "a"), [3, 2, 1, 0, 1, 1, 1]);
        db.execute_batch(
            "UPDATE events SET session_id='b', type='screen_stop', level='info' WHERE id='3'",
        )
        .unwrap();
        assert_eq!(counters(&db, "a"), [2, 1, 1, 0, 1, 1, 0]);
        assert_eq!(counters(&db, "b"), [1, 0, 0, 1, 0, 0, 0]);
        db.execute_batch("DELETE FROM events").unwrap();
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM session_event_stats", [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
}
