//! Differential checks on the production schema, triggers and rules, not copied SQL.
use exam_server_rs::db::DbPool;
use exam_server_rs::policy::PolicyStore;
use exam_server_rs::risk::{self, CrossUseSets, RiskInput};
use rand::{Rng, SeedableRng, rngs::StdRng};
use rusqlite::{Connection, params};
use serde_json::json;
use std::collections::BTreeMap;
use tempfile::tempdir;

fn check_counts(db: &Connection, step: usize) {
    let mut expected = BTreeMap::<String, [i64; 7]>::new();
    let mut stmt = db
        .prepare("SELECT session_id, level, type FROM events")
        .unwrap();
    let mut rows = stmt.query([]).unwrap();
    while let Some(row) = rows.next().unwrap() {
        let kind: String = row.get(2).unwrap();
        let counters = expected.entry(row.get(0).unwrap()).or_default();
        let flags = [
            true,
            row.get::<_, String>(1).unwrap() == "warning",
            kind == "screen_switch",
            kind == "screen_stop",
            risk::is_focus_event(&kind),
            risk::is_ai_event(&kind),
            risk::is_stealth_event(&kind),
        ];
        for (count, flag) in counters.iter_mut().zip(flags) {
            *count += i64::from(flag);
        }
    }
    let actual = db
        .prepare("SELECT * FROM session_event_stats")
        .unwrap()
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                std::array::from_fn(|i| row.get(i + 1).unwrap()),
            ))
        })
        .unwrap()
        .collect::<rusqlite::Result<BTreeMap<String, [i64; 7]>>>()
        .unwrap();
    assert_eq!(expected, actual, "mutation {step}");
}

#[test]
fn retries_reassignment_rollback_and_partial_migrations_preserve_counts() {
    let temp = tempdir().unwrap();
    let file = temp.path().join("fixture.db");
    let mut rng = StdRng::seed_from_u64(2727);
    let kinds = [
        "ai_window",
        "screen_stop",
        "screen_switch",
        "stealth_window",
        "info",
        "page_blur",
        "ai_traffic",
    ];
    for (round, missing) in ["delete", "insert", "update"].into_iter().enumerate() {
        let db = DbPool::open(&file).unwrap();
        db.with_conn(|conn| {
            check_counts(conn, round * 200);
            for step in 1..=200 {
                let id = rng.random_range(0..24);
                let sid = rng.random_range(0..5);
                let kind = kinds[rng.random_range(0..kinds.len())];
                let level = if rng.random() { "warning" } else { "info" };
                let tx = conn.transaction().unwrap();
                match rng.random_range(0..6) {
                    0 => tx.execute("DELETE FROM events WHERE id=?1", [id]),
                    1 | 2 => tx.execute("UPDATE events SET session_id=?2,type=?3,level=?4 WHERE id=?1", params![id,sid,kind,level]),
                    _ => tx.execute("INSERT OR IGNORE INTO events(id,session_id,type,level,at,received_at) VALUES(?1,?2,?3,?4,1,2)", params![id,sid,kind,level]),
                }.unwrap();
                if rng.random_ratio(1, 5) { tx.rollback().unwrap(); } else { tx.commit().unwrap(); }
                check_counts(conn, round * 200 + step);
            }
            conn.execute_batch(&format!("DROP TRIGGER event_stats_{missing}_v1;
                DELETE FROM events; INSERT INTO events(id,session_id,type,level,at,received_at)
                VALUES('old','legacy','screen_stop','info',0,0);
                UPDATE events SET level='warning' WHERE id='old';")).unwrap();
        });
    }
    DbPool::open(&file)
        .unwrap()
        .with_conn(|conn| check_counts(conn, 601));
}

#[test]
fn each_missing_migration_column_is_restored_without_losing_rows() {
    let temp = tempdir().unwrap();
    let file = temp.path().join("schema.db");
    DbPool::open(&file).unwrap().with_conn(|db| {
        db.execute_batch(
            "INSERT INTO sessions(id,token_hash,username,created_at) VALUES('s','stub','x',0);
         INSERT INTO admin_sessions(token_hash,created_at,expires_at) VALUES('stub',0,1);",
        )
        .unwrap()
    });
    for (table, names) in [
        (
            "sessions",
            "client_sha256 client_version client_platform checksum_status integrity_nonce assigned_proctor_id assigned_proctor_name assigned_at",
        ),
        (
            "admin_sessions",
            "proctor_id proctor_username proctor_display_name proctor_role",
        ),
    ] {
        for column in names.split_whitespace() {
            Connection::open(&file)
                .unwrap()
                .execute_batch(&format!("ALTER TABLE {table} DROP COLUMN {column}"))
                .unwrap();
            DbPool::open(&file).unwrap().with_conn(|db| {
                let n: i64 = db
                    .query_row(
                        &format!("SELECT COUNT(*) FROM (SELECT {column} FROM {table})"),
                        [],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert_eq!(n, 1);
            });
        }
    }
}

#[test]
fn screenshot_stall_uses_strict_deadline_with_no_signed_wraparound() {
    let groups = CrossUseSets::default();
    for interval in [0, 5, 10, 15, 30, 60, u64::MAX] {
        for dedup in [true, false] {
            let limit = (if interval == 0 {
                45
            } else {
                i128::from(interval) * 3
            })
            .max(if dedup { 150 } else { 0 })
                * 1000;
            for last in [None, Some(i64::MIN), Some(-1), Some(0), Some(i64::MAX)] {
                for now in [
                    i64::MIN,
                    0,
                    15_000,
                    30_000,
                    45_000,
                    90_000,
                    150_000,
                    180_000,
                    i64::MAX,
                ] {
                    for online in [true, false] {
                        let flags = risk::compute_risk_flags(RiskInput {
                            username: "a",
                            installation_id: None,
                            device: None,
                            event_stats: Default::default(),
                            last_screenshot_at: last,
                            publisher_online: online,
                            dedup_shot: dedup,
                            screenshot_interval_seconds: interval,
                            cross_use_sets: &groups,
                            checksum_status: "verified",
                            checksum_whitelist_active: false,
                            now_ms: now,
                        });
                        let stalled =
                            online && last.is_some_and(|t| i128::from(now) > i128::from(t) + limit);
                        assert_eq!(
                            stalled,
                            flags.iter().any(|f| f.code == "screenshot_stalled")
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn equivalent_edits_do_not_bump_versions_and_survive_reopen() {
    let temp = tempdir().unwrap();
    let file = temp.path().join("policy.json");
    let store = PolicyStore::load_or_create(&file).unwrap();
    let (mut version, _) = store.get_rules();
    for n in 1..=16 {
        let label = format!("example{n}");
        let rules = json!({"windowKeywords": [label.clone()]});
        let updated = store.update_rules(&rules).unwrap();
        version += 1;
        assert_eq!(updated.0, version);
        for repeats in 1..=4 {
            let aliases = vec![format!("  {}  ", label.to_uppercase()); repeats];
            let same = store
                .update_rules(&json!({"windowKeywords": aliases}))
                .unwrap();
            assert_eq!(same, updated);
        }
        assert_eq!(
            PolicyStore::load_or_create(&file).unwrap().get_rules(),
            updated
        );
    }
}
