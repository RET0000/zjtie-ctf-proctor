//! Opt-in instrumentation for benchmark_live.py. Keep disk I/O off Tokio and
//! the hub lock. The driver rejects missing trace records and writer overruns.
use super::{OutboundFrame, parse_binary_live_frame};
use std::io::{BufWriter, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{OnceLock, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static TRACE: OnceLock<(Instant, u128, mpsc::SyncSender<String>)> = OnceLock::new();
static LOST: AtomicUsize = AtomicUsize::new(0);

pub(super) fn start(host: &str) -> Result<(), String> {
    if host != "127.0.0.1" || std::env::var("EXAM_LIVE_TRACE").as_deref() != Ok("1") {
        return Ok(());
    }
    let file = std::fs::File::create_new("live-trace.tsv").map_err(|e| e.to_string())?;
    let (tx, rx) = mpsc::sync_channel::<String>(8192);
    let wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros();
    TRACE
        .set((Instant::now(), wall, tx))
        .map_err(|_| "trace already running")?;
    std::thread::spawn(move || {
        let mut out = BufWriter::new(file);
        loop {
            let lost = LOST.swap(0, Ordering::Relaxed);
            if lost > 0 {
                writeln!(out, "0\toverrun\t-\t{lost}").unwrap();
            }
            match rx.recv_timeout(Duration::from_millis(20)) {
                Ok(line) => out.write_all(line.as_bytes()).unwrap(),
                Err(mpsc::RecvTimeoutError::Timeout) => out.flush().unwrap(),
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
    });
    Ok(())
}

// Use one monotonic clock, anchored to the local synthetic LVF1 timestamps.
pub(super) fn mark(kind: &str, id: &str, key: i64) {
    if let Some((start, wall, tx)) = TRACE.get() {
        let at = wall + start.elapsed().as_micros();
        if tx.try_send(format!("{at}\t{kind}\t{id}\t{key}\n")).is_err() {
            LOST.fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub(super) fn stamp(frame: &OutboundFrame) -> Option<i64> {
    match frame {
        OutboundFrame::Binary(data) => parse_binary_live_frame(data).map(|(_, ts, _)| ts),
        _ => None,
    }
}
