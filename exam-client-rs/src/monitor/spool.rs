//! Bounded JSONL queue. Serialize each event once and account for its newline.
//! An ordinary append does not walk the queue or re-encode previously queued events.
use super::{MAX_SPOOL_BYTES, MAX_SPOOL_EVENTS, PendingEventRecord};
use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::PathBuf;

struct Entry {
    record: PendingEventRecord,
    line: Vec<u8>,
}

#[derive(Default)]
struct Queue {
    entries: VecDeque<Entry>,
    bytes: usize,
}

impl Queue {
    fn push(&mut self, record: PendingEventRecord) {
        // The record contains only strings and integers.
        let mut line = serde_json::to_vec(&record).expect("event record is JSON-serializable");
        line.push(b'\n');
        self.bytes += line.len();
        self.entries.push_back(Entry { record, line });
    }

    fn trim(&mut self, max_events: usize, max_bytes: usize) -> bool {
        let before = self.entries.len();
        while self.entries.len() > max_events || (self.bytes > max_bytes && self.entries.len() > 1) {
            let removed = self.entries.pop_front().unwrap();
            self.bytes -= removed.line.len();
        }
        before != self.entries.len()
    }
}

pub(super) struct EventSpool {
    path: PathBuf,
    queue: Queue,
    needs_rewrite: bool,
}

impl EventSpool {
    pub(super) fn open(path: PathBuf) -> Self {
        let mut spool = Self {
            path,
            queue: Queue::default(),
            needs_rewrite: false,
        };
        let Ok(content) = fs::read(&spool.path) else {
            return spool;
        };
        let mut trimmed = false;
        for line in content.split(|b| *b == b'\n') {
            if let Ok(record) = serde_json::from_slice::<PendingEventRecord>(line)
                && !record.remote_session_id.is_empty()
                && !record.remote_token.is_empty()
            {
                spool.queue.push(record);
                trimmed |= spool.queue.trim(MAX_SPOOL_EVENTS, MAX_SPOOL_BYTES);
            }
        }
        // Repair a truncated tail on the next write instead of appending to it.
        spool.needs_rewrite = !content.ends_with(b"\n") || content.len() != spool.queue.bytes;
        if trimmed {
            spool.needs_rewrite = spool.rewrite().is_err();
        }
        spool
    }

    pub(super) fn is_empty(&self) -> bool {
        self.queue.entries.is_empty()
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &PendingEventRecord> {
        self.queue.entries.iter().map(|entry| &entry.record)
    }

    pub(super) fn append(&mut self, record: PendingEventRecord) {
        self.queue.push(record);
        let trimmed = self.queue.trim(MAX_SPOOL_EVENTS, MAX_SPOOL_BYTES);
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        self.needs_rewrite = if trimmed || self.needs_rewrite {
            self.rewrite().is_err()
        } else {
            let line = &self.queue.entries.back().unwrap().line;
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)
                .and_then(|mut file| file.write_all(line))
                .is_err()
        };
    }

    pub(super) fn retain(&mut self, keep: impl Fn(&PendingEventRecord) -> bool) -> bool {
        let before = self.queue.entries.len();
        self.queue.entries.retain(|entry| {
            if keep(&entry.record) {
                return true;
            }
            self.queue.bytes -= entry.line.len();
            false
        });
        let changed = before != self.queue.entries.len();
        if changed || self.needs_rewrite {
            self.needs_rewrite = self.rewrite().is_err();
        }
        changed
    }

    fn rewrite(&self) -> io::Result<()> {
        if self.is_empty() {
            return match fs::remove_file(&self.path) {
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                other => other,
            };
        }
        let mut bytes = Vec::with_capacity(self.queue.bytes);
        for entry in &self.queue.entries {
            bytes.extend_from_slice(&entry.line);
        }
        let tmp = self.path.with_extension("jsonl.tmp");
        fs::write(&tmp, &bytes)?;
        if let Err(err) = fs::rename(&tmp, &self.path) {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitor::build_proctor_event;
    use uuid::Uuid;

    fn record(i: i64) -> PendingEventRecord {
        PendingEventRecord {
            server_url: "http://127.0.0.1:8787".into(),
            remote_session_id: "sess-cap".into(),
            remote_token: "tok".into(),
            event: build_proctor_event(
                "loc",
                "http://exam.local/",
                "navigation",
                "info",
                &format!("事件-{i}\n\""),
                i,
            ),
        }
    }

    #[test]
    fn event_spool_enforces_count_and_byte_limits() {
        let mut queue = Queue::default();
        for i in 0..10 {
            queue.push(record(i));
        }
        assert!(queue.trim(4, 1024 * 1024));
        assert_eq!(queue.entries.len(), 4);
        assert_eq!(queue.entries.front().unwrap().record.event.at, 6);
        let bytes = queue.bytes;
        assert!(!queue.trim(4, bytes));
        assert!(queue.trim(4, bytes - 1));
        assert_eq!(queue.entries.len(), 3);
        assert!(queue.trim(4, 1));
        assert_eq!(queue.entries.len(), 1);
        assert_eq!(queue.entries.back().unwrap().record.event.at, 9);
        assert_eq!(queue.bytes, queue.entries.back().unwrap().line.len());
    }

    #[test]
    fn partial_ack_and_truncated_tail_keep_exact_byte_count() {
        let path = std::env::temp_dir().join(format!("spool-{}.jsonl", Uuid::new_v4()));
        let mut spool = EventSpool::open(path.clone());
        for i in 0..8 {
            spool.append(record(i));
        }
        assert!(spool.retain(|rec| rec.event.at % 2 != 0));
        assert_eq!(spool.queue.bytes, fs::read(&path).unwrap().len());
        OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"{\"event\":")
            .unwrap();
        let mut restored = EventSpool::open(path.clone());
        restored.append(record(8));
        let mut reopened = EventSpool::open(path.clone());
        assert_eq!(
            reopened.iter().map(|rec| rec.event.at).collect::<Vec<_>>(),
            [1, 3, 5, 7, 8]
        );
        assert_eq!(reopened.queue.bytes, fs::read(&path).unwrap().len());
        assert!(reopened.retain(|_| false));
        assert!(!path.exists());
    }

    #[test]
    fn trimming_keeps_the_longest_fitting_suffix_or_one_oversize_record() {
        for count in 1..=12 {
            for limit in [0, 1, 4, 12] {
                let mut original = Queue::default();
                for n in 0..count {
                    original.push(record(n));
                }
                let sizes: Vec<usize> = original.entries.iter().map(|e| e.line.len()).collect();
                for cap in [0, 1, original.bytes / 2, original.bytes - 1, original.bytes] {
                    let mut queue = Queue::default();
                    for e in &original.entries {
                        queue.push(e.record.clone());
                        queue.trim(limit, cap);
                    }
                    let start = (0..=sizes.len()).find(|&i| {
                        let suffix = &sizes[i..];
                        suffix.len() <= limit && (suffix.len() <= 1 || suffix.iter().sum::<usize>() <= cap)
                    }).unwrap();
                    assert_eq!(queue.bytes, sizes[start..].iter().sum::<usize>());
                    assert!(!queue.trim(limit, cap));
                    assert!(queue.entries.iter().map(|e| e.record.event.at).eq(start as i64..count));
                }
            }
        }
    }

    #[test]
    fn any_partial_ack_survives_reopen_and_repair_of_an_incomplete_line() {
        for mask in 0..32 {
            let path = std::env::temp_dir().join(format!("spool-{}.jsonl", Uuid::new_v4()));
            let mut spool = EventSpool::open(path.clone());
            for n in 0..5 { spool.append(record(n)); }
            let keep = |n: i64| mask & (1 << n) == 0;
            spool.retain(|r| keep(r.event.at));
            let tail = serde_json::to_vec(&record(99)).unwrap();
            let len = mask as usize * (tail.len() - 1) / 31;
            OpenOptions::new().append(true).create(true).open(&path).unwrap()
                .write_all(&tail[..len]).unwrap();
            EventSpool::open(path.clone()).append(record(5));
            let mut reopened = EventSpool::open(path.clone());
            let actual: Vec<_> = reopened.iter().map(|r| r.event.at).collect();
            let expected: Vec<_> = (0..5).filter(|&n| keep(n)).chain([5]).collect();
            assert_eq!(actual, expected, "ack mask {mask}");
            assert_eq!(reopened.queue.bytes, fs::read(&path).unwrap().len());
            reopened.retain(|_| false);
            assert!(!path.exists());
        }
    }
}
