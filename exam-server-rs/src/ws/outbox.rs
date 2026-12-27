//! Ordered control traffic and a replaceable live preview for each socket.
//! Never hold a frame lock while waiting for the network.
use super::OutboundFrame;
use std::sync::{Arc, Mutex};
use tokio::sync::{Notify, mpsc};

#[derive(Default)]
struct Preview {
    #[cfg(feature = "live-trace")]
    viewer: std::sync::OnceLock<String>,
    frame: Mutex<Option<OutboundFrame>>,
    // One last image can precede an offline notice even when the socket is busy.
    // Repeated disconnects must never turn this into a queue of full images.
    closing: Mutex<Option<OutboundFrame>>,
    ready: Notify,
}

enum Ordered {
    Message(OutboundFrame),
    LastPreview,
}

#[derive(Clone)]
pub(super) struct FrameTx {
    control: mpsc::UnboundedSender<Ordered>,
    preview: Arc<Preview>,
}

pub(super) struct FrameRx {
    control: mpsc::UnboundedReceiver<Ordered>,
    preview: Arc<Preview>,
}

pub(super) fn frame_channel() -> (FrameTx, FrameRx) {
    let (tx, rx) = mpsc::unbounded_channel();
    let preview = Arc::new(Preview::default());
    (
        FrameTx {
            control: tx,
            preview: preview.clone(),
        },
        FrameRx { control: rx, preview },
    )
}

impl FrameTx {
    #[cfg(feature = "live-trace")]
    pub(super) fn trace_viewer(&self, id: &str) {
        let _ = self.preview.viewer.set(id.to_owned());
    }

    #[cfg(feature = "live-trace")]
    fn trace_loss(&self, kind: &str, frame: &OutboundFrame) {
        if let (Some(id), Some(ts)) = (self.preview.viewer.get(), super::trace::stamp(frame)) {
            super::trace::mark(kind, id, ts);
        }
    }

    pub(super) fn send(&self, frame: OutboundFrame) {
        let _ = self.control.send(Ordered::Message(frame));
    }

    pub(super) fn send_live(&self, frame: OutboundFrame) {
        let old = self.preview.frame.lock().unwrap().replace(frame);
        #[cfg(feature = "live-trace")]
        if let Some(frame) = &old {
            self.trace_loss("replaced", frame);
        }
        if old.is_none() {
            self.preview.ready.notify_one();
        }
    }

    // Called under the hub lock just before announcing a disconnect or replacement.
    pub(super) fn finish_live(&self) {
        let Some(frame) = self.preview.frame.lock().unwrap().take() else {
            return;
        };
        let mut closing = self.preview.closing.lock().unwrap();
        if closing.is_none() {
            *closing = Some(frame);
            let _ = self.control.send(Ordered::LastPreview);
        } else {
            #[cfg(feature = "live-trace")]
            self.trace_loss("closing_full", &frame);
        }
    }
}

impl FrameRx {
    #[cfg(feature = "live-trace")]
    pub(super) fn trace_write(&self, kind: &str, stamp: Option<i64>) {
        if let (Some(id), Some(ts)) = (self.preview.viewer.get(), stamp) {
            super::trace::mark(kind, id, ts);
        }
    }

    pub(super) async fn recv(&mut self) -> Option<OutboundFrame> {
        loop {
            tokio::select! {
                biased;
                next = self.control.recv() => match next? {
                    Ordered::Message(frame) => return Some(frame),
                    Ordered::LastPreview => return self.preview.closing.lock().unwrap().take(),
                },
                _ = self.preview.ready.notified() => {
                    let mut slot = self.preview.frame.lock().unwrap();
                    // An old wakeup may race the next publisher's first frame.
                    if !self.control.is_empty() {
                        self.preview.ready.notify_one();
                    } else if let Some(frame) = slot.take() {
                        return Some(frame);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Bytes;

    #[tokio::test]
    async fn slow_viewer_keeps_one_preview_and_all_control_messages() {
        let (tx, mut rx) = frame_channel();
        let first = Bytes::from(vec![0; 100_000]);
        tx.send_live(OutboundFrame::Binary(first.clone()));
        tx.send(OutboundFrame::Text("auth".into()));
        for n in 1..=500 {
            tx.send_live(OutboundFrame::Text(format!("preview {n}")));
        }
        assert!(first.is_unique());
        tx.send(OutboundFrame::Text("status".into()));
        for expected in ["auth", "status", "preview 500"] {
            assert!(matches!(rx.recv().await, Some(OutboundFrame::Text(msg)) if msg == expected));
        }
        drop(tx);
        assert!(rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn last_frame_precedes_offline_and_next_publisher() {
        let (tx, mut rx) = frame_channel();
        tx.send_live(OutboundFrame::Text("old".into()));
        tx.finish_live();
        tx.send(OutboundFrame::Text("offline".into()));
        tx.send_live(OutboundFrame::Binary(Bytes::from_static(b"new")));
        assert!(matches!(rx.recv().await, Some(OutboundFrame::Text(msg)) if msg == "old"));
        assert!(matches!(rx.recv().await, Some(OutboundFrame::Text(msg)) if msg == "offline"));
        assert!(matches!(rx.recv().await, Some(OutboundFrame::Binary(data)) if data == "new"));
        tx.send_live(OutboundFrame::Text("final".into()));
        drop(tx);
        assert!(rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn repeated_reconnects_do_not_queue_old_images_for_a_stalled_viewer() {
        let (tx, mut rx) = frame_channel();
        for n in 0..100 {
            tx.send_live(OutboundFrame::Text(format!("preview {n}")));
            tx.finish_live();
            tx.send(OutboundFrame::Text(format!("offline {n}")));
        }
        drop(tx);
        assert!(matches!(rx.recv().await, Some(OutboundFrame::Text(msg)) if msg == "preview 0"));
        for n in 0..100 {
            assert!(matches!(rx.recv().await, Some(OutboundFrame::Text(msg)) if msg == format!("offline {n}")));
        }
        assert!(rx.recv().await.is_none());
    }

    // The oracle has a FIFO and a pending value, no markers, locks or wakeups.
    #[tokio::test]
    async fn every_short_stall_control_disconnect_and_read_trace_matches_the_model() {
        use std::collections::VecDeque;
        use tokio::time::{Duration, timeout};
        for trace in 0..4usize.pow(6) {
            let (tx, mut rx) = frame_channel();
            let mut fifo: VecDeque<String> = VecDeque::new();
            let mut pending = None;
            for step in 0..6 {
                match (trace >> (step * 2)) & 3 {
                    0 => {
                        let value = format!("picture {step}");
                        tx.send_live(OutboundFrame::Text(value.clone()));
                        pending = Some(value);
                    }
                    1 => {
                        let value = format!("control {step}");
                        tx.send(OutboundFrame::Text(value.clone()));
                        fifo.push_back(value);
                    }
                    2 => {
                        tx.finish_live();
                        if let Some(value) = pending.take()
                            && !fifo.iter().any(|v| v.starts_with("picture"))
                        {
                            fifo.push_back(value);
                        }
                        tx.send(OutboundFrame::Text("offline".into()));
                        fifo.push_back("offline".into());
                    }
                    _ => {
                        if let Some(expected) = fifo.pop_front().or_else(|| pending.take()) {
                            let frame = timeout(Duration::from_secs(1), rx.recv()).await.unwrap();
                            assert!(matches!(frame, Some(OutboundFrame::Text(v)) if v == expected),
                                "trace {trace:012b}, step {step}, expected {expected}");
                        }
                    }
                }
            }
            // Sender shutdown drains control traffic, not the replaceable preview.
            drop(tx);
            for expected in fifo {
                assert!(matches!(rx.recv().await, Some(OutboundFrame::Text(v)) if v == expected));
            }
            assert!(rx.recv().await.is_none());
        }
    }
}
