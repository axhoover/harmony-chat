//! The LOSSY media event stream from the runner to the app (core-architecture §7.3).
//!
//! The runner hands the app two streams. The STATE stream (an unbounded mpsc of
//! [`EngineEvent`]s) is lossless: a chat message, a membership change or a sync flip
//! is never dropped. The MEDIA stream here carries only the high-rate, call-scoped
//! events, so a GUI that falls behind on video drops stale media instead of delaying
//! chat. Each kind has its own drop policy:
//!
//! - [`EngineEvent::SpeakingChanged`] and [`EngineEvent::PeerRtt`] are STATE about a
//!   participant: only the newest per `(channel, identity)` matters, so a newer one
//!   replaces a queued older one and nothing is ever lost that still matters.
//! - [`EngineEvent::ScreenFrame`]s are an inter-frame H.264 stream per sender: a
//!   P-frame is undecodable without its predecessors. When the queue is over its
//!   budget the oldest sender's frames are cut back to its newest queued KEYFRAME
//!   (or dropped entirely, and that sender's later P-frames are skipped until its
//!   next keyframe), so the app never receives a P-frame whose reference it lost.
//! - Raw [`EngineEvent::MediaFrame`] / [`EngineEvent::MediaLoss`] (already played by
//!   the runner; informational for the app) keep only the newest
//!   [`MAX_RAW_MEDIA_EVENTS`].
//!
//! Every other event belongs on the state stream; [`is_media_event`] is the router.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use harmony_core_types::{ChannelId, IdentityId};
use harmony_engine::EngineEvent;
use tokio::sync::Notify;

/// Total screen-segment bytes the stream holds before it starts dropping.
pub const MAX_QUEUED_SCREEN_BYTES: usize = 32 * 1024 * 1024;
/// Screen segments the stream holds before it starts dropping (~4 s at 30 fps).
pub const MAX_QUEUED_SCREEN_FRAMES: usize = 120;
/// Raw voice/media frame events the stream holds (newest win).
pub const MAX_RAW_MEDIA_EVENTS: usize = 64;

/// True for the events that ride the lossy media stream rather than the state stream.
pub fn is_media_event(event: &EngineEvent) -> bool {
    matches!(
        event,
        EngineEvent::SpeakingChanged { .. }
            | EngineEvent::PeerRtt { .. }
            | EngineEvent::ScreenFrame { .. }
            | EngineEvent::MediaFrame { .. }
            | EngineEvent::MediaLoss { .. }
    )
}

type Key = (ChannelId, IdentityId);

#[derive(Default)]
struct Queue {
    closed: bool,
    speaking: BTreeMap<Key, EngineEvent>,
    rtt: BTreeMap<Key, EngineEvent>,
    screen: VecDeque<(Key, bool, EngineEvent)>,
    screen_bytes: usize,
    /// Senders whose stream lost a frame with no queued keyframe after it: their
    /// P-frames are skipped until the next keyframe.
    resync: HashSet<Key>,
    raw: VecDeque<EngineEvent>,
}

impl Queue {
    fn push(&mut self, event: EngineEvent) {
        match event {
            EngineEvent::SpeakingChanged {
                ref channel,
                ref identity,
                ..
            } => {
                self.speaking
                    .insert((channel.clone(), identity.clone()), event);
            }
            EngineEvent::PeerRtt {
                ref channel,
                ref identity,
                ..
            } => {
                self.rtt.insert((channel.clone(), identity.clone()), event);
            }
            EngineEvent::ScreenFrame {
                ref channel,
                ref sender,
                keyframe,
                ref data,
                ..
            } => {
                let key = (channel.clone(), sender.clone());
                if self.resync.contains(&key) {
                    if !keyframe {
                        return;
                    }
                    self.resync.remove(&key);
                }
                self.screen_bytes = self.screen_bytes.saturating_add(data.len());
                self.screen.push_back((key, keyframe, event));
                self.shed_screen();
            }
            other => {
                self.raw.push_back(other);
                while self.raw.len() > MAX_RAW_MEDIA_EVENTS {
                    self.raw.pop_front();
                }
            }
        }
    }

    /// While over budget, cut the sender of the OLDEST queued frame back to its newest
    /// queued keyframe, or drop all its frames and mark it for re-sync.
    fn shed_screen(&mut self) {
        while self.screen.len() > MAX_QUEUED_SCREEN_FRAMES
            || self.screen_bytes > MAX_QUEUED_SCREEN_BYTES
        {
            let Some((victim, _, _)) = self.screen.front() else {
                return;
            };
            let victim = victim.clone();
            let newest_key = self
                .screen
                .iter()
                .rposition(|(k, keyframe, _)| *k == victim && *keyframe);
            // Keep the victim's frames from its newest keyframe on; drop the rest. If
            // that keyframe is the oldest frame already, keeping it would not shed
            // anything, so drop all of the victim's frames instead.
            let keep_from = newest_key.filter(|&i| i > 0);
            let mut kept = VecDeque::with_capacity(self.screen.len());
            let mut bytes = 0usize;
            for (i, entry) in self.screen.drain(..).enumerate() {
                let drop = entry.0 == victim && keep_from.is_none_or(|from| i < from);
                if !drop {
                    bytes = bytes.saturating_add(frame_len(&entry.2));
                    kept.push_back(entry);
                }
            }
            if keep_from.is_none() {
                self.resync.insert(victim);
            }
            self.screen = kept;
            self.screen_bytes = bytes;
        }
    }

    fn pop(&mut self) -> Option<EngineEvent> {
        if let Some((_, event)) = self.speaking.pop_first() {
            return Some(event);
        }
        if let Some((_, event)) = self.rtt.pop_first() {
            return Some(event);
        }
        if let Some((_, _, event)) = self.screen.pop_front() {
            self.screen_bytes = self.screen_bytes.saturating_sub(frame_len(&event));
            return Some(event);
        }
        self.raw.pop_front()
    }
}

fn frame_len(event: &EngineEvent) -> usize {
    match event {
        EngineEvent::ScreenFrame { data, .. } => data.len(),
        _ => 0,
    }
}

struct Shared {
    queue: Mutex<Queue>,
    notify: Notify,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The runner's end of the media stream. Never blocks; closes the stream on drop.
pub(crate) struct MediaSender {
    shared: Arc<Shared>,
}

impl MediaSender {
    /// Queue one media event under the policy in the module docs.
    pub(crate) fn send(&self, event: EngineEvent) {
        self.shared.lock().push(event);
        self.shared.notify.notify_one();
    }
}

impl Drop for MediaSender {
    fn drop(&mut self) {
        self.shared.lock().closed = true;
        self.shared.notify.notify_one();
    }
}

/// The app's end of the media stream, from [`crate::RunnerHandle::media_events`].
/// Single consumer.
pub struct MediaEvents {
    shared: Arc<Shared>,
}

impl MediaEvents {
    /// The next media event, or `None` once the runner has stopped and the queue is
    /// empty.
    pub async fn recv(&mut self) -> Option<EngineEvent> {
        loop {
            {
                let mut queue = self.shared.lock();
                if let Some(event) = queue.pop() {
                    return Some(event);
                }
                if queue.closed {
                    return None;
                }
            }
            // `notify_one` stores a permit when nobody waits, so a push between the
            // unlock above and this await is not lost.
            self.shared.notify.notified().await;
        }
    }
}

/// A connected media sender/receiver pair.
pub(crate) fn media_stream() -> (MediaSender, MediaEvents) {
    let shared = Arc::new(Shared {
        queue: Mutex::new(Queue::default()),
        notify: Notify::new(),
    });
    (
        MediaSender {
            shared: Arc::clone(&shared),
        },
        MediaEvents { shared },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ch() -> ChannelId {
        ChannelId("c".into())
    }
    fn who(n: u8) -> IdentityId {
        IdentityId([n; 32])
    }
    fn frame(sender: u8, seq: u32, keyframe: bool, len: usize) -> EngineEvent {
        EngineEvent::ScreenFrame {
            channel: ch(),
            sender: who(sender),
            frame_seq: seq,
            keyframe,
            data: vec![0; len],
        }
    }
    fn drain(rx: &mut MediaEvents) -> Vec<EngineEvent> {
        let mut out = Vec::new();
        while let Some(event) = rx.shared.lock().pop() {
            out.push(event);
        }
        out
    }
    fn seqs(events: &[EngineEvent], sender: u8) -> Vec<u32> {
        events
            .iter()
            .filter_map(|e| match e {
                EngineEvent::ScreenFrame {
                    sender: s,
                    frame_seq,
                    ..
                } if *s == who(sender) => Some(*frame_seq),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn routes_only_media_events() {
        assert!(is_media_event(&frame(1, 0, true, 1)));
        assert!(!is_media_event(&EngineEvent::Warning("x".into())));
        assert!(!is_media_event(&EngineEvent::ChannelJoined(ch())));
    }

    #[test]
    fn speaking_and_rtt_keep_the_newest_per_participant() {
        let (tx, mut rx) = media_stream();
        for speaking in [true, false, true] {
            tx.send(EngineEvent::SpeakingChanged {
                channel: ch(),
                identity: who(1),
                speaking,
            });
        }
        for rtt_ms in [10, 20] {
            tx.send(EngineEvent::PeerRtt {
                channel: ch(),
                identity: who(1),
                rtt_ms,
            });
        }
        tx.send(EngineEvent::PeerRtt {
            channel: ch(),
            identity: who(2),
            rtt_ms: 5,
        });
        let got = drain(&mut rx);
        assert_eq!(got.len(), 3);
        assert!(matches!(
            got[0],
            EngineEvent::SpeakingChanged { speaking: true, .. }
        ));
        assert!(matches!(got[1], EngineEvent::PeerRtt { rtt_ms: 20, .. }));
        assert!(matches!(got[2], EngineEvent::PeerRtt { rtt_ms: 5, .. }));
    }

    #[test]
    fn frames_pass_in_order_under_budget() {
        let (tx, mut rx) = media_stream();
        for seq in 0..10 {
            tx.send(frame(1, seq, seq % 5 == 0, 100));
        }
        assert_eq!(seqs(&drain(&mut rx), 1), (0..10).collect::<Vec<_>>());
    }

    #[test]
    fn overflow_cuts_the_oldest_sender_back_to_its_newest_keyframe() {
        let (tx, mut rx) = media_stream();
        // Sender 1: keyframes every 30 frames; overflow by one frame.
        let total = u32::try_from(MAX_QUEUED_SCREEN_FRAMES).unwrap_or(u32::MAX) + 1;
        for seq in 0..total {
            tx.send(frame(1, seq, seq % 30 == 0, 10));
        }
        let got = seqs(&drain(&mut rx), 1);
        // The newest keyframe at or before the end is the last multiple of 30.
        let newest_key = (total - 1) / 30 * 30;
        assert_eq!(got, (newest_key..total).collect::<Vec<_>>());
    }

    #[test]
    fn a_sender_with_no_queued_keyframe_resyncs_at_its_next_keyframe() {
        let (tx, mut rx) = media_stream();
        let cap = u32::try_from(MAX_QUEUED_SCREEN_FRAMES).unwrap_or(u32::MAX);
        // Only the very first frame is a keyframe, so the overflow drops everything.
        for seq in 0..=cap {
            tx.send(frame(1, seq, seq == 0, 10));
        }
        assert!(seqs(&drain(&mut rx), 1).is_empty());
        // P-frames after the loss are skipped; the next keyframe resumes the stream.
        tx.send(frame(1, cap + 1, false, 10));
        tx.send(frame(1, cap + 2, true, 10));
        tx.send(frame(1, cap + 3, false, 10));
        assert_eq!(seqs(&drain(&mut rx), 1), vec![cap + 2, cap + 3]);
    }

    #[test]
    fn overflow_by_bytes_spares_other_senders() {
        let (tx, mut rx) = media_stream();
        let big = MAX_QUEUED_SCREEN_BYTES / 4;
        // Sender 1 arrives first with large P-frames; sender 2 is small.
        tx.send(frame(1, 0, true, big));
        tx.send(frame(2, 0, true, 10));
        for seq in 1..5 {
            tx.send(frame(1, seq, false, big));
        }
        let got = drain(&mut rx);
        assert!(seqs(&got, 1).is_empty(), "sender 1 lost its reference");
        assert_eq!(seqs(&got, 2), vec![0]);
    }

    #[tokio::test]
    async fn recv_waits_for_a_send_and_ends_after_close() {
        let (tx, mut rx) = media_stream();
        let reader = tokio::spawn(async move {
            let first = rx.recv().await;
            let second = rx.recv().await;
            (first.is_some(), second.is_none())
        });
        tokio::task::yield_now().await;
        tx.send(frame(1, 0, true, 1));
        drop(tx);
        let (got_first, then_closed) = reader.await.unwrap_or((false, false));
        assert!(got_first && then_closed);
    }
}
