//! How much time and memory does holding a space's WHOLE history cost the app?
//!
//! Run: `cargo run --release -p harmony-model --example fold_perf -- [N ...]`
//! (default 10000 100000 1000000). For each N it builds N synthetic ops (90% posts,
//! 10% reactions), then reports the resident memory of the op list, the time and
//! memory of `SpaceModel::build` (what the app does per space at startup), and the
//! cost of one incremental `apply`. Not part of the test suite.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Instant;

use harmony_core_types::{
    Content, EmojiRef, IdentityId, Message, MessageId, Post, Reaction, ReactionOp, SendTime,
    SpaceId,
};
use harmony_model::SpaceModel;

/// Resident set size in KiB (`VmRSS` in `/proc/self/status`); 0 where unavailable.
fn rss_kb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|l| {
                l.strip_prefix("VmRSS:")
                    .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
            })
        })
        .unwrap_or(0)
}

fn id(i: u64) -> MessageId {
    let mut b = [0u8; 32];
    b[..8].copy_from_slice(&i.to_be_bytes());
    MessageId(b)
}

fn op(i: u64) -> Message {
    let content = if i % 10 == 9 {
        Content::Reaction(Reaction {
            target: id(i - 1),
            emoji: EmojiRef::Unicode("👍".into()),
            op: ReactionOp::Add,
        })
    } else {
        Content::Post(Post::text(format!(
            "history message {i} with a normal length, about eighty bytes of body text"
        )))
    };
    Message {
        id: id(i),
        space: SpaceId("general".into()),
        author: IdentityId([(i % 50) as u8; 32]),
        time: SendTime {
            logical: i + 1,
            wall_clock_ms: 1_000 + i,
        },
        content,
        lifetime_ms: None,
    }
}

fn main() {
    let sizes: Vec<u64> = std::env::args()
        .skip(1)
        .filter_map(|s| s.parse().ok())
        .collect();
    let sizes = if sizes.is_empty() {
        vec![10_000, 100_000, 1_000_000]
    } else {
        sizes
    };
    println!(
        "{:>9} {:>12} {:>12} {:>12} {:>12} {:>12}",
        "ops", "list MiB", "build ms", "model MiB", "B/op total", "apply us"
    );
    for n in sizes {
        let r0 = rss_kb();
        let list: Vec<Message> = (0..n).map(op).collect();
        let r1 = rss_kb();
        let t = Instant::now();
        let mut model = SpaceModel::build(&list);
        let build = t.elapsed();
        let r2 = rss_kb();
        let t = Instant::now();
        for i in 0..1_000 {
            std::hint::black_box(model.apply(&op(n + i)));
        }
        let apply = t.elapsed();
        println!(
            "{:>9} {:>12.1} {:>12.1} {:>12.1} {:>12} {:>12.2}",
            n,
            (r1 - r0) as f64 / 1024.0,
            build.as_secs_f64() * 1e3,
            (r2.saturating_sub(r1)) as f64 / 1024.0,
            (r2 - r0) * 1024 / n,
            apply.as_secs_f64() * 1e6 / 1_000.0
        );
        drop(model);
        drop(list);
    }
}
