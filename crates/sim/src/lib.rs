//! A deterministic multi-device simulator for Harmony's message plane
//! (docs/simulator.md).
//!
//! It runs several REAL [`Engine`]s (real MLS, real relay buffer, in-memory
//! stores) for a few accounts, one of them on several linked devices, all in one
//! space. A seeded schedule then drives them through sends, delayed delivery
//! (links interleave; each link is first in, first out unless
//! [`Config::reorder`]), lost frames, offline gaps, catch-up, restarts and
//! self-update commits. Like the runner, a device that reports "behind" or comes
//! back online schedules a catch-up, which runs a few steps later.
//! When the schedule ends the network heals: every device comes back, every frame
//! is delivered and every device catches up from every other. The simulator then
//! checks, for every device, the properties of docs/sync-model.md that the message
//! plane must reach once things settle:
//!
//! - P1 agreement: every device is at the same epoch with the same space context,
//!   and no commit is left pending;
//! - P3 delivery: every op a device sent (and echoed locally) is held by every
//!   device;
//! - P4 convergence: every device holds the same set of ops.
//!
//! The schedule (which action, on which device, which frame is delivered or lost)
//! is a pure function of the seed. The engines themselves use the OS random number
//! generator (MLS key material, nonces), so commit hashes, and with them the
//! winner of a commit conflict, can differ between two runs of one seed. A failing
//! seed is therefore very likely, not certain, to fail again.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use harmony_core_types::{Content, IdentityId, MessageId, Post, SpaceId};
use harmony_engine::{
    Engine, EngineConfig, EngineError, EngineEvent, EngineStep, KeyExchange, RelayInstance,
};
use harmony_identity::{IdentityError, Keystore, PendingDevice};
use harmony_store::MemoryStore;
use tempfile::TempDir;

/// What can stop a simulation before its checks run (a broken SETUP, never a
/// finding: findings are [`Violation`]s).
#[derive(Debug, thiserror::Error)]
pub enum SimError {
    #[error("engine: {0}")]
    Engine(#[from] EngineError),
    #[error("identity: {0}")]
    Identity(#[from] IdentityError),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("setup: {0}")]
    Setup(String),
}

/// How likely each action is, relative to the others (weights, not percentages).
#[derive(Clone, Debug)]
pub struct Weights {
    /// A device posts a message.
    pub send: u32,
    /// One frame in flight is delivered (picked at random, so frames reorder).
    pub deliver: u32,
    /// A device goes offline: frames sent to it while it is away are lost.
    pub offline: u32,
    /// An offline device comes back (without catching up yet).
    pub online: u32,
    /// A device asks every online device for what it missed.
    pub catch_up: u32,
    /// A device restarts from its store (its in-memory state is lost).
    pub restart: u32,
    /// A device stages a self-update commit (a new epoch).
    pub commit: u32,
    /// Time passes and every online device ticks.
    pub tick: u32,
}

impl Default for Weights {
    fn default() -> Self {
        Self {
            send: 20,
            deliver: 40,
            offline: 3,
            online: 4,
            catch_up: 6,
            restart: 2,
            commit: 2,
            tick: 8,
        }
    }
}

/// One simulated configuration (docs/sync-model.md §5's dimensions that the
/// message plane exercises).
#[derive(Clone, Debug)]
pub struct Config {
    /// Accounts in the space (at least 1).
    pub accounts: usize,
    /// Extra linked devices of the first account (the founder).
    pub linked: usize,
    /// Scheduled actions before the network heals.
    pub steps: usize,
    /// Per-thousand chance that one copy of a broadcast is lost on its way.
    pub drop_permille: u32,
    /// Deliver frames in any order. When false each link (sender, receiver)
    /// stays first in, first out, as one QUIC connection is; links still
    /// interleave.
    pub reorder: bool,
    /// Make a device that missed a frame catch up before it next posts, so a
    /// post never acknowledges a frame its sender lacks (keeps the known gap
    /// F2b out of a run, to see what else fails).
    pub catch_up_before_send: bool,
    /// Action weights.
    pub weights: Weights,
    /// The engines' configuration (settle windows, relay TTL).
    pub engine: EngineConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            accounts: 3,
            linked: 1,
            steps: 120,
            drop_permille: 100,
            reorder: false,
            catch_up_before_send: false,
            weights: Weights::default(),
            engine: EngineConfig {
                settle_window_ms: 5_000,
                passive_settle_window_ms: 1_000,
                relay_enabled: true,
                ..EngineConfig::default()
            },
        }
    }
}

/// A property that did not hold once the network settled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Violation {
    /// P1: devices disagree on the epoch.
    EpochsDiffer(BTreeMap<String, Option<u64>>),
    /// P1: devices disagree on the space context.
    ContextsDiffer(Vec<String>),
    /// P1: a commit is still pending after the network settled.
    CommitStillPending(String),
    /// P1: devices sit in different groups (their epoch authenticators differ),
    /// listed by group. Usually the same epoch number on both sides of a fork.
    Forked(Vec<Vec<String>>),
    /// P3: an op its sender saw sent is missing on some devices.
    OpLost {
        op: String,
        sent_by: String,
        missing_on: Vec<String>,
    },
    /// P4: two devices hold different sets of ops.
    HistoriesDiffer {
        a: String,
        b: String,
        only_a: usize,
        only_b: usize,
    },
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Violation::EpochsDiffer(e) => write!(f, "P1: epochs differ: {e:?}"),
            Violation::ContextsDiffer(d) => write!(f, "P1: space contexts differ on {d:?}"),
            Violation::CommitStillPending(d) => write!(f, "P1: commit still pending on {d}"),
            Violation::Forked(groups) => write!(f, "P1: forked into groups {groups:?}"),
            Violation::OpLost {
                op,
                sent_by,
                missing_on,
            } => write!(f, "P3: op {op} sent by {sent_by} missing on {missing_on:?}"),
            Violation::HistoriesDiffer {
                a,
                b,
                only_a,
                only_b,
            } => write!(
                f,
                "P4: histories differ: {only_a} ops only on {a}, {only_b} only on {b}"
            ),
        }
    }
}

/// The outcome of one simulated run.
#[derive(Debug)]
pub struct Report {
    pub seed: u64,
    pub violations: Vec<Violation>,
    /// Every scheduled action and notable event, in order.
    pub trace: Vec<String>,
    /// How many ops were sent and echoed.
    pub sent: usize,
}

impl Report {
    /// Whether every property held.
    pub fn passed(&self) -> bool {
        self.violations.is_empty()
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "seed {} ({} ops sent): {} violation(s)",
            self.seed,
            self.sent,
            self.violations.len()
        )?;
        for v in &self.violations {
            writeln!(f, "  {v}")?;
        }
        let full = std::env::var_os("SIM_FULL_TRACE").is_some();
        let skip = if full {
            0
        } else {
            self.trace.len().saturating_sub(80)
        };
        writeln!(
            f,
            "trace ({} of {} lines; SIM_FULL_TRACE=1 for all):",
            self.trace.len() - skip,
            self.trace.len()
        )?;
        for line in &self.trace[skip..] {
            writeln!(f, "  {line}")?;
        }
        Ok(())
    }
}

/// Run one configuration under one seed and check it.
pub fn run(config: &Config, seed: u64) -> Result<Report, SimError> {
    let mut world = Sim::new(config.clone(), seed)?;
    world.run_schedule()?;
    world.heal()?;
    let violations = world.check()?;
    Ok(Report {
        seed,
        violations,
        trace: world.trace,
        sent: world.sent.len(),
    })
}

/// How long the healed network runs at least, so that repairs driven by
/// acknowledgements and resends (minutes apart) get their turn.
const HEAL_MIN_MS: u64 = 180_000;

/// SplitMix64: a tiny, well-mixed, seedable generator, so the schedule is a pure
/// function of the seed with no extra dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in `0..n` (`n > 0`).
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    fn below_usize(&mut self, n: usize) -> usize {
        usize::try_from(self.below(n as u64)).unwrap_or(0)
    }
}

struct Device {
    label: String,
    account: IdentityId,
    engine: Option<Engine<MemoryStore>>,
    online: bool,
    /// The keystore file lives here; certifying rewrites it.
    _dir: TempDir,
}

/// A broadcast copy on its way to one device.
struct Packet {
    from: usize,
    to: usize,
    frame: Vec<u8>,
}

#[derive(Clone, Copy, Debug)]
enum Action {
    Send,
    Deliver,
    Offline,
    Online,
    CatchUp,
    Restart,
    Commit,
    Tick,
}

/// A simulated space. [`run`] drives it from a seed; directed tests drive it
/// step by step to reproduce one situation exactly.
pub struct Sim {
    config: Config,
    rng: Rng,
    now: u64,
    space: SpaceId,
    devices: Vec<Device>,
    packets: Vec<Packet>,
    /// Every op a device sent and echoed: (id, sender device).
    sent: Vec<(MessageId, usize)>,
    trace: Vec<String>,
    /// Lose copies of broadcasts (off while healing).
    lossy: bool,
    /// Devices that missed a frame since their last catch-up.
    missed: BTreeSet<usize>,
    /// Catch-ups the runner has scheduled (on "behind" and on reconnect); each
    /// runs at a random later step, as the runner's do.
    scheduled: BTreeSet<usize>,
    next_instance: u64,
    texts: u64,
}

impl Sim {
    /// Set up the accounts and devices of `config`, all in one space at one epoch.
    pub fn new(config: Config, seed: u64) -> Result<Self, SimError> {
        if config.accounts == 0 {
            return Err(SimError::Setup("at least one account".into()));
        }
        let mut world = Sim {
            config,
            rng: Rng(seed),
            now: 1_000,
            space: SpaceId::from_label("sim"),
            devices: Vec::new(),
            packets: Vec::new(),
            sent: Vec::new(),
            trace: Vec::new(),
            lossy: false,
            missed: BTreeSet::new(),
            scheduled: BTreeSet::new(),
            next_instance: 1,
            texts: 0,
        };
        for a in 0..world.config.accounts {
            world.new_account(&format!("acct{a}"))?;
        }
        for l in 0..world.config.linked {
            world.link_device(0, &format!("acct0.dev{}", l + 1))?;
        }
        world.found_space()?;
        world.lossy = true;
        Ok(world)
    }

    fn instance(&mut self) -> RelayInstance {
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&self.next_instance.to_be_bytes());
        self.next_instance += 1;
        RelayInstance(bytes)
    }

    fn new_account(&mut self, label: &str) -> Result<(), SimError> {
        let dir = tempfile::tempdir()?;
        let keystore = Keystore::create(dir.path().join("keystore.json"), label, "pw")?;
        let account = keystore.identity();
        let instance = self.instance();
        let engine = Engine::new(
            keystore,
            MemoryStore::new(),
            self.config.engine.clone(),
            instance,
        )?;
        self.devices.push(Device {
            label: label.to_string(),
            account,
            engine: Some(engine),
            online: true,
            _dir: dir,
        });
        Ok(())
    }

    /// Link a new device to the account of device `primary` (the linking flow's
    /// engine half: certify, then build the keystore from the record and root).
    fn link_device(&mut self, primary: usize, label: &str) -> Result<(), SimError> {
        let pending = PendingDevice::generate();
        let now = self.now;
        let (record, grant, account) = {
            let engine = self.engine(primary)?;
            engine.certify_device(pending.public_key(), label, now)?;
            (
                engine.keystore().account().to_record(),
                engine.keystore().grant_root(),
                engine.identity().clone(),
            )
        };
        let dir = tempfile::tempdir()?;
        let keystore = pending.finish(
            dir.path().join("keystore.json"),
            label,
            "pw",
            &record,
            grant,
        )?;
        let instance = self.instance();
        let engine = Engine::new(
            keystore,
            MemoryStore::new(),
            self.config.engine.clone(),
            instance,
        )?;
        self.devices.push(Device {
            label: label.to_string(),
            account,
            engine: Some(engine),
            online: true,
            _dir: dir,
        });
        Ok(())
    }

    /// Device 0 founds the space and adds every other device, one finalized add
    /// at a time, over a lossless network.
    fn found_space(&mut self) -> Result<(), SimError> {
        let space = self.space.clone();
        let step = self.engine(0)?.create_space(&space, "sim")?;
        self.emit(0, step);
        for d in 1..self.devices.len() {
            let published = self.engine(d)?.publish_key_package(&space)?;
            let kp = published
                .key_exchange()
                .into_iter()
                .find_map(|k| match k {
                    KeyExchange::KeyPackage { bytes, .. } => Some(bytes.clone()),
                    _ => None,
                })
                .ok_or_else(|| SimError::Setup("no key package".into()))?;
            let now = self.now;
            let step = self.engine(0)?.add_member(&space, &kp, now)?;
            self.emit(0, step);
            self.flush()?;
            self.now += self.config.engine.settle_window_ms + 1;
            let now = self.now;
            let finalized = self.engine(0)?.tick(now)?;
            let welcome = finalized
                .key_exchange()
                .into_iter()
                .find_map(|k| match k {
                    KeyExchange::Welcome { bytes, .. } => Some(bytes.clone()),
                    _ => None,
                })
                .ok_or_else(|| SimError::Setup(format!("no welcome for device {d}")))?;
            self.emit(0, finalized);
            let joined = self.engine(d)?.join_from_welcome(&space, &welcome, now)?;
            self.emit(d, joined);
            self.flush()?;
            self.tick_all()?;
            self.flush()?;
        }
        let epochs: Vec<_> = (0..self.devices.len())
            .map(|d| self.engine_ref(d).map(|e| e.epoch(&space)))
            .collect::<Result<_, _>>()?;
        if epochs.iter().any(|e| *e != epochs[0]) {
            return Err(SimError::Setup(format!(
                "setup left devices on different epochs: {epochs:?}"
            )));
        }
        self.log(format!(
            "setup: {} devices at epoch {:?}",
            self.devices.len(),
            epochs[0]
        ));
        Ok(())
    }

    fn engine(&mut self, d: usize) -> Result<&mut Engine<MemoryStore>, SimError> {
        self.devices
            .get_mut(d)
            .and_then(|dev| dev.engine.as_mut())
            .ok_or_else(|| SimError::Setup(format!("device {d} has no engine")))
    }

    fn engine_ref(&self, d: usize) -> Result<&Engine<MemoryStore>, SimError> {
        self.devices
            .get(d)
            .and_then(|dev| dev.engine.as_ref())
            .ok_or_else(|| SimError::Setup(format!("device {d} has no engine")))
    }

    fn log(&mut self, line: String) {
        self.trace.push(format!("[t={}] {line}", self.now));
    }

    /// " (epoch N, group abcd)" for commit lines: the group is the first bytes
    /// of the epoch authenticator, so the trace shows a fork as it happens.
    fn group_tag(&self, d: usize) -> String {
        let Ok(engine) = self.engine_ref(d) else {
            return String::new();
        };
        match (
            engine.epoch(&self.space),
            engine.epoch_authenticator(&self.space),
        ) {
            (Some(epoch), Some(auth)) => {
                let tag: String = auth.iter().take(2).map(|b| format!("{b:02x}")).collect();
                format!(" (epoch {epoch}, group {tag})")
            }
            _ => String::new(),
        }
    }

    fn label(&self, d: usize) -> String {
        self.devices
            .get(d)
            .map(|dev| dev.label.clone())
            .unwrap_or_else(|| format!("#{d}"))
    }

    /// Put every broadcast of `step` (made by device `from`) in flight to every
    /// other ONLINE device. A device that is offline misses it, as on gossip;
    /// while lossy, each copy is lost with `drop_permille`.
    fn emit(&mut self, from: usize, step: EngineStep) {
        for event in &step.events {
            let note = match event {
                EngineEvent::Warning(w) => Some(format!("warning: {w}")),
                EngineEvent::Dropped { reason, .. } => Some(format!("dropped: {reason}")),
                EngineEvent::CommitFinalized { .. } => Some("commit finalized".to_string()),
                EngineEvent::MembershipChanged { .. } | EngineEvent::SpaceContextChanged { .. } => {
                    Some("applied a commit".to_string())
                }
                EngineEvent::CommitRejected { .. } => Some("commit lost its epoch".to_string()),
                EngineEvent::BehindDetected { target_epoch, .. } => {
                    Some(format!("behind, saw epoch {target_epoch}"))
                }
                EngineEvent::MessageSendFailed { .. } => Some("send failed".to_string()),
                _ => None,
            };
            if let Some(note) = note {
                let tag = if note.starts_with("commit") || note.starts_with("applied") {
                    self.group_tag(from)
                } else {
                    String::new()
                };
                let line = format!("{}: {note}{tag}", self.label(from));
                self.log(line);
            }
            if matches!(event, EngineEvent::BehindDetected { .. }) {
                // The frame was not read: it counts as missed until a catch-up.
                self.scheduled.insert(from);
                self.missed.insert(from);
            }
        }
        for out in step.outbound() {
            if out.space != self.space {
                continue;
            }
            for to in 0..self.devices.len() {
                if to == from {
                    continue;
                }
                if !self.devices[to].online
                    || (self.lossy && self.rng.below(1000) < u64::from(self.config.drop_permille))
                {
                    self.missed.insert(to);
                    continue;
                }
                self.packets.push(Packet {
                    from,
                    to,
                    frame: out.frame.clone(),
                });
            }
        }
    }

    /// Deliver packet `i` (if its target is still online).
    fn deliver(&mut self, i: usize) -> Result<(), SimError> {
        let packet = self.packets.remove(i);
        if !self.devices[packet.to].online {
            return Ok(());
        }
        let sender = self.devices[packet.from].account.clone();
        let space = self.space.clone();
        let now = self.now;
        match self
            .engine(packet.to)?
            .handle_inbound(&space, &sender, &packet.frame, now)
        {
            Ok(step) => self.emit(packet.to, step),
            Err(e) => {
                let line = format!(
                    "{} -> {}: frame refused: {e}",
                    self.label(packet.from),
                    self.label(packet.to)
                );
                self.log(line);
            }
        }
        Ok(())
    }

    /// Deliver everything in flight, oldest first, until nothing is left.
    fn flush(&mut self) -> Result<(), SimError> {
        let mut guard = 0;
        while !self.packets.is_empty() {
            self.deliver(0)?;
            guard += 1;
            if guard > 100_000 {
                return Err(SimError::Setup("frames never stop flowing".into()));
            }
        }
        Ok(())
    }

    fn tick_all(&mut self) -> Result<(), SimError> {
        let now = self.now;
        for d in 0..self.devices.len() {
            if !self.devices[d].online {
                continue;
            }
            match self.engine(d)?.tick(now) {
                Ok(step) => self.emit(d, step),
                Err(e) => {
                    let line = format!("{}: tick failed: {e}", self.label(d));
                    self.log(line);
                }
            }
        }
        Ok(())
    }

    /// Device `r` asks every other online device for what it missed, over the
    /// direct carrier, following each responder's `more` window by window.
    fn catch_up(&mut self, r: usize) -> Result<(), SimError> {
        let space = self.space.clone();
        self.missed.remove(&r);
        let request = self.engine_ref(r)?.request_catch_up(&space)?;
        let Some(frame) = request.outbound().first().map(|o| o.frame.clone()) else {
            return Ok(());
        };
        for p in 0..self.devices.len() {
            if p == r || !self.devices[p].online {
                continue;
            }
            let mut ask = frame.clone();
            for _ in 0..64 {
                let batch = match self.engine_ref(p)?.answer_catch_up(&space, &ask) {
                    Ok(Some(batch)) => batch,
                    Ok(None) => break,
                    Err(e) => {
                        let line = format!("{} answering {}: {e}", self.label(p), self.label(r));
                        self.log(line);
                        break;
                    }
                };
                let now = self.now;
                match self.engine(r)?.apply_catch_up(&space, &batch, now) {
                    Ok(applied) => {
                        self.emit(r, applied.step);
                        match applied.follow_up {
                            Some(next) => ask = next,
                            None => break,
                        }
                    }
                    Err(e) => {
                        let line = format!(
                            "{} applying batch from {}: {e}",
                            self.label(r),
                            self.label(p)
                        );
                        self.log(line);
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    /// How many devices there are (device 0 founded the space; linked devices
    /// of account 0 come after the other accounts).
    pub fn devices(&self) -> usize {
        self.devices.len()
    }

    /// Device `d` posts a message; returns its id once echoed.
    pub fn send(&mut self, d: usize) -> Result<Option<MessageId>, SimError> {
        let before = self.sent.len();
        self.act(Action::Send, d)?;
        Ok(self.sent.get(before).map(|(id, _)| id.clone()))
    }

    /// Deliver, oldest first, every frame in flight that `pick(from, to)` selects.
    pub fn deliver_where(&mut self, pick: impl Fn(usize, usize) -> bool) -> Result<(), SimError> {
        while let Some(i) = self.packets.iter().position(|p| pick(p.from, p.to)) {
            self.deliver(i)?;
        }
        Ok(())
    }

    /// Lose every frame in flight that `pick(from, to)` selects.
    pub fn lose_where(&mut self, pick: impl Fn(usize, usize) -> bool) {
        self.packets.retain(|p| !pick(p.from, p.to));
    }

    /// Device `d` catches up from every other online device.
    pub fn catch_up_from_all(&mut self, d: usize) -> Result<(), SimError> {
        self.catch_up(d)
    }

    /// Device `d` stages a self-update commit.
    pub fn self_update(&mut self, d: usize) -> Result<(), SimError> {
        self.act(Action::Commit, d)
    }

    /// Let `ms` pass and tick every online device.
    pub fn advance(&mut self, ms: u64) -> Result<(), SimError> {
        self.now += ms;
        self.tick_all()
    }

    /// The settle window of the engines' configuration.
    pub fn settle_window_ms(&self) -> u64 {
        self.config.engine.settle_window_ms
    }

    /// Restart device `d` from its store.
    pub fn restart_device(&mut self, d: usize) -> Result<(), SimError> {
        self.restart(d)
    }

    /// Take device `d` off or on the network (coming back schedules a catch-up).
    pub fn set_online(&mut self, d: usize, online: bool) -> Result<(), SimError> {
        let action = if online {
            Action::Online
        } else {
            Action::Offline
        };
        self.act(action, d)
    }

    /// How many different groups the devices sit in (1 when none is split
    /// off; a fork keeps the epoch number but not the epoch authenticator).
    pub fn groups(&self) -> Result<usize, SimError> {
        let mut seen = BTreeSet::new();
        for d in 0..self.devices.len() {
            seen.insert(self.engine_ref(d)?.epoch_authenticator(&self.space));
        }
        Ok(seen.len())
    }

    /// Whether device `d` holds op `id`.
    pub fn holds(&self, d: usize, id: &MessageId) -> Result<bool, SimError> {
        Ok(self
            .engine_ref(d)?
            .history(&self.space)?
            .iter()
            .any(|m| &m.id == id))
    }

    /// Heal the network and check every property.
    pub fn settle_and_check(&mut self) -> Result<Vec<Violation>, SimError> {
        self.heal()?;
        self.check()
    }

    /// The trace so far.
    pub fn trace(&self) -> &[String] {
        &self.trace
    }

    fn pick_action(&mut self) -> Action {
        let w = &self.config.weights;
        let table = [
            (Action::Send, w.send),
            (Action::Deliver, w.deliver),
            (Action::Offline, w.offline),
            (Action::Online, w.online),
            (Action::CatchUp, w.catch_up),
            (Action::Restart, w.restart),
            (Action::Commit, w.commit),
            (Action::Tick, w.tick),
        ];
        let total: u64 = table.iter().map(|(_, w)| u64::from(*w)).sum();
        let mut roll = self.rng.below(total);
        for (action, weight) in table {
            let weight = u64::from(weight);
            if roll < weight {
                return action;
            }
            roll -= weight;
        }
        Action::Tick
    }

    /// Each scheduled catch-up of an online device runs now with probability 1/2.
    fn run_scheduled_catch_ups(&mut self) -> Result<(), SimError> {
        let due: Vec<usize> = self.scheduled.iter().copied().collect();
        for d in due {
            if self.devices[d].online && self.rng.below(2) == 0 {
                self.scheduled.remove(&d);
                let line = format!("{} catches up (scheduled)", self.label(d));
                self.log(line);
                self.catch_up(d)?;
            }
        }
        Ok(())
    }

    fn run_schedule(&mut self) -> Result<(), SimError> {
        for _ in 0..self.config.steps {
            self.now += 50 + self.rng.below(400);
            self.run_scheduled_catch_ups()?;
            let action = self.pick_action();
            let d = self.rng.below_usize(self.devices.len());
            self.act(action, d)?;
        }
        Ok(())
    }

    fn act(&mut self, action: Action, d: usize) -> Result<(), SimError> {
        let space = self.space.clone();
        let now = self.now;
        let who = self.label(d);
        match action {
            Action::Send => {
                if !self.devices[d].online {
                    return Ok(());
                }
                if self.config.catch_up_before_send {
                    // Everything on its way to `d` arrives first, then what it
                    // missed: its post then acknowledges only what it holds.
                    self.deliver_where(|_, to| to == d)?;
                    if self.missed.contains(&d) {
                        self.log(format!("{who} catches up before posting"));
                        self.catch_up(d)?;
                    }
                }
                self.texts += 1;
                let content = Content::Post(Post {
                    text: format!("m{} from {who}", self.texts),
                    ..Post::default()
                });
                match self.engine(d)?.send_op(&space, content, None, now) {
                    Ok(step) => {
                        let id = step.events.iter().find_map(|e| match e {
                            EngineEvent::MessageReceived(m) => Some(m.id.clone()),
                            _ => None,
                        });
                        match id {
                            Some(id) => {
                                let epoch = self.engine_ref(d)?.epoch(&space);
                                let held = if self.engine_ref(d)?.is_syncing(&space) {
                                    ", held until synced"
                                } else {
                                    ""
                                };
                                self.log(format!(
                                    "{who} sends m{} ({}) at epoch {epoch:?}{held}",
                                    self.texts,
                                    short(&id)
                                ));
                                self.sent.push((id, d));
                            }
                            None => self.log(format!("{who} send m{}: no local echo", self.texts)),
                        }
                        self.emit(d, step);
                    }
                    Err(e) => self.log(format!("{who} send refused: {e}")),
                }
            }
            Action::Deliver => {
                if !self.packets.is_empty() {
                    let mut i = self.rng.below_usize(self.packets.len());
                    if !self.config.reorder {
                        // The oldest frame on the picked frame's link.
                        let (from, to) = (self.packets[i].from, self.packets[i].to);
                        i = self
                            .packets
                            .iter()
                            .position(|p| p.from == from && p.to == to)
                            .unwrap_or(i);
                    }
                    self.deliver(i)?;
                }
            }
            Action::Offline => {
                if self.devices[d].online {
                    self.devices[d].online = false;
                    self.packets.retain(|p| p.to != d);
                    self.missed.insert(d);
                    self.log(format!("{who} goes offline"));
                }
            }
            Action::Online => {
                if !self.devices[d].online {
                    self.devices[d].online = true;
                    self.scheduled.insert(d);
                    self.log(format!("{who} comes back"));
                }
            }
            Action::CatchUp => {
                if self.devices[d].online {
                    self.log(format!("{who} catches up"));
                    self.catch_up(d)?;
                }
            }
            Action::Restart => {
                self.log(format!("{who} restarts"));
                self.restart(d)?;
            }
            Action::Commit => {
                if !self.devices[d].online {
                    return Ok(());
                }
                match self.engine(d)?.self_update(&space, now) {
                    Ok(step) => {
                        self.log(format!("{who} stages a self-update"));
                        self.emit(d, step);
                    }
                    Err(e) => self.log(format!("{who} self-update refused: {e}")),
                }
            }
            Action::Tick => {
                self.now += self.rng.below(self.config.engine.settle_window_ms);
                self.tick_all()?;
            }
        }
        Ok(())
    }

    /// Rebuild device `d`'s engine from its keystore and store, as an app restart
    /// does: memory is lost, the store is kept, and the relay run is new.
    fn restart(&mut self, d: usize) -> Result<(), SimError> {
        let engine = self.devices[d]
            .engine
            .take()
            .ok_or_else(|| SimError::Setup(format!("device {d} has no engine")))?;
        let (keystore, store) = engine.into_parts();
        let instance = self.instance();
        let engine = Engine::new(keystore, store, self.config.engine.clone(), instance)?;
        self.devices[d].engine = Some(engine);
        self.packets.retain(|p| p.to != d);
        self.missed.insert(d);
        self.scheduled.insert(d);
        Ok(())
    }

    /// Heal the network: everyone online, nothing lost, time passes, every frame
    /// is delivered and every device catches up from every other, until a round
    /// changes nothing.
    fn heal(&mut self) -> Result<(), SimError> {
        self.lossy = false;
        for dev in &mut self.devices {
            dev.online = true;
        }
        self.log("network heals".into());
        let mut last = None;
        let start = self.now;
        for _ in 0..60 {
            self.now += self.config.engine.settle_window_ms + 1;
            self.tick_all()?;
            self.flush()?;
            for d in 0..self.devices.len() {
                self.catch_up(d)?;
                self.flush()?;
            }
            let fingerprint = self.fingerprint()?;
            // Repairs that wait on acknowledgements need minutes, not rounds.
            if last.as_ref() == Some(&fingerprint) && self.now - start >= HEAL_MIN_MS {
                return Ok(());
            }
            last = Some(fingerprint);
        }
        self.log("did not settle within 60 rounds".into());
        Ok(())
    }

    #[allow(clippy::type_complexity)]
    fn fingerprint(&self) -> Result<Vec<(Option<u64>, bool, usize)>, SimError> {
        (0..self.devices.len())
            .map(|d| {
                let e = self.engine_ref(d)?;
                Ok((
                    e.epoch(&self.space),
                    e.has_pending_commit(&self.space),
                    e.history(&self.space)?.len(),
                ))
            })
            .collect()
    }

    fn check(&self) -> Result<Vec<Violation>, SimError> {
        let mut violations = Vec::new();
        let n = self.devices.len();

        // P1: one epoch, one context, nothing pending.
        let epochs: BTreeMap<String, Option<u64>> = (0..n)
            .map(|d| Ok((self.label(d), self.engine_ref(d)?.epoch(&self.space))))
            .collect::<Result<_, SimError>>()?;
        let first = epochs.values().next().copied().flatten();
        if epochs.values().any(|e| *e != first || e.is_none()) {
            violations.push(Violation::EpochsDiffer(epochs));
        }
        // Same epoch number, different group: a fork (DEFERRED.md #6).
        let groups: BTreeMap<Vec<u8>, Vec<String>> = (0..n).try_fold(
            BTreeMap::new(),
            |mut acc: BTreeMap<Vec<u8>, Vec<String>>, d| {
                let key = self
                    .engine_ref(d)?
                    .epoch_authenticator(&self.space)
                    .unwrap_or_default();
                acc.entry(key).or_default().push(self.label(d));
                Ok::<_, SimError>(acc)
            },
        )?;
        if groups.len() > 1 {
            violations.push(Violation::Forked(groups.into_values().collect()));
        }
        let reference = self.engine_ref(0)?.space_context(&self.space);
        let differ: Vec<String> = (1..n)
            .filter(|&d| {
                self.engine_ref(d)
                    .map(|e| e.space_context(&self.space) != reference)
                    .unwrap_or(true)
            })
            .map(|d| self.label(d))
            .collect();
        if !differ.is_empty() {
            violations.push(Violation::ContextsDiffer(differ));
        }
        for d in 0..n {
            if self.engine_ref(d)?.has_pending_commit(&self.space) {
                violations.push(Violation::CommitStillPending(self.label(d)));
            }
        }

        // P3 and P4: who holds which ops.
        let held: Vec<BTreeSet<MessageId>> = (0..n)
            .map(|d| {
                Ok(self
                    .engine_ref(d)?
                    .history(&self.space)?
                    .into_iter()
                    .map(|m| m.id)
                    .collect())
            })
            .collect::<Result<_, SimError>>()?;
        for (id, by) in &self.sent {
            let missing_on: Vec<String> = (0..n)
                .filter(|&d| !held[d].contains(id))
                .map(|d| self.label(d))
                .collect();
            if !missing_on.is_empty() {
                violations.push(Violation::OpLost {
                    op: short(id),
                    sent_by: self.label(*by),
                    missing_on,
                });
            }
        }
        for d in 1..n {
            if held[d] != held[0] {
                violations.push(Violation::HistoriesDiffer {
                    a: self.label(0),
                    b: self.label(d),
                    only_a: held[0].difference(&held[d]).count(),
                    only_b: held[d].difference(&held[0]).count(),
                });
            }
        }
        Ok(violations)
    }
}

/// The first bytes of an op id, for readable traces.
fn short(id: &MessageId) -> String {
    format!("{id:?}").chars().take(18).collect()
}
