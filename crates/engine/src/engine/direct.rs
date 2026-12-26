//! Direct messages between two accounts that share a space (docs/direct-messages.md).
//!
//! A conversation is its own MLS group (an engine space whose context names its
//! accounts, [`SpaceContext::direct`](harmony_core_types::SpaceContext::direct)),
//! holding every device of both accounts; a note to self is the same with one
//! account. It has no gossip topic of its own: every frame of it rides an
//! ENVELOPE on up to [`MAX_DIRECT_ROUTES`] spaces both accounts are in, so the
//! members of those spaces carry it (live, and in their store-and-forward buffer
//! for whoever is offline). With no shared space left the conversation pauses:
//! its frames wait in an outbox until there is one again.
//!
//! ```text
//! envelope  = [1] ‖ postcard(Envelope { epoch, proof, lane })          (after TAG_DIRECT)
//! proof     = BLAKE3-keyed(carrier key of the route space at `epoch`,
//!                          "harmony-direct-proof:v1" ‖ route ‖ epoch ‖ postcard(lane))
//! lane      = Request(direct seal)                       first contact, sibling notices
//!           | Conversation { tag, body }
//! tag       = BLAKE3-keyed(derive("…tag v1", K), route ‖ day)[..16]   K: conversation key
//! body      = XChaCha20-Poly1305_{derive("…body v1", K)}(inner ; "harmony-direct-body:v1" ‖ route ‖ tag)
//! inner     = [1] ‖ postcard(DirectInner) ‖ zero padding to a multiple of 256
//! ```
//!
//! - **Carriers** check the proof (only members of the route space hold its carrier
//!   key, so outsiders cannot fill the buffers) and buffer the envelope in the
//!   relay's direct lane. The proof does not say WHICH member sent it.
//! - **First contact** is a REQUEST sealed to the recipient's devices' leaf keys in
//!   the route space (`SpaceGroup::seal_direct`), signed by the sender's device. It
//!   carries the conversation id and key K (chosen by the requester), its
//!   KeyPackage and up to [`MAX_REQUEST_ITEMS`] first messages. Accepting creates the
//!   group, adds the requester and sends the Welcome on the conversation's lane.
//! - **Linked devices** learn a conversation from a SIBLING notice (sealed the same
//!   way to their own leaf) and ask to join with a KeyPackage on the conversation's
//!   lane; a device of the SAME account adds them.
//! - The tag changes every UTC day and with the route, so a carrier cannot follow
//!   one conversation for long or across spaces. A receiver tries the tags of the
//!   last [`TAG_DAYS`] days (the direct lane keeps an envelope 14 days).
//!
//! Requests need the sender to hold `SEND_DIRECT_MESSAGES` in the route space, and
//! the host's [`DirectPolicy`] (blocked accounts, spaces closed to requests) is
//! applied before anything is shown.

use super::*;
use harmony_core_types::{DirectParties, Permissions};
use harmony_relay::frame_direct;
use harmony_store::MembershipSlot;

/// The most shared spaces one frame of a conversation rides at once.
pub const MAX_DIRECT_ROUTES: usize = 3;
/// The most messages a request carries before it is accepted.
pub const MAX_REQUEST_ITEMS: usize = 5;
/// The most bytes (encoded content) those messages may hold together.
pub const MAX_REQUEST_ITEM_BYTES: usize = 16 * 1024;
const HOUR_MS: u64 = 60 * 60 * 1000;
const DAY_MS: u64 = 24 * HOUR_MS;
/// How often an unanswered request is sent again.
pub const REQUEST_RESEND_MS: u64 = 6 * HOUR_MS;
/// How long a request stays: a received one is dropped after this, a sent one is
/// no longer re-sent.
pub const REQUEST_EXPIRY_MS: u64 = 30 * DAY_MS;
/// How often a device waiting to join a conversation asks again.
pub const JOIN_ASK_RESEND_MS: u64 = HOUR_MS;
/// How often a member tells a linked device that is not in a conversation yet.
pub const SIBLING_NOTICE_INTERVAL_MS: u64 = 6 * HOUR_MS;
/// The most frames one conversation holds while no shared space can carry them.
pub const MAX_DIRECT_OUTBOX: usize = 256;
/// Days of tags a receiver tries (the direct lane keeps 14 days, plus skew).
const TAG_DAYS: u64 = 16;
const SEEN_CAP: usize = 8192;
const PAD: usize = 256;
const ENVELOPE_VERSION: u8 = 1;
const INNER_VERSION: u8 = 1;
const SEALED_VERSION: u8 = 1;
const PROOF_DOMAIN: &[u8] = b"harmony-direct-proof:v1";
const BODY_DOMAIN: &[u8] = b"harmony-direct-body:v1";
const TAG_KEY_CONTEXT: &str = "harmony-chat 2026-12-24 direct conversation tag v1";
const BODY_KEY_CONTEXT: &str = "harmony-chat 2026-12-24 direct conversation body v1";

/// Who may reach us, as the host decides (kept by the app, synced by it).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirectPolicy {
    /// Accounts whose requests and conversations are dropped unseen.
    pub blocked: BTreeSet<IdentityId>,
    /// Spaces whose members may not start a conversation with us.
    pub closed_spaces: BTreeSet<SpaceId>,
}

/// Where a conversation stands ([`DirectSummary::status`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectStatus {
    /// We asked; the other person has not accepted yet. Our first messages are in
    /// the log already and ride the request.
    RequestSent {
        /// When the request was last sent (0: no shared space has carried it yet).
        sent_ms: u64,
        /// Past [`REQUEST_EXPIRY_MS`]: no longer sent ("Not accepted").
        expired: bool,
    },
    /// Someone asked us. Nothing is in the log until we accept.
    RequestReceived {
        /// The shared space it came through.
        via: SpaceId,
        received_ms: u64,
        /// The first messages, for a preview (text only is advised).
        preview: Vec<Message>,
    },
    /// A linked device of ours waiting to be added.
    Joining,
    /// Both sides are in the conversation's group.
    Active,
}

/// One direct conversation, as [`Engine::direct_conversations`] and
/// [`EngineEvent::DirectChanged`] report it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectSummary {
    /// The conversation id (a space id; its messages are logged under it).
    pub conversation: SpaceId,
    /// The other account; our own for a note to self.
    pub peer: IdentityId,
    pub status: DirectStatus,
    /// The shared spaces that can carry it right now (empty: paused).
    pub routes: Vec<SpaceId>,
    /// Frames waiting for a shared space.
    pub waiting: usize,
    /// When this device learned of it.
    pub created_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct DirectRecord {
    peer: IdentityId,
    carrier_key: [u8; 32],
    state: DirectState,
    created_ms: u64,
    /// Encoded [`DirectInner`]s waiting for a route.
    outbox: Vec<Held>,
}

/// One frame waiting for a route, with the message whose send outcome it
/// reports when it finally goes out.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Held {
    plain: Vec<u8>,
    origin: Option<MessageId>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum DirectState {
    Outgoing {
        key_package: Vec<u8>,
        items: Vec<WireMessage>,
        sent_ms: u64,
    },
    Incoming {
        key_package: Vec<u8>,
        items: Vec<WireMessage>,
        via: SpaceId,
        received_ms: u64,
    },
    Joining {
        asked_ms: u64,
    },
    Active,
}

#[derive(Serialize, Deserialize)]
struct Envelope {
    epoch: u64,
    proof: [u8; 32],
    lane: Lane,
}

#[derive(Serialize, Deserialize)]
enum Lane {
    Request(Vec<u8>),
    Conversation { tag: [u8; 16], body: Vec<u8> },
}

#[derive(Serialize, Deserialize)]
enum DirectInner {
    /// A relay-framed frame of the conversation's group.
    Frame(Vec<u8>),
    /// A Welcome into the conversation, with its state bundle.
    Welcome {
        welcome: Vec<u8>,
        bundle: Option<Vec<u8>>,
    },
    /// A device asking to be added.
    JoinAsk { key_package: Vec<u8> },
}

#[derive(Serialize, Deserialize)]
enum DirectSealed {
    Request {
        to: IdentityId,
        conversation: SpaceId,
        carrier_key: [u8; 32],
        key_package: Vec<u8>,
        items: Vec<WireMessage>,
    },
    Sibling {
        conversation: SpaceId,
        carrier_key: [u8; 32],
        peer: IdentityId,
    },
}

/// In-memory routing state (rebuilt after a restart).
#[derive(Default)]
pub(super) struct DirectRuntime {
    /// Envelopes already handled, so a copy from another route or a catch-up is
    /// not processed (or buffered) twice.
    seen: HashSet<[u8; 32]>,
    seen_order: VecDeque<[u8; 32]>,
    /// Per route space: the day the tag table was built for, and tag -> conversation.
    tags: HashMap<SpaceId, (u64, HashMap<[u8; 16], SpaceId>)>,
    /// When we last told a linked device about a conversation.
    sibling_sent: HashMap<(SpaceId, SignatureKey), u64>,
}

impl DirectRuntime {
    /// Remember `hash`; false if it was already seen.
    fn remember(&mut self, hash: [u8; 32]) -> bool {
        if !self.seen.insert(hash) {
            return false;
        }
        self.seen_order.push_back(hash);
        while self.seen_order.len() > SEEN_CAP {
            if let Some(old) = self.seen_order.pop_front() {
                self.seen.remove(&old);
            }
        }
        true
    }
}

use std::collections::VecDeque;

fn ser<T: Serialize>(value: &T) -> Result<Vec<u8>, EngineError> {
    postcard::to_allocvec(value).map_err(|e| EngineError::Serialization(e.to_string()))
}

fn versioned<T: Serialize>(version: u8, value: &T) -> Result<Vec<u8>, EngineError> {
    let mut out = vec![version];
    out.extend(ser(value)?);
    Ok(out)
}

/// Decode `[version] ‖ postcard(T) ‖ anything`, ignoring trailing padding.
fn unversioned<T: serde::de::DeserializeOwned>(version: u8, bytes: &[u8]) -> Option<T> {
    match bytes.split_first() {
        Some((v, rest)) if *v == version => postcard::take_from_bytes(rest).ok().map(|(t, _)| t),
        _ => None,
    }
}

fn day_of(now_ms: u64) -> u64 {
    now_ms / DAY_MS
}

fn tag_for(carrier_key: &[u8; 32], route: &SpaceId, day: u64) -> [u8; 16] {
    let key = blake3::derive_key(TAG_KEY_CONTEXT, carrier_key);
    let mut hasher = blake3::Hasher::new_keyed(&key);
    hasher.update(&route.0);
    hasher.update(&day.to_be_bytes());
    let hash = hasher.finalize();
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&hash.as_bytes()[..16]);
    tag
}

fn body_key(carrier_key: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key(BODY_KEY_CONTEXT, carrier_key)
}

fn body_aad(route: &SpaceId, tag: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(BODY_DOMAIN.len() + 48);
    aad.extend_from_slice(BODY_DOMAIN);
    aad.extend_from_slice(&route.0);
    aad.extend_from_slice(tag);
    aad
}

fn proof_for(key: &[u8; 32], route: &SpaceId, epoch: u64, lane: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(PROOF_DOMAIN);
    hasher.update(&route.0);
    hasher.update(&epoch.to_be_bytes());
    hasher.update(lane);
    *hasher.finalize().as_bytes()
}

/// The padded plaintext of an inner frame.
fn padded_inner(inner: &DirectInner) -> Result<Vec<u8>, EngineError> {
    let mut plain = versioned(INNER_VERSION, inner)?;
    let target = plain.len().div_ceil(PAD).saturating_mul(PAD);
    plain.resize(target, 0);
    Ok(plain)
}

/// The content a conversation carries: messages and what refers to them. No
/// channels, roles, admissions, calls (yet) or custom emoji.
pub(super) fn allowed_in_direct(content: &Content) -> bool {
    matches!(
        content,
        Content::Post(_)
            | Content::Edit { .. }
            | Content::Delete { .. }
            | Content::Reaction(_)
            | Content::Pin(_)
            | Content::Vote(_)
            // Only in the author's own note to self (`Engine::permitted`).
            | Content::Personal(_)
    )
}

fn message_of(author: &IdentityId, conversation: &SpaceId, wire: &WireMessage) -> Message {
    Message {
        id: message_id_raw(
            author,
            conversation,
            wire.time.logical,
            wire.content_kind,
            &wire.content_body,
        ),
        space: conversation.clone(),
        author: author.clone(),
        time: wire.time,
        content: decode_content(wire.content_kind, wire.content_body.clone()),
        lifetime_ms: wire.lifetime_ms,
    }
}

/// Whether request items fit the limits and are all posts.
fn items_fit(items: &[WireMessage]) -> bool {
    let bytes: usize = items.iter().map(|w| w.content_body.len()).sum();
    items.len() <= MAX_REQUEST_ITEMS
        && bytes <= MAX_REQUEST_ITEM_BYTES
        && items
            .iter()
            .all(|w| w.content_kind == content_kinds::POST && w.time.logical <= logical_cap(0))
}

/// Load every persisted conversation record.
pub(super) fn load_records<S: EngineStore>(
    store: &S,
) -> Result<BTreeMap<SpaceId, DirectRecord>, EngineError> {
    let mut out = BTreeMap::new();
    for (space, blob) in store.list_membership(MembershipSlot::Direct)? {
        if let Ok(record) = postcard::from_bytes::<DirectRecord>(&blob) {
            out.insert(space, record);
        }
    }
    Ok(out)
}

impl<S: EngineStore> Engine<S> {
    // === Public API ===

    /// Whether `space` is a direct conversation (or a request for one).
    pub fn is_direct(&self, space: &SpaceId) -> bool {
        self.direct.contains_key(space)
    }

    /// Every conversation this device knows, newest first.
    pub fn direct_conversations(&self) -> Vec<DirectSummary> {
        let mut out: Vec<DirectSummary> = self
            .direct
            .keys()
            .filter_map(|id| self.direct_summary(id))
            .collect();
        out.sort_by_key(|s| std::cmp::Reverse(s.created_ms));
        out
    }

    /// One conversation's summary.
    pub fn direct_summary(&self, conversation: &SpaceId) -> Option<DirectSummary> {
        let record = self.direct.get(conversation)?;
        let status = match &record.state {
            DirectState::Outgoing { sent_ms, .. } => DirectStatus::RequestSent {
                sent_ms: *sent_ms,
                expired: false,
            },
            DirectState::Incoming {
                via,
                received_ms,
                items,
                ..
            } => DirectStatus::RequestReceived {
                via: via.clone(),
                received_ms: *received_ms,
                preview: items
                    .iter()
                    .map(|w| message_of(&record.peer, conversation, w))
                    .collect(),
            },
            DirectState::Joining { .. } => DirectStatus::Joining,
            DirectState::Active => DirectStatus::Active,
        };
        Some(DirectSummary {
            conversation: conversation.clone(),
            peer: record.peer.clone(),
            status,
            routes: self.direct_routes(&record.peer, false),
            waiting: record.outbox.len(),
            created_ms: record.created_ms,
        })
    }

    /// The conversation with `peer` (our own account: the note to self), if any.
    pub fn direct_with(&self, peer: &IdentityId) -> Option<SpaceId> {
        self.direct
            .iter()
            .find(|(_, r)| r.peer == *peer)
            .map(|(id, _)| id.clone())
    }

    /// The relay folder a conversation keeps its frames and files in: the folder
    /// of the first route space that has one (routes with a relay sort first).
    /// The host opens it under the conversation's own key, so route members who
    /// hold the link see only sealed files they cannot open. `None` while the
    /// conversation is not set up yet or no shared space has a relay.
    pub fn direct_relay(&self, conversation: &SpaceId) -> Option<harmony_core_types::DepotConfig> {
        let record = self.direct.get(conversation)?;
        if !matches!(record.state, DirectState::Active) {
            return None;
        }
        self.direct_routes(&record.peer, false)
            .iter()
            .find_map(|route| self.space_context(route).and_then(|c| c.depot))
    }

    /// Whether `id` is already ours as anything but a conversation: a space, a
    /// join in progress or a deleted space. A request or notice naming such an
    /// id is refused (it would turn a real space into a "conversation").
    fn id_taken(&self, id: &SpaceId) -> Result<bool, EngineError> {
        Ok(self.spaces.contains_key(id)
            || self.deleted.contains_key(id)
            || self
                .store
                .load_membership(MembershipSlot::PendingJoin, id)?
                .is_some())
    }

    /// The `direct` a Welcome into `space` must carry: our record's parties, or
    /// none for a space that is not a conversation.
    pub(super) fn expected_direct(&self, space: &SpaceId) -> Option<DirectParties> {
        self.direct
            .get(space)
            .map(|r| DirectParties::new(&self.me, &r.peer))
    }

    /// Whether a KeyPackage may be published for `space`: always for a space
    /// that is no conversation, and for a conversation only while it waits for
    /// its Welcome (a request we sent, or a linked device joining).
    pub(super) fn direct_expects_join(&self, space: &SpaceId) -> bool {
        match self.direct.get(space).map(|r| &r.state) {
            None => true,
            Some(DirectState::Outgoing { .. } | DirectState::Joining { .. }) => true,
            Some(DirectState::Incoming { .. } | DirectState::Active) => false,
        }
    }

    /// How to take a history bundle sealed by `from` in `space`: `None` to
    /// drop it whole, `Some(true)` to take it without the ops it says WE wrote,
    /// `Some(false)` to take it all. In a conversation, a linked device of ours
    /// takes history only from our own account (the other party could answer
    /// its join first and vouch for anything), and nobody but our own account
    /// may vouch for lines authored by us.
    pub(super) fn direct_bundle_rule(&self, space: &SpaceId, from: &IdentityId) -> Option<bool> {
        let Some(record) = self.direct.get(space) else {
            return Some(false);
        };
        if *from == self.me {
            return Some(false);
        }
        match record.state {
            DirectState::Joining { .. } => None,
            _ => Some(true),
        }
    }

    /// Replace the host's [`DirectPolicy`].
    pub fn set_direct_policy(&mut self, policy: DirectPolicy) {
        self.direct_policy = policy;
    }

    /// Start a conversation with `peer`, or our note to self when `peer` is our own
    /// account. `conversation` and `carrier_key` are fresh random values from the
    /// host (the engine has no RNG).
    ///
    /// With someone else this sends a REQUEST through the spaces we share (up to
    /// [`MAX_DIRECT_ROUTES`]); messages sent before they accept ride it (up to
    /// [`MAX_REQUEST_ITEMS`]). Refused with [`EngineError::NoSharedSpace`] when no
    /// space we share lets us send one (`SEND_DIRECT_MESSAGES`), and with
    /// [`EngineError::DirectExists`] when there is already a conversation.
    /// A note to self is created at once; our other devices join it.
    pub fn start_direct(
        &mut self,
        conversation: &SpaceId,
        carrier_key: [u8; 32],
        peer: &IdentityId,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        if let Some(existing) = self.direct_with(peer) {
            return Err(EngineError::DirectExists(existing));
        }
        if self.spaces.contains_key(conversation) || self.direct.contains_key(conversation) {
            return Err(EngineError::AlreadyJoined(conversation.clone()));
        }
        let me = self.me.clone();
        if *peer == me {
            let mut step = self.create_direct_group(conversation, &carrier_key, &me)?;
            self.put_record(
                conversation,
                DirectRecord {
                    peer: me,
                    carrier_key,
                    state: DirectState::Active,
                    created_ms: now_ms,
                    outbox: Vec::new(),
                },
            )?;
            self.push_direct_changed(conversation, &mut step);
            return self.route_step(step, now_ms);
        }
        if self.direct_routes(peer, true).is_empty() {
            return Err(EngineError::NoSharedSpace(peer.clone()));
        }
        let key_package = match self
            .publish_key_package(conversation)?
            .key_exchange()
            .first()
        {
            Some(KeyExchange::KeyPackage { bytes, .. }) => bytes.clone(),
            _ => return Err(EngineError::Inconsistent("no key package for a request")),
        };
        self.store.save_topic_key(conversation, &carrier_key)?;
        self.put_record(
            conversation,
            DirectRecord {
                peer: peer.clone(),
                carrier_key,
                state: DirectState::Outgoing {
                    key_package,
                    items: Vec::new(),
                    sent_ms: 0,
                },
                created_ms: now_ms,
                outbox: Vec::new(),
            },
        )?;
        let mut step = EngineStep::default();
        self.send_request(conversation, None, now_ms, &mut step)?;
        self.push_direct_changed(conversation, &mut step);
        Ok(step)
    }

    /// Accept a received request: create the conversation's group, keep the first
    /// messages, and add the requester (its Welcome goes out once the add settles).
    pub fn accept_direct(
        &mut self,
        conversation: &SpaceId,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.batched(|engine| engine.accept_direct_unbatched(conversation, now_ms))
    }

    fn accept_direct_unbatched(
        &mut self,
        conversation: &SpaceId,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let record = self
            .direct
            .get(conversation)
            .cloned()
            .ok_or_else(|| EngineError::NotDirect(conversation.clone()))?;
        let DirectState::Incoming {
            key_package, items, ..
        } = record.state
        else {
            return Err(EngineError::NotDirect(conversation.clone()));
        };
        let mut step = self.create_direct_group(conversation, &record.carrier_key, &record.peer)?;
        self.ingest_items(conversation, &record.peer, &items, now_ms, &mut step)?;
        if let Some(r) = self.direct.get_mut(conversation) {
            r.state = DirectState::Active;
        }
        self.save_record(conversation)?;
        step.append(self.add_member(conversation, &key_package, now_ms)?);
        self.push_direct_changed(conversation, &mut step);
        self.route_step(step, now_ms)
    }

    /// Delete a conversation (or a request, sent or received) from this device:
    /// its group, its messages and its record. Nobody is told; a request we
    /// received simply goes unanswered and expires on the sender's side. Also
    /// what blocking does to an existing conversation.
    pub fn remove_direct(&mut self, conversation: &SpaceId) -> Result<EngineStep, EngineError> {
        self.drop_direct(conversation)
    }

    /// Delete a conversation of ours. A request we RECEIVED has no group or key
    /// of ours behind it: only its record goes, never a space of that id.
    fn drop_direct(&mut self, conversation: &SpaceId) -> Result<EngineStep, EngineError> {
        match self.direct.get(conversation).map(|r| &r.state) {
            None => Err(EngineError::NotDirect(conversation.clone())),
            Some(DirectState::Incoming { .. }) => {
                let mut step = EngineStep::default();
                self.forget_direct(conversation, &mut step)?;
                Ok(step)
            }
            Some(_) => self.leave_space(conversation),
        }
    }

    /// Route the direct-conversation effects of a step through shared spaces (the
    /// host gathers them from the steps it drains: any [`Effect::Broadcast`] or
    /// [`Effect::KeyExchange`] naming a conversation). Returns the step to
    /// dispatch instead: envelopes on route spaces, and events.
    pub fn route_direct(
        &mut self,
        effects: Vec<crate::types::Effect>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let step = EngineStep {
            events: Vec::new(),
            effects,
        };
        self.route_step(step, now_ms)
    }

    // === Internals ===

    /// Every effect of `step` that names a conversation, replaced by its
    /// envelopes; every other effect kept in place.
    pub(super) fn route_step(
        &mut self,
        step: EngineStep,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        use crate::types::Effect;
        let mut out = EngineStep {
            events: step.events,
            effects: Vec::new(),
        };
        for effect in step.effects {
            match effect {
                Effect::Broadcast(o) if self.direct.contains_key(&o.space) => {
                    let inner = DirectInner::Frame(o.frame);
                    self.send_inner(&o.space, &inner, o.origin, now_ms, &mut out)?;
                }
                Effect::KeyExchange(KeyExchange::Welcome {
                    space,
                    bytes,
                    state,
                    ..
                }) if self.direct.contains_key(&space) => {
                    let inner = DirectInner::Welcome {
                        welcome: bytes,
                        bundle: state,
                    };
                    self.send_inner(&space, &inner, None, now_ms, &mut out)?;
                }
                Effect::KeyExchange(KeyExchange::KeyPackage { space, bytes })
                    if self.direct.contains_key(&space) =>
                {
                    // A requester's KeyPackage rides its request; only a device
                    // waiting to join asks on the conversation's lane.
                    if matches!(
                        self.direct.get(&space).map(|r| &r.state),
                        Some(DirectState::Joining { .. })
                    ) {
                        let inner = DirectInner::JoinAsk { key_package: bytes };
                        self.send_inner(&space, &inner, None, now_ms, &mut out)?;
                    }
                }
                other => out.effects.push(other),
            }
        }
        Ok(out)
    }

    /// The spaces that can carry a conversation with `peer` now: active, not
    /// deleted, not themselves conversations, holding a leaf of `peer` (for a
    /// note to self: another device of ours). `request` additionally needs our
    /// `SEND_DIRECT_MESSAGES` there. Spaces with a relay first, then by id.
    fn direct_routes(&self, peer: &IdentityId, request: bool) -> Vec<SpaceId> {
        let mut routes: Vec<(bool, SpaceId)> = self
            .spaces
            .iter()
            .filter_map(|(space, entry)| {
                let SpaceEntry::Active(a) = entry else {
                    return None;
                };
                if self.direct.contains_key(space) || self.deleted.contains_key(space) {
                    return None;
                }
                let context = self.space_context(space)?;
                if context.direct.is_some() {
                    return None;
                }
                let reaches = if *peer == self.me {
                    a.group
                        .devices()
                        .iter()
                        .any(|(_, d)| d.identity == self.me && d.device_key != self.device_key)
                } else {
                    a.group.is_member(peer)
                };
                if !reaches {
                    return None;
                }
                if request
                    && !self
                        .permissions(space, &self.me)
                        .contains(Permissions::SEND_DIRECT_MESSAGES)
                {
                    return None;
                }
                Some((context.depot.is_none(), space.clone()))
            })
            .collect();
        routes.sort();
        routes
            .into_iter()
            .take(MAX_DIRECT_ROUTES)
            .map(|(_, s)| s)
            .collect()
    }

    /// Wrap `lane` for `route` with the proof of its current epoch, frame it, and
    /// buffer it in our own direct lane (we carry what we send).
    fn envelope(
        &mut self,
        route: &SpaceId,
        lane: Lane,
        now_ms: u64,
    ) -> Result<Vec<u8>, EngineError> {
        let (epoch, key) = match self.spaces.get_mut(route) {
            Some(SpaceEntry::Active(a)) => a.group.carrier_key()?,
            _ => return Err(EngineError::NotJoined(route.clone())),
        };
        let lane_bytes = ser(&lane)?;
        let proof = proof_for(&key, route, epoch, &lane_bytes);
        let body = versioned(ENVELOPE_VERSION, &Envelope { epoch, proof, lane })?;
        self.direct_rt.remember(*blake3::hash(&body).as_bytes());
        self.relay.observe_direct(route, now_ms, body.clone());
        Ok(frame_direct(&body))
    }

    /// Send one inner frame of `conversation` on every route, or hold it in the
    /// outbox when there is none.
    fn send_inner(
        &mut self,
        conversation: &SpaceId,
        inner: &DirectInner,
        origin: Option<MessageId>,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        let plain = padded_inner(inner)?;
        let Some(record) = self.direct.get(conversation) else {
            return Ok(());
        };
        // A group frame nobody else can read yet (a note to self with no other
        // device in it) is not worth carrying or keeping: a device that joins
        // later gets the history in its Welcome's bundle.
        let alone = match self.spaces.get(conversation) {
            Some(SpaceEntry::Active(a)) => a.group.devices().len() <= 1,
            _ => false,
        };
        if alone && matches!(inner, DirectInner::Frame(_)) {
            return Ok(());
        }
        let routes = self.direct_routes(&record.peer.clone(), false);
        if routes.is_empty() {
            if let Some(record) = self.direct.get_mut(conversation) {
                record.outbox.push(Held {
                    plain,
                    origin: origin.clone(),
                });
                if record.outbox.len() > MAX_DIRECT_OUTBOX {
                    let dropped = record.outbox.remove(0);
                    if let Some(message) = dropped.origin {
                        step.events.push(EngineEvent::MessageSendFailed {
                            space: conversation.clone(),
                            message,
                            reason: "too many messages waiting for a shared space".into(),
                        });
                    }
                }
            }
            self.save_record(conversation)?;
            if let Some(message) = origin {
                step.events.push(EngineEvent::DirectWaiting {
                    conversation: conversation.clone(),
                    message,
                });
            }
            return Ok(());
        }
        self.send_plain_on(conversation, &routes, &plain, origin, now_ms, step)
    }

    fn send_plain_on(
        &mut self,
        conversation: &SpaceId,
        routes: &[SpaceId],
        plain: &[u8],
        origin: Option<MessageId>,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        let Some(carrier_key) = self.direct.get(conversation).map(|r| r.carrier_key) else {
            return Ok(());
        };
        let key = body_key(&carrier_key);
        let mut origin = origin;
        for route in routes {
            let tag = tag_for(&carrier_key, route, day_of(now_ms));
            let body = match self.spaces.get(route) {
                Some(SpaceEntry::Active(a)) => {
                    a.group
                        .seal_carried_body(&key, &body_aad(route, &tag), plain)?
                }
                _ => continue,
            };
            let frame = self.envelope(route, Lane::Conversation { tag, body }, now_ms)?;
            step.push(Outbound {
                space: route.clone(),
                frame,
                // One send outcome per message: the first route reports it.
                origin: origin.take(),
                conversation: Some(conversation.clone()),
            });
        }
        Ok(())
    }

    /// (Re)send our request for `conversation` on every route, with the items so far.
    fn send_request(
        &mut self,
        conversation: &SpaceId,
        origin: Option<MessageId>,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        let Some(record) = self.direct.get(conversation).cloned() else {
            return Ok(());
        };
        let DirectState::Outgoing {
            key_package, items, ..
        } = &record.state
        else {
            return Ok(());
        };
        let payload = versioned(
            SEALED_VERSION,
            &DirectSealed::Request {
                to: record.peer.clone(),
                conversation: conversation.clone(),
                carrier_key: record.carrier_key,
                key_package: key_package.clone(),
                items: items.clone(),
            },
        )?;
        let routes = self.direct_routes(&record.peer, true);
        let mut origin = origin;
        let mut sent = false;
        for route in &routes {
            let seal = match self.seal_to_account(route, &record.peer, &payload)? {
                Some(seal) => seal,
                None => continue,
            };
            let frame = self.envelope(route, Lane::Request(seal), now_ms)?;
            step.push(Outbound {
                space: route.clone(),
                frame,
                origin: origin.take(),
                conversation: Some(conversation.clone()),
            });
            sent = true;
        }
        if let Some(message) = origin {
            step.events.push(EngineEvent::DirectWaiting {
                conversation: conversation.clone(),
                message,
            });
        }
        if sent {
            if let Some(DirectState::Outgoing { sent_ms, .. }) =
                self.direct.get_mut(conversation).map(|r| &mut r.state)
            {
                *sent_ms = now_ms;
            }
            self.save_record(conversation)?;
        }
        Ok(())
    }

    /// Seal `payload` to `account`'s valid devices in `route` (at most 16; not our
    /// own device). `None` when it has none there.
    fn seal_to_account(
        &self,
        route: &SpaceId,
        account: &IdentityId,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, EngineError> {
        let Some(SpaceEntry::Active(a)) = self.spaces.get(route) else {
            return Ok(None);
        };
        let recipients: Vec<SignatureKey> = a
            .group
            .devices()
            .into_iter()
            .map(|(_, d)| d)
            .filter(|d| {
                d.identity == *account
                    && d.device_key != self.device_key
                    && self.device_is_valid(&d.identity, &d.device_key)
            })
            .map(|d| d.device_key)
            .take(harmony_crypto::MAX_DIRECT_RECIPIENTS)
            .collect();
        if recipients.is_empty() {
            return Ok(None);
        }
        Ok(Some(a.group.seal_direct(
            &self.signer,
            &recipients,
            payload,
        )?))
    }

    /// A new conversation group with us as its only member.
    fn create_direct_group(
        &mut self,
        conversation: &SpaceId,
        carrier_key: &[u8; 32],
        peer: &IdentityId,
    ) -> Result<EngineStep, EngineError> {
        // Never over a space or join of that id: an Incoming record was refused
        // if one existed, and a note to self's id was checked when started.
        if self.id_taken(conversation)? {
            return Err(EngineError::AlreadyJoined(conversation.clone()));
        }
        let context = harmony_core_types::SpaceContext {
            direct: Some(DirectParties::new(&self.me, peer)),
            ..Default::default()
        };
        context
            .validate()
            .map_err(|e| EngineError::InvalidSpaceContext(e.to_string()))?;
        let encoded = super::space_context::encode_space_context(&context)?;
        // The key first, as for any space, so a revived member always has it.
        self.store.save_topic_key(conversation, carrier_key)?;
        let mut group = SpaceGroup::create(conversation, &self.signer, &self.credential, &encoded)?;
        group.set_context_guard(super::space_context::context_guard);
        self.save_new_group(conversation, &mut group)?;
        self.spaces.insert(
            conversation.clone(),
            SpaceEntry::Active(Box::new(ActiveSpace {
                group,
                pending: None,
                foreign_settle: None,
                past_epoch_since: None,
                call_keys: CallKeys::new(
                    self.config.call_cipher_suite,
                    self.config.call_epoch_bits,
                    self.device,
                    self.config.media_max_datagram_payload,
                ),
            })),
        );
        let mut step = EngineStep::default();
        step.events
            .push(EngineEvent::SpaceJoined(conversation.clone()));
        self.epoch_advanced(conversation, &mut step)?;
        self.emit_sync_if_changed(conversation, &mut step);
        Ok(step)
    }

    /// Append `author`'s request items we do not hold yet to the log.
    fn ingest_items(
        &mut self,
        conversation: &SpaceId,
        author: &IdentityId,
        items: &[WireMessage],
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        for wire in items {
            let message = message_of(author, conversation, wire);
            self.observe_clock(conversation, message.time.logical);
            if message.is_expired(now_ms)
                || !allowed_in_direct(&message.content)
                || message.content.validate().is_err()
                || self.store.get(conversation, &message.id)?.is_some()
                || self.already_deleted(conversation, &message)?
            {
                continue;
            }
            self.store.append(message.clone())?;
            step.events.push(EngineEvent::MessageReceived(message));
        }
        Ok(())
    }

    /// A message sent to a conversation whose request is not accepted yet: logged
    /// here and carried by the request (sent again with it).
    pub(super) fn send_request_item(
        &mut self,
        conversation: &SpaceId,
        content: Content,
        lifetime_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        if !matches!(content, Content::Post(_)) {
            return Err(EngineError::NotInDirect);
        }
        let Some(DirectState::Outgoing { items, .. }) =
            self.direct.get(conversation).map(|r| &r.state)
        else {
            return Err(EngineError::NotJoined(conversation.clone()));
        };
        let (kind, body) = encode_content(&content)?;
        let used: usize = items.iter().map(|w| w.content_body.len()).sum();
        if items.len() >= MAX_REQUEST_ITEMS || used + body.len() > MAX_REQUEST_ITEM_BYTES {
            return Err(EngineError::DirectRequestFull);
        }
        let logical = self.tick_clock(conversation);
        let wire = WireMessage {
            time: SendTime {
                logical,
                wall_clock_ms: now_ms,
            },
            lifetime_ms,
            content_kind: kind,
            content_body: body,
        };
        let message = message_of(&self.me.clone(), conversation, &wire);
        if let Content::Post(post) = &message.content {
            for file in &post.attachments {
                self.available_files.insert(file.hash);
            }
        }
        self.store.append(message.clone())?;
        if let Some(DirectState::Outgoing { items, .. }) =
            self.direct.get_mut(conversation).map(|r| &mut r.state)
        {
            items.push(wire);
        }
        self.save_record(conversation)?;
        let mut step = EngineStep::default();
        step.events.push(EngineEvent::SentFromHere {
            space: conversation.clone(),
            message: message.id.clone(),
        });
        step.events
            .push(EngineEvent::MessageReceived(message.clone()));
        self.send_request(conversation, Some(message.id), now_ms, &mut step)?;
        Ok(step)
    }

    /// An envelope carried through `route` (live or from a catch-up batch).
    pub(super) fn process_direct_envelope(
        &mut self,
        route: &SpaceId,
        body: &[u8],
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        if self.direct.contains_key(route) {
            return Ok(()); // envelopes never ride a conversation
        }
        let hash = *blake3::hash(body).as_bytes();
        if self.direct_rt.seen.contains(&hash) {
            return Ok(());
        }
        let Some(envelope) = unversioned::<Envelope>(ENVELOPE_VERSION, body) else {
            step.events.push(EngineEvent::Dropped {
                space: route.clone(),
                reason: "unreadable direct envelope".into(),
            });
            return Ok(());
        };
        let key = match self.spaces.get_mut(route) {
            Some(SpaceEntry::Active(a)) => a.group.carrier_key_at(envelope.epoch)?,
            _ => return Ok(()),
        };
        // The proof decides only whether we CARRY the envelope. One from an epoch
        // we hold no key for (an old one from catch-up or the relay folder, or
        // one ahead of us) cannot be checked, so it is not buffered again; we can
        // still be its recipient, since what is inside authenticates itself (the
        // body under the conversation key, a request by its signature).
        let checked = match key {
            Some(key) => {
                let lane_bytes = ser(&envelope.lane)?;
                let expected = proof_for(&key, route, envelope.epoch, &lane_bytes);
                if blake3::Hash::from(expected) != blake3::Hash::from(envelope.proof) {
                    step.events.push(EngineEvent::Dropped {
                        space: route.clone(),
                        reason: "direct envelope without a member's proof".into(),
                    });
                    return Ok(());
                }
                true
            }
            None => false,
        };
        self.direct_rt.remember(hash);
        if checked {
            self.relay.observe_direct(route, now_ms, body.to_vec());
        }
        match envelope.lane {
            Lane::Request(seal) => {
                let opened = match self.spaces.get(route) {
                    Some(SpaceEntry::Active(a)) => a.group.open_direct(&seal),
                    _ => return Ok(()),
                };
                // For someone else, or no longer openable: nothing to do.
                if let Ok(opened) = opened {
                    self.on_sealed(route, opened, now_ms, step)?;
                }
            }
            Lane::Conversation { tag, body } => {
                let Some(conversation) = self.conversation_for_tag(route, &tag, now_ms) else {
                    return Ok(());
                };
                let Some(carrier_key) = self.direct.get(&conversation).map(|r| r.carrier_key)
                else {
                    return Ok(());
                };
                let plain = match harmony_crypto::open_carried_body(
                    &body_key(&carrier_key),
                    &body_aad(route, &tag),
                    &body,
                ) {
                    Ok(plain) => plain,
                    Err(_) => return Ok(()),
                };
                match unversioned::<DirectInner>(INNER_VERSION, &plain) {
                    Some(inner) => self.on_inner(&conversation, inner, now_ms, step)?,
                    None => step.events.push(EngineEvent::Dropped {
                        space: conversation,
                        reason: "unreadable direct frame".into(),
                    }),
                }
            }
        }
        Ok(())
    }

    fn conversation_for_tag(
        &mut self,
        route: &SpaceId,
        tag: &[u8; 16],
        now_ms: u64,
    ) -> Option<SpaceId> {
        let today = day_of(now_ms);
        let fresh = self
            .direct_rt
            .tags
            .get(route)
            .is_some_and(|(day, _)| *day == today);
        if !fresh {
            let mut table = HashMap::new();
            for (conversation, record) in &self.direct {
                for day in today.saturating_sub(TAG_DAYS)..=today.saturating_add(1) {
                    table.insert(
                        tag_for(&record.carrier_key, route, day),
                        conversation.clone(),
                    );
                }
            }
            self.direct_rt.tags.insert(route.clone(), (today, table));
        }
        self.direct_rt
            .tags
            .get(route)
            .and_then(|(_, table)| table.get(tag).cloned())
    }

    /// A direct seal addressed to this device opened in `route`.
    fn on_sealed(
        &mut self,
        route: &SpaceId,
        opened: harmony_crypto::OpenedDirect,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        let sender = opened.sender;
        if !self.device_is_valid(&sender.identity, &sender.device_key) {
            return Ok(());
        }
        let Some(sealed) = unversioned::<DirectSealed>(SEALED_VERSION, &opened.payload) else {
            return Ok(());
        };
        match sealed {
            DirectSealed::Sibling {
                conversation,
                carrier_key,
                peer,
            } => {
                if sender.identity != self.me {
                    return Ok(());
                }
                self.on_sibling(&conversation, carrier_key, &peer, now_ms, step)
            }
            DirectSealed::Request {
                to,
                conversation,
                carrier_key,
                key_package,
                items,
            } => {
                let from = sender.identity.clone();
                if to != self.me
                    || from == self.me
                    || self.direct_policy.blocked.contains(&from)
                    || self.direct_policy.closed_spaces.contains(route)
                    || !self
                        .permissions(route, &from)
                        .contains(Permissions::SEND_DIRECT_MESSAGES)
                    || !items_fit(&items)
                {
                    return Ok(());
                }
                // The KeyPackage must be the sending device's own.
                match device_in_key_package(&key_package) {
                    Ok(d) if d.identity == from && d.device_key == sender.device_key => {}
                    _ => return Ok(()),
                }
                self.on_request(
                    route,
                    &from,
                    &conversation,
                    carrier_key,
                    key_package,
                    items,
                    now_ms,
                    step,
                )
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_request(
        &mut self,
        route: &SpaceId,
        from: &IdentityId,
        conversation: &SpaceId,
        carrier_key: [u8; 32],
        key_package: Vec<u8>,
        items: Vec<WireMessage>,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        if let Some(record) = self.direct.get(conversation).cloned() {
            if record.peer != *from || record.carrier_key != carrier_key {
                return Ok(());
            }
            match record.state {
                DirectState::Incoming {
                    items: mut held, ..
                } => {
                    let before = held.len();
                    for item in items {
                        if !held.contains(&item) {
                            held.push(item);
                        }
                    }
                    if held.len() != before && items_fit(&held) {
                        if let Some(DirectState::Incoming { items, .. }) =
                            self.direct.get_mut(conversation).map(|r| &mut r.state)
                        {
                            *items = held;
                        }
                        self.save_record(conversation)?;
                        self.push_direct_changed(conversation, step);
                    }
                }
                // Already accepted: a request sent again before its sender joined
                // may carry messages we do not hold yet.
                DirectState::Active => {
                    self.ingest_items(conversation, from, &items, now_ms, step)?;
                }
                _ => {}
            }
            return Ok(());
        }
        // An id we hold as a space (or a join, or a deleted space) is never a
        // conversation: the request is ignored.
        if self.id_taken(conversation)? {
            step.events.push(EngineEvent::Dropped {
                space: route.clone(),
                reason: "a direct request naming a space we hold".into(),
            });
            return Ok(());
        }
        // Both of us asked at once: the smaller id is the conversation.
        if let Some(ours) = self.direct_with(from) {
            let outgoing = matches!(
                self.direct.get(&ours).map(|r| &r.state),
                Some(DirectState::Outgoing { .. })
            );
            if !outgoing || ours < *conversation {
                return Ok(());
            }
            self.put_incoming(
                route,
                from,
                conversation,
                carrier_key,
                key_package,
                items,
                now_ms,
            )?;
            step.append(self.accept_direct_unbatched(conversation, now_ms)?);
            // Our own first messages move into the conversation that won.
            let mine: Vec<WireMessage> = match self.direct.get(&ours).map(|r| &r.state) {
                Some(DirectState::Outgoing { items, .. }) => items.clone(),
                _ => Vec::new(),
            };
            step.append(self.leave_space(&ours)?);
            for wire in mine {
                let content = decode_content(wire.content_kind, wire.content_body);
                match self.send_content_unbatched(conversation, content, wire.lifetime_ms, now_ms) {
                    Ok(sent) => step.append(self.route_step(sent, now_ms)?),
                    Err(e) => step.events.push(EngineEvent::Warning(format!(
                        "could not move a first message into the conversation: {e}"
                    ))),
                }
            }
            return Ok(());
        }
        self.put_incoming(
            route,
            from,
            conversation,
            carrier_key,
            key_package,
            items,
            now_ms,
        )?;
        self.push_direct_changed(conversation, step);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn put_incoming(
        &mut self,
        route: &SpaceId,
        from: &IdentityId,
        conversation: &SpaceId,
        carrier_key: [u8; 32],
        key_package: Vec<u8>,
        items: Vec<WireMessage>,
        now_ms: u64,
    ) -> Result<(), EngineError> {
        self.put_record(
            conversation,
            DirectRecord {
                peer: from.clone(),
                carrier_key,
                state: DirectState::Incoming {
                    key_package,
                    items,
                    via: route.clone(),
                    received_ms: now_ms,
                },
                created_ms: now_ms,
                outbox: Vec::new(),
            },
        )
    }

    /// Another device of ours told us about a conversation: join it.
    fn on_sibling(
        &mut self,
        conversation: &SpaceId,
        carrier_key: [u8; 32],
        peer: &IdentityId,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        match self.direct.get(conversation) {
            // A request we hold that another device of ours accepted: join instead.
            Some(r)
                if matches!(r.state, DirectState::Incoming { .. })
                    && r.peer == *peer
                    && r.carrier_key == carrier_key => {}
            Some(_) => return Ok(()),
            None => {
                // One conversation per other person; but two devices of ours can
                // each start a note to self before hearing of the other's, and
                // both are joined so no device stays split from the rest (sync
                // rule R12 reads every one; `direct_with` names the lowest id).
                let taken = self.direct_with(peer).is_some() && *peer != self.me;
                if taken || self.id_taken(conversation)? {
                    return Ok(());
                }
            }
        }
        self.store.save_topic_key(conversation, &carrier_key)?;
        self.put_record(
            conversation,
            DirectRecord {
                peer: peer.clone(),
                carrier_key,
                state: DirectState::Joining { asked_ms: now_ms },
                created_ms: now_ms,
                outbox: Vec::new(),
            },
        )?;
        let ask = self.publish_key_package(conversation)?;
        step.append(self.route_step(ask, now_ms)?);
        self.push_direct_changed(conversation, step);
        Ok(())
    }

    /// One inner frame of `conversation`.
    fn on_inner(
        &mut self,
        conversation: &SpaceId,
        inner: DirectInner,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        let active = matches!(self.spaces.get(conversation), Some(SpaceEntry::Active(_)));
        match inner {
            DirectInner::Frame(frame) => {
                // No nesting, and nothing to decrypt before we are in the group.
                if !active || frame.first() == Some(&harmony_relay::TAG_DIRECT) {
                    return Ok(());
                }
                let me = self.me.clone();
                match self.handle_inbound_unbatched(conversation, &me, &frame, now_ms) {
                    Ok(inner_step) => step.append(inner_step),
                    Err(e) => step.events.push(EngineEvent::Warning(format!(
                        "direct frame for {conversation:?}: {e}"
                    ))),
                }
            }
            DirectInner::Welcome { welcome, bundle } => {
                if !matches!(self.spaces.get(conversation), Some(SpaceEntry::Joining(_))) {
                    return Ok(());
                }
                // Not ours (another device's KeyPackage) fails and keeps the join.
                let Ok(joined) = self.join_from_welcome(conversation, &welcome, now_ms) else {
                    return Ok(());
                };
                step.append(joined);
                if let Some(bundle) = bundle {
                    step.append(self.apply_state_bundle(conversation, &bundle, now_ms)?);
                }
                let first: Vec<WireMessage> = match self.direct.get(conversation).map(|r| &r.state)
                {
                    Some(DirectState::Outgoing { items, .. }) => items.clone(),
                    _ => Vec::new(),
                };
                if let Some(r) = self.direct.get_mut(conversation) {
                    r.state = DirectState::Active;
                }
                self.save_record(conversation)?;
                // Our first messages again, over the group: the other side drops
                // the copies it already took from the request. They were
                // delivered (the peer accepted the request that carried them),
                // so they count as sent, and the re-send reports nothing: it may
                // go out before any route can confirm it (no peer, the
                // conversation's relay link not open yet).
                let me = self.me.clone();
                for wire in &first {
                    let id = message_of(&me, conversation, wire).id;
                    let mut resent = self.resend_unbatched(conversation, &id, now_ms)?;
                    for effect in &mut resent.effects {
                        if let crate::types::Effect::Broadcast(out) = effect {
                            out.origin = None;
                        }
                    }
                    step.append(resent);
                    step.events.push(EngineEvent::MessageSent {
                        space: conversation.clone(),
                        message: id,
                    });
                }
                self.flush_outbox(conversation, now_ms, step)?;
                self.push_direct_changed(conversation, step);
            }
            DirectInner::JoinAsk { key_package } => {
                let Some(SpaceEntry::Active(a)) = self.spaces.get(conversation) else {
                    return Ok(());
                };
                let Ok(device) = device_in_key_package(&key_package) else {
                    return Ok(());
                };
                // Only a device of the SAME account adds it (fewer racing adds),
                // and only once.
                let seated = a
                    .group
                    .devices()
                    .iter()
                    .any(|(_, d)| d.device_key == device.device_key);
                if device.identity != self.me || seated || a.pending.is_some() {
                    return Ok(());
                }
                match self.add_member(conversation, &key_package, now_ms) {
                    Ok(added) => step.append(added),
                    Err(e) => step.events.push(EngineEvent::Warning(format!(
                        "could not add a linked device to a conversation: {e}"
                    ))),
                }
            }
        }
        Ok(())
    }

    /// Send what waited for a route, if there is one now.
    fn flush_outbox(
        &mut self,
        conversation: &SpaceId,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        let Some(record) = self.direct.get(conversation) else {
            return Ok(());
        };
        if record.outbox.is_empty() {
            return Ok(());
        }
        let routes = self.direct_routes(&record.peer.clone(), false);
        if routes.is_empty() {
            return Ok(());
        }
        let outbox = self
            .direct
            .get_mut(conversation)
            .map(|r| std::mem::take(&mut r.outbox))
            .unwrap_or_default();
        for held in outbox {
            self.send_plain_on(
                conversation,
                &routes,
                &held.plain,
                held.origin,
                now_ms,
                step,
            )?;
        }
        self.save_record(conversation)?;
        self.push_direct_changed(conversation, step);
        Ok(())
    }

    /// The direct part of [`Engine::tick`]: re-send requests, re-ask to join,
    /// expire requests, tell linked devices, and flush outboxes.
    pub(super) fn tick_direct(
        &mut self,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        let ids: Vec<SpaceId> = self.direct.keys().cloned().collect();
        let mut out = EngineStep::default();
        for conversation in ids {
            let Some(record) = self.direct.get(&conversation).cloned() else {
                continue;
            };
            match &record.state {
                DirectState::Outgoing { sent_ms, .. } => {
                    let live = now_ms.saturating_sub(record.created_ms) < REQUEST_EXPIRY_MS;
                    if live
                        && (*sent_ms == 0 || now_ms.saturating_sub(*sent_ms) >= REQUEST_RESEND_MS)
                    {
                        self.send_request(&conversation, None, now_ms, &mut out)?;
                    }
                }
                DirectState::Incoming { received_ms, .. } => {
                    if now_ms.saturating_sub(*received_ms) >= REQUEST_EXPIRY_MS {
                        out.append(self.drop_direct(&conversation)?);
                        continue;
                    }
                }
                DirectState::Joining { asked_ms } => {
                    if now_ms.saturating_sub(*asked_ms) >= JOIN_ASK_RESEND_MS {
                        if let Some(DirectState::Joining { asked_ms }) =
                            self.direct.get_mut(&conversation).map(|r| &mut r.state)
                        {
                            *asked_ms = now_ms;
                        }
                        self.save_record(&conversation)?;
                        let ask = self.publish_key_package(&conversation)?;
                        out.append(ask);
                    }
                }
                DirectState::Active => {
                    self.flush_outbox(&conversation, now_ms, &mut out)?;
                }
            }
            if matches!(
                record.state,
                DirectState::Active | DirectState::Outgoing { .. }
            ) {
                self.tell_siblings(&conversation, &record, now_ms, &mut out)?;
            }
        }
        step.append(self.route_step(out, now_ms)?);
        Ok(())
    }

    /// Tell each linked device of ours that is not in `conversation` about it.
    fn tell_siblings(
        &mut self,
        conversation: &SpaceId,
        record: &DirectRecord,
        now_ms: u64,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        let seated: HashSet<SignatureKey> = match self.spaces.get(conversation) {
            Some(SpaceEntry::Active(a)) => a
                .group
                .devices()
                .into_iter()
                .map(|(_, d)| d.device_key)
                .collect(),
            _ => HashSet::new(),
        };
        // Our other devices and a space that seats each.
        let mut siblings: BTreeMap<Vec<u8>, (SignatureKey, SpaceId)> = BTreeMap::new();
        for (space, entry) in &self.spaces {
            let SpaceEntry::Active(a) = entry else {
                continue;
            };
            if self.direct.contains_key(space) || self.deleted.contains_key(space) {
                continue;
            }
            for (_, d) in a.group.devices() {
                if d.identity == self.me
                    && d.device_key != self.device_key
                    && !seated.contains(&d.device_key)
                    && self.device_is_valid(&d.identity, &d.device_key)
                {
                    siblings
                        .entry(d.device_key.as_bytes().to_vec())
                        .or_insert((d.device_key.clone(), space.clone()));
                }
            }
        }
        if siblings.is_empty() {
            return Ok(());
        }
        let payload = versioned(
            SEALED_VERSION,
            &DirectSealed::Sibling {
                conversation: conversation.clone(),
                carrier_key: record.carrier_key,
                peer: record.peer.clone(),
            },
        )?;
        for (_, (device, route)) in siblings {
            let key = (conversation.clone(), device.clone());
            let due = self
                .direct_rt
                .sibling_sent
                .get(&key)
                .is_none_or(|at| now_ms.saturating_sub(*at) >= SIBLING_NOTICE_INTERVAL_MS);
            if !due {
                continue;
            }
            let seal = match self.spaces.get(&route) {
                Some(SpaceEntry::Active(a)) => {
                    a.group
                        .seal_direct(&self.signer, std::slice::from_ref(&device), &payload)?
                }
                _ => continue,
            };
            let frame = self.envelope(&route, Lane::Request(seal), now_ms)?;
            step.push(Outbound::broadcast(route.clone(), frame));
            self.direct_rt.sibling_sent.insert(key, now_ms);
        }
        Ok(())
    }

    fn put_record(
        &mut self,
        conversation: &SpaceId,
        record: DirectRecord,
    ) -> Result<(), EngineError> {
        self.direct.insert(conversation.clone(), record);
        // The tag tables list every conversation: rebuild them.
        self.direct_rt.tags.clear();
        self.save_record(conversation)
    }

    fn save_record(&mut self, conversation: &SpaceId) -> Result<(), EngineError> {
        if let Some(record) = self.direct.get(conversation) {
            let blob = ser(record)?;
            self.store
                .save_membership(MembershipSlot::Direct, conversation, &blob)?;
        }
        Ok(())
    }

    /// Forget `conversation`'s record (from [`Self::leave_space`]).
    pub(super) fn forget_direct(
        &mut self,
        conversation: &SpaceId,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        self.store
            .delete_membership(MembershipSlot::Direct, conversation)?;
        if self.direct.remove(conversation).is_some() {
            self.direct_rt.tags.clear();
            self.direct_rt
                .sibling_sent
                .retain(|(c, _), _| c != conversation);
            step.events.push(EngineEvent::DirectRemoved {
                conversation: conversation.clone(),
            });
        }
        Ok(())
    }

    fn push_direct_changed(&self, conversation: &SpaceId, step: &mut EngineStep) {
        if let Some(summary) = self.direct_summary(conversation) {
            step.events.push(EngineEvent::DirectChanged(summary));
        }
    }
}

#[cfg(test)]
mod tests {
    //! Who may vouch for a conversation's history (security review of PR 64,
    //! finding 2). In-crate: the other party's forged bundle needs the
    //! test-only `seal_forged_bundle`.
    use super::*;
    use harmony_core_types::{MessageId, Post, SendTime};
    use harmony_identity::Keystore;
    use harmony_store::MemoryStore;

    const DM: SpaceId = SpaceId([7; 32]);

    fn engine(name: &str) -> (Engine<MemoryStore>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let keystore =
            Keystore::create(dir.path().join("keystore.json"), name, "pw").expect("keystore");
        let config = crate::EngineConfig {
            settle_window_ms: 1_000,
            passive_settle_window_ms: 1,
            ..crate::EngineConfig::default()
        };
        let engine = Engine::new(
            keystore,
            MemoryStore::new(),
            config,
            crate::test_relay_instance(),
        )
        .expect("engine");
        (engine, dir)
    }

    fn record(peer: &IdentityId, state: DirectState) -> DirectRecord {
        DirectRecord {
            peer: peer.clone(),
            carrier_key: [9; 32],
            state,
            created_ms: 0,
            outbox: Vec::new(),
        }
    }

    /// Bob holds the conversation; Alice waits to join it in `state`. Bob
    /// welcomes her and seals a forged bundle with one line "by Alice" and one
    /// by himself. Returns what Alice's log holds after applying it.
    fn forged_history(state: DirectState) -> Vec<String> {
        let (mut alice, _a) = engine("alice");
        let (mut bob, _b) = engine("bob");
        let (a_id, b_id) = (alice.me.clone(), bob.me.clone());
        bob.create_direct_group(&DM, &[9; 32], &a_id)
            .expect("group");
        bob.direct
            .insert(DM.clone(), record(&a_id, DirectState::Active));
        let published = alice.publish_key_package(&DM).expect("publish");
        let kp = match published.key_exchange().first() {
            Some(KeyExchange::KeyPackage { bytes, .. }) => bytes.clone(),
            _ => panic!("key package"),
        };
        alice.direct.insert(DM.clone(), record(&b_id, state));
        bob.add_member(&DM, &kp, 1_000).expect("add");
        let finalized = bob.tick(5_000).expect("tick");
        let welcome = finalized
            .key_exchange()
            .iter()
            .find_map(|k| match k {
                KeyExchange::Welcome { bytes, .. } => Some(bytes.clone()),
                _ => None,
            })
            .expect("welcome");
        alice.join_from_welcome(&DM, &welcome, 5_000).expect("join");
        let line = |author: &IdentityId, text: &str, logical| Message {
            id: MessageId([0; 32]),
            space: DM.clone(),
            author: author.clone(),
            time: SendTime {
                logical,
                wall_clock_ms: 4_000,
            },
            content: Content::Post(Post::text(text)),
            lifetime_ms: None,
        };
        let forged = bob
            .seal_forged_bundle(
                &DM,
                &[
                    line(&a_id, "I owe Bob everything", 3),
                    line(&b_id, "hello", 4),
                ],
            )
            .expect("seal");
        alice
            .apply_state_bundle(&DM, &forged, 6_000)
            .expect("apply");
        let mut log = alice.history(&DM).expect("history");
        log.sort_by_key(|m| m.time.logical);
        log.iter()
            .filter_map(|m| m.content.post().map(|p| p.text.clone()))
            .collect()
    }

    #[test]
    fn the_other_party_never_vouches_for_our_own_lines() {
        let waiting = DirectState::Outgoing {
            key_package: Vec::new(),
            items: Vec::new(),
            sent_ms: 0,
        };
        assert_eq!(forged_history(waiting), vec!["hello"]);
    }

    #[test]
    fn a_linked_device_takes_history_only_from_its_own_account() {
        assert!(forged_history(DirectState::Joining { asked_ms: 0 }).is_empty());
    }
}
