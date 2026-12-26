//! The app-frame wire codec: the plaintext of every MLS application message.
//!
//! ```text
//! frame    = FRAME_VERSION ‖ postcard(AppEnvelope { kind: u32, body: Vec<u8> })
//! KIND_CHAT body = postcard(WireMessage { time, lifetime_ms, content_kind: u32, content_body })
//! KIND_OP   body = postcard(NumberedOp { seq, wire: WireMessage })   (protocol 30, read only)
//! KIND_LINKED_OP body = postcard(LinkedOp { seq, prev, wire })     (protocol 31)
//! ```
//!
//! One path for every logged message: the content travels as a `(content_kind,
//! content_body)` pair from the append-only [`content_kinds`] registry, never as a
//! postcard `Content` enum. A content kind this build does not know decodes to the
//! [`Content::Unknown`] placeholder, so it is still stored, ordered and replayed.
//!
//! The message header carries neither the id, the author nor the space. The
//! receiver takes the author from the MLS-authenticated sender and the space from
//! the group the frame arrived on, and computes the content-addressed id itself
//! ([`message_id`] over the raw `content_body`), so none of the three can be forged.
//!
//! An envelope `kind` this build does not know is skipped (`Ok(None)`), which keeps
//! ephemeral kinds added later from breaking an older peer. The version byte is the
//! hard boundary: any other value is a typed error. No older wire form is read; the
//! project has no deployed peers to stay compatible with.

use super::*;

/// The leading byte of every app-frame plaintext. Version 3 is the single framed
/// chat path (versions 1 and 2 were the legacy flat and dual-path forms).
pub(super) const FRAME_VERSION: u8 = 3;

/// A kind-tagged, length-delimited app frame. `body` is the postcard of the inner
/// type for `kind`; a peer that does not know `kind` can still parse the envelope
/// and skip the body.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct AppEnvelope {
    pub(super) kind: u32,
    pub(super) body: Vec<u8>,
}

/// Append-only registry of [`AppEnvelope`] kinds. Never reorder or renumber.
/// (Kinds 3 to 7 were the ephemeral beats, which moved to the signal lane in
/// protocol 11; a frame still carrying one is skipped like any unknown kind.)
pub(super) const KIND_CHAT: u32 = 0; // body = postcard(WireMessage)
pub(super) const KIND_PROFILE: u32 = 1; // body = postcard(ProfileRecord)
pub(super) const KIND_ACCOUNT: u32 = 2; // body = postcard(AccountAnnounce)
/// A logged op with its sender's per-device sequence number (protocol 30,
/// docs/sync-model.md D4): body = postcard(NumberedOp). Read only since protocol
/// 31 ([`KIND_LINKED_OP`]); a [`KIND_CHAT`] frame still decodes, unnumbered.
pub(super) const KIND_OP: u32 = 8;

/// A logged op with its sender's per-device sequence number AND its link to the
/// device's previous op (protocol 31, docs/sync-model.md rule R16): body =
/// postcard(LinkedOp). Every chat op is sent this way; [`KIND_OP`] and
/// [`KIND_CHAT`] frames still decode (unlinked, and unnumbered).
pub(super) const KIND_LINKED_OP: u32 = 9;

/// A numbered op's place in its device's chain: its number and the chain value
/// of the device's previous op ([`op_chain`]; `None` for the first op, or when
/// the previous one is unknown to its sender).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct OpNumber {
    pub(super) seq: u64,
    pub(super) prev: Option<[u8; 32]>,
}

/// A logged op as it travels since protocol 31: [`NumberedOp`] plus `prev`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct LinkedOp {
    pub(super) seq: u64,
    pub(super) prev: Option<[u8; 32]>,
    pub(super) wire: WireMessage,
}

/// The chain value of a device's op `seq` with id `id` whose own link is
/// `prev`. A later op of the device carries this value as its `prev` under MLS,
/// so whoever holds that later op can check an earlier op served by ANY member
/// (repair, rule R16): the served op's id, number and own link must hash to it.
pub(super) fn op_chain(id: &MessageId, seq: u64, prev: Option<&[u8; 32]>) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("harmony op chain v1");
    hasher.update(&id.0);
    hasher.update(&seq.to_be_bytes());
    match prev {
        Some(prev) => {
            hasher.update(&[1]);
            hasher.update(prev);
        }
        None => {
            hasher.update(&[0]);
        }
    }
    *hasher.finalize().as_bytes()
}

/// A logged op as it travels in protocol 30: the [`WireMessage`] plus the
/// sending DEVICE's own sequence number for it in this space (from 1), so every
/// holder names the op the same way and a receiver sees a gap in a device's
/// numbering. A resent op keeps its number.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct NumberedOp {
    pub(super) seq: u64,
    pub(super) wire: WireMessage,
}

/// The wire form of a logged chat [`Message`]. Only the fields the receiver cannot
/// derive travel: the author is the MLS sender, the space is the arrival group,
/// and the id is computed from the rest (see the module docs). Append fields to the
/// end only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct WireMessage {
    pub(super) time: SendTime,
    pub(super) lifetime_ms: Option<u64>,
    /// A [`content_kinds`] value.
    pub(super) content_kind: u32,
    /// The postcard body for `content_kind`, length-delimited so an unknown kind is
    /// skippable.
    pub(super) content_body: Vec<u8>,
}

/// Append-only registry of chat content kinds: the wire identity of each
/// [`Content`] variant. Never reorder or renumber; a new variant takes the next
/// number. The `Content` enum's own discriminants are a storage detail and do not
/// reach the wire. (Protocol 12 renumbered the registry when `Post` replaced the
/// separate text, file, mention and reply kinds; there were no deployed peers.)
pub(super) mod content_kinds {
    pub(in crate::engine) const POST: u32 = 0; // postcard(Post)
    pub(in crate::engine) const EDIT: u32 = 1; // postcard(EditBody)
    pub(in crate::engine) const DELETE: u32 = 2; // postcard(MessageId)
    pub(in crate::engine) const REACTION: u32 = 3; // postcard(Reaction)
    pub(in crate::engine) const EMOJI: u32 = 4; // postcard(EmojiChange)
    pub(in crate::engine) const CALL: u32 = 5; // postcard(CallEvent)
    pub(in crate::engine) const LEAVE: u32 = 6; // empty body (DEFERRED.md #35)
    pub(in crate::engine) const CHANNEL: u32 = 7; // postcard(ChannelChange)
    pub(in crate::engine) const ADMISSION: u32 = 8; // postcard(AdmissionOp)
    pub(in crate::engine) const PIN: u32 = 9; // postcard(PinChange)
    pub(in crate::engine) const VOTE: u32 = 10; // postcard(Vote)
    pub(in crate::engine) const POLICY: u32 = 11; // postcard(PolicyChange)
    pub(in crate::engine) const MODERATE: u32 = 12; // postcard(MessageId)
    pub(in crate::engine) const PERSONAL: u32 = 13; // postcard(PersonalEntry), protocol v29
}

/// Body of a [`Content::Edit`].
#[derive(Serialize, Deserialize)]
struct EditBody {
    target: MessageId,
    text: String,
    mentions: Vec<IdentityId>,
}

/// Encode a [`Content`] into its wire `(content_kind, content_body)`. A
/// [`Content::Unknown`] placeholder maps back to the exact kind and bytes it was
/// decoded from, which is what [`message_id`] hashes; [`encode_payload`] refuses to
/// SEND one.
pub(super) fn encode_content(content: &Content) -> Result<(u32, Vec<u8>), EngineError> {
    use content_kinds as k;
    Ok(match content {
        Content::Post(post) => (k::POST, postcard_body(post)?),
        Content::Edit {
            target,
            text,
            mentions,
        } => (
            k::EDIT,
            postcard_body(&EditBody {
                target: target.clone(),
                text: text.clone(),
                mentions: mentions.clone(),
            })?,
        ),
        Content::Delete { target } => (k::DELETE, postcard_body(target)?),
        Content::Reaction(reaction) => (k::REACTION, postcard_body(reaction)?),
        Content::Emoji(change) => (k::EMOJI, postcard_body(change)?),
        Content::Call(event) => (k::CALL, postcard_body(event)?),
        Content::Channel(change) => (k::CHANNEL, postcard_body(change)?),
        Content::Pin(change) => (k::PIN, postcard_body(change)?),
        Content::Vote(vote) => (k::VOTE, postcard_body(vote)?),
        Content::Policy(change) => (k::POLICY, postcard_body(change)?),
        Content::Leave => (k::LEAVE, Vec::new()),
        Content::Admission(op) => (k::ADMISSION, postcard_body(op)?),
        Content::Moderate { target, author } => (k::MODERATE, postcard_body(&(target, author))?),
        Content::Personal(entry) => (k::PERSONAL, postcard_body(entry)?),
        Content::Unknown { kind, raw } => (*kind, raw.clone()),
    })
}

/// Decode a wire `(content_kind, content_body)` into a [`Content`]. Total: an
/// unknown kind, or a body that does not decode for a known kind, becomes the
/// [`Content::Unknown`] placeholder carrying the exact bytes.
pub(super) fn decode_content(content_kind: u32, content_body: Vec<u8>) -> Content {
    use content_kinds as k;
    let decoded =
        match content_kind {
            k::POST => decode_body::<Post>(&content_body).map(Content::Post),
            k::EDIT => decode_body::<EditBody>(&content_body).map(|b| Content::Edit {
                target: b.target,
                text: b.text,
                mentions: b.mentions,
            }),
            k::DELETE => {
                decode_body::<MessageId>(&content_body).map(|target| Content::Delete { target })
            }
            k::REACTION => decode_body::<Reaction>(&content_body).map(Content::Reaction),
            k::EMOJI => decode_body::<EmojiChange>(&content_body).map(Content::Emoji),
            k::CALL => decode_body::<CallEvent>(&content_body).map(Content::Call),
            k::CHANNEL => decode_body::<ChannelChange>(&content_body).map(Content::Channel),
            k::PIN => decode_body::<PinChange>(&content_body).map(Content::Pin),
            k::VOTE => decode_body::<Vote>(&content_body).map(Content::Vote),
            k::POLICY => decode_body::<PolicyChange>(&content_body).map(Content::Policy),
            k::LEAVE => Ok(Content::Leave),
            k::ADMISSION => decode_body::<harmony_core_types::AdmissionOp>(&content_body)
                .map(Content::Admission),
            k::MODERATE => decode_body::<(MessageId, IdentityId)>(&content_body)
                .map(|(target, author)| Content::Moderate { target, author }),
            k::PERSONAL => decode_body::<harmony_core_types::PersonalEntry>(&content_body)
                .map(Content::Personal),
            _ => Err(EngineError::UnsendableContent(content_kind)),
        };
    // Canonical form only: postcard ignores trailing bytes, so two different bodies
    // can decode to the same content. Accept a body only if it is exactly what we
    // would encode, so `message_id(content)` always equals the id hashed from the
    // received bytes. A non-canonical body (never sent by an honest peer) stays an
    // inert placeholder.
    match decoded {
        Ok(content) if encode_content(&content).is_ok_and(|(_, canon)| canon == content_body) => {
            content
        }
        _ => Content::Unknown {
            kind: content_kind,
            raw: content_body,
        },
    }
}

/// Content-addressed [`MessageId`]:
/// `H("harmony-message-id:v2" ‖ author ‖ len(space) ‖ space ‖ logical ‖ content_kind ‖ len(body) ‖ body)`
/// with every integer little-endian (`u64` lengths). It hashes the WIRE bytes of the
/// content, so a receiver computes the same id from the bytes it received, for every
/// kind including ones it cannot decode.
pub(super) fn message_id(
    author: &IdentityId,
    space: &SpaceId,
    logical: u64,
    content: &Content,
) -> Result<MessageId, EngineError> {
    let (kind, body) = encode_content(content)?;
    Ok(message_id_raw(author, space, logical, kind, &body))
}

/// [`message_id`] over an already-encoded content body.
pub(super) fn message_id_raw(
    author: &IdentityId,
    space: &SpaceId,
    logical: u64,
    content_kind: u32,
    content_body: &[u8],
) -> MessageId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"harmony-message-id:v2");
    hasher.update(&author.0);
    let chan = &space.0;
    hasher.update(&(chan.len() as u64).to_le_bytes());
    hasher.update(chan);
    hasher.update(&logical.to_le_bytes());
    hasher.update(&content_kind.to_le_bytes());
    hasher.update(&(content_body.len() as u64).to_le_bytes());
    hasher.update(content_body);
    MessageId(*hasher.finalize().as_bytes())
}

/// Encode an [`AppPayload`] into app-frame plaintext. A chat message sends only its
/// [`WireMessage`] fields; a [`Content::Unknown`] placeholder is refused, because
/// only its original author can vouch for its bytes.
pub(super) fn encode_payload(payload: &AppPayload) -> Result<Vec<u8>, EngineError> {
    encode_numbered(payload, None)
}

/// [`encode_payload`], sending a chat message with its number and link (our
/// per-device op number in the space) as a [`KIND_LINKED_OP`] frame when one is
/// given.
pub(super) fn encode_numbered(
    payload: &AppPayload,
    number: Option<OpNumber>,
) -> Result<Vec<u8>, EngineError> {
    let (kind, body) = match payload {
        AppPayload::Chat(message) => {
            if let Content::Unknown { kind, .. } = &message.content {
                return Err(EngineError::UnsendableContent(*kind));
            }
            let (content_kind, content_body) = encode_content(&message.content)?;
            let wire = WireMessage {
                time: message.time,
                lifetime_ms: message.lifetime_ms,
                content_kind,
                content_body,
            };
            match number {
                Some(OpNumber { seq, prev }) => (
                    KIND_LINKED_OP,
                    postcard_body(&LinkedOp { seq, prev, wire })?,
                ),
                None => (KIND_CHAT, postcard_body(&wire)?),
            }
        }
        AppPayload::Profile(record) => (KIND_PROFILE, postcard_body(record)?),
        AppPayload::Account(announce) => (KIND_ACCOUNT, postcard_body(announce)?),
    };
    encode_envelope(kind, body)
}

/// `FRAME_VERSION ‖ postcard(AppEnvelope { kind, body })`.
pub(super) fn encode_envelope(kind: u32, body: Vec<u8>) -> Result<Vec<u8>, EngineError> {
    let frame = postcard_body(&AppEnvelope { kind, body })?;
    let mut out = Vec::with_capacity(1 + frame.len());
    out.push(FRAME_VERSION);
    out.extend_from_slice(&frame);
    Ok(out)
}

/// Postcard-encode a value, mapping a failure to a typed [`EngineError`].
pub(super) fn postcard_body<T: Serialize>(value: &T) -> Result<Vec<u8>, EngineError> {
    postcard::to_allocvec(value).map_err(|e| EngineError::Serialization(e.to_string()))
}

/// Who sent a frame and where it arrived: the facts a receiver supplies to rebuild
/// a chat [`Message`] from its [`WireMessage`].
pub(super) struct FrameOrigin<'a> {
    /// The group the frame arrived on.
    pub(super) space: &'a SpaceId,
    /// The account of the MLS-authenticated sending leaf.
    pub(super) sender: &'a IdentityId,
}

#[cfg(test)]
/// Inverse of [`encode_payload`]:
/// - `Ok(Some(_))`: a kind we know, decoded. A chat message is rebuilt with the
///   author and space from `origin` and its id computed from the received bytes.
/// - `Ok(None)`: an envelope kind we do not know; the caller skips the frame.
/// - `Err(_)`: empty bytes, a version byte other than [`FRAME_VERSION`], a malformed
///   envelope, or a malformed body for a known kind.
///
/// This is the only app-frame decoder: `relay` forwards opaque ciphertext and
/// `store` logs typed messages.
pub(super) fn decode_payload(
    bytes: &[u8],
    origin: FrameOrigin<'_>,
) -> Result<Option<AppPayload>, EngineError> {
    Ok(decode_numbered(bytes, origin)?.map(|(payload, _)| payload))
}

/// [`decode_payload`] that also returns a chat op's per-device number and link
/// ([`KIND_LINKED_OP`], or [`KIND_OP`] unlinked; `None` for every other frame).
pub(super) fn decode_numbered(
    bytes: &[u8],
    origin: FrameOrigin<'_>,
) -> Result<Option<(AppPayload, Option<OpNumber>)>, EngineError> {
    let envelope: AppEnvelope = match bytes.split_first() {
        Some((&FRAME_VERSION, frame)) => decode_body(frame)?,
        Some((&version, _)) => {
            return Err(EngineError::Serialization(format!(
                "unknown app-frame version {version}"
            )))
        }
        None => return Err(EngineError::Serialization("empty app frame".into())),
    };
    let body = &envelope.body;
    let (wire, seq) = match envelope.kind {
        KIND_CHAT => (decode_body::<WireMessage>(body)?, None),
        KIND_OP => {
            let op: NumberedOp = decode_body(body)?;
            if op.seq == 0 {
                return Err(EngineError::Serialization("op numbered 0".into()));
            }
            (
                op.wire,
                Some(OpNumber {
                    seq: op.seq,
                    prev: None,
                }),
            )
        }
        KIND_LINKED_OP => {
            let op: LinkedOp = decode_body(body)?;
            if op.seq == 0 {
                return Err(EngineError::Serialization("op numbered 0".into()));
            }
            (
                op.wire,
                Some(OpNumber {
                    seq: op.seq,
                    prev: op.prev,
                }),
            )
        }
        KIND_PROFILE => return Ok(Some((AppPayload::Profile(decode_body(body)?), None))),
        KIND_ACCOUNT => return Ok(Some((AppPayload::Account(decode_body(body)?), None))),
        _ => return Ok(None),
    };
    let payload = {
        {
            let id = message_id_raw(
                origin.sender,
                origin.space,
                wire.time.logical,
                wire.content_kind,
                &wire.content_body,
            );
            AppPayload::Chat(Message {
                id,
                space: origin.space.clone(),
                author: origin.sender.clone(),
                time: wire.time,
                content: decode_content(wire.content_kind, wire.content_body),
                lifetime_ms: wire.lifetime_ms,
            })
        }
    };
    Ok(Some((payload, seq)))
}

/// A logged message's [`WireMessage`] bytes, as a member serves it from its copy
/// (repair, rule R16).
pub(super) fn encode_wire(message: &Message) -> Result<Vec<u8>, EngineError> {
    if let Content::Unknown { kind, .. } = &message.content {
        return Err(EngineError::UnsendableContent(*kind));
    }
    let (content_kind, content_body) = encode_content(&message.content)?;
    postcard_body(&WireMessage {
        time: message.time,
        lifetime_ms: message.lifetime_ms,
        content_kind,
        content_body,
    })
}

/// Inverse of [`encode_wire`]: the message `author` sent in `space`, its id
/// computed from the bytes (so a served op can only claim the id it hashes to).
pub(super) fn message_from_wire(
    author: &IdentityId,
    space: &SpaceId,
    bytes: &[u8],
) -> Result<Message, EngineError> {
    let wire: WireMessage = decode_body(bytes)?;
    let id = message_id_raw(
        author,
        space,
        wire.time.logical,
        wire.content_kind,
        &wire.content_body,
    );
    Ok(Message {
        id,
        space: space.clone(),
        author: author.clone(),
        time: wire.time,
        content: decode_content(wire.content_kind, wire.content_body),
        lifetime_ms: wire.lifetime_ms,
    })
}

/// Whether `bytes` is an account-record frame, without decoding its body. The
/// receive path asks this for frames from a revoked device (account records are
/// the one kind such a device may still deliver).
pub(super) fn is_account_frame(bytes: &[u8]) -> bool {
    match bytes.split_first() {
        Some((&FRAME_VERSION, frame)) => {
            matches!(decode_body::<AppEnvelope>(frame), Ok(e) if e.kind == KIND_ACCOUNT)
        }
        _ => false,
    }
}

/// The leading byte of every signal-lane body (the bytes `harmony-crypto` seals).
pub(super) const SIGNAL_VERSION: u8 = 1;

/// Append-only registry of signal kinds: `SIGNAL_VERSION ‖ postcard(AppEnvelope {
/// kind, body })`, so a signal kind a peer does not know is skipped, like an
/// envelope kind. Never reorder or renumber.
///
/// Kinds 0 to 3 were the separate presence, version, status and screen-share beats,
/// RETIRED at protocol v13 when they merged into one [`STATE`](signal_kinds::STATE)
/// beat; their numbers are never reused.
pub(super) mod signal_kinds {
    pub(in crate::engine) const TYPING: u32 = 4; // postcard(TypingBeat)
    pub(in crate::engine) const STATE: u32 = 5; // postcard(MemberState)
    pub(in crate::engine) const WATCHING: u32 = 6; // postcard(WatchBeat), protocol v27
    pub(in crate::engine) const REACH: u32 = 7; // postcard(MediaReach), protocol v29
    pub(in crate::engine) const ACK: u32 = 8; // postcard(AckBeat), protocol 30
    pub(in crate::engine) const REPAIR_ASK: u32 = 9; // postcard(RepairAsk), protocol 31
    pub(in crate::engine) const REPAIR_OP: u32 = 10; // postcard(RepairOp), protocol 31
}

/// Encode a [`Signal`] into the body the signal lane seals.
pub(super) fn encode_signal(signal: &Signal) -> Result<Vec<u8>, EngineError> {
    use signal_kinds as k;
    let (kind, body) = match signal {
        Signal::State(state) => (k::STATE, postcard_body(state)?),
        Signal::Typing(beat) => (k::TYPING, postcard_body(beat)?),
        Signal::Watching(beat) => (k::WATCHING, postcard_body(beat)?),
        Signal::Reach(reach) => (k::REACH, postcard_body(reach)?),
        Signal::Ack(beat) => (k::ACK, postcard_body(beat)?),
        Signal::RepairAsk(ask) => (k::REPAIR_ASK, postcard_body(ask)?),
        Signal::RepairOp(op) => (k::REPAIR_OP, postcard_body(op)?),
    };
    let frame = postcard_body(&AppEnvelope { kind, body })?;
    let mut out = Vec::with_capacity(1 + frame.len());
    out.push(SIGNAL_VERSION);
    out.extend_from_slice(&frame);
    Ok(out)
}

/// Inverse of [`encode_signal`]: `Ok(None)` for a signal kind we do not know, a
/// typed error for a bad version byte or a malformed body.
pub(super) fn decode_signal(bytes: &[u8]) -> Result<Option<Signal>, EngineError> {
    use signal_kinds as k;
    let envelope: AppEnvelope = match bytes.split_first() {
        Some((&SIGNAL_VERSION, frame)) => decode_body(frame)?,
        _ => return Err(EngineError::Serialization("bad signal version".into())),
    };
    let body = &envelope.body;
    Ok(Some(match envelope.kind {
        k::STATE => Signal::State(decode_body(body)?),
        k::TYPING => Signal::Typing(decode_body(body)?),
        k::WATCHING => Signal::Watching(decode_body(body)?),
        k::REACH => Signal::Reach(decode_body(body)?),
        k::ACK => Signal::Ack(decode_body(body)?),
        k::REPAIR_ASK => Signal::RepairAsk(decode_body(body)?),
        k::REPAIR_OP => Signal::RepairOp(decode_body(body)?),
        _ => return Ok(None),
    }))
}

/// Postcard-decode a body into a known type; a malformed body is a typed
/// [`EngineError`], never a panic.
pub(super) fn decode_body<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, EngineError> {
    postcard::from_bytes(body).map_err(|e| EngineError::Serialization(e.to_string()))
}

/// Unit tests for the app-frame codec. They hit the private encoder/decoder and
/// constants directly, so they live in-crate. Pure: no network, clock or crypto.
#[cfg(test)]
mod payload_codec_tests {
    use super::*;
    use harmony_core_types::{EmojiRef, PinOp, PollSpec, ReactionOp};

    fn space() -> SpaceId {
        SpaceId::from_label("general")
    }

    fn author() -> IdentityId {
        IdentityId([3u8; 32])
    }

    fn origin<'a>(space: &'a SpaceId, sender: &'a IdentityId) -> FrameOrigin<'a> {
        FrameOrigin { space, sender }
    }

    /// A message as the SENDER builds it: id computed by `message_id`.
    fn message(content: Content) -> Message {
        let time = SendTime {
            logical: 42,
            wall_clock_ms: 1_000,
        };
        Message {
            id: message_id(&author(), &space(), time.logical, &content).expect("id"),
            space: space(),
            author: author(),
            time,
            content,
            lifetime_ms: Some(60_000),
        }
    }

    fn decode_chat(bytes: &[u8], space: &SpaceId, sender: &IdentityId) -> Message {
        match decode_payload(bytes, origin(space, sender)).expect("decode") {
            Some(AppPayload::Chat(m)) => m,
            other => panic!("expected Some(Chat), got {other:?}"),
        }
    }

    fn all_contents() -> Vec<Content> {
        let target = MessageId([9u8; 32]);
        let file = FileRef {
            hash: [1u8; 32],
            size: 10,
            mime: "image/png".to_string(),
            name: "a.png".to_string(),
        };
        vec![
            Content::Post(Post {
                text: "@bob hi".to_string(),
                mentions: vec![IdentityId([4u8; 32])],
                reply_to: Some(target.clone()),
                attachments: vec![file.clone()],
                channel: ChannelId([6; 32]),
                thread: Some(MessageId([7u8; 32])),
                poll: Some(Box::new(PollSpec {
                    options: vec!["yes".to_string(), "no".to_string()],
                    multi: false,
                })),
            }),
            Content::Pin(PinChange {
                target: target.clone(),
                op: PinOp::Add,
            }),
            Content::Vote(Vote {
                poll: target.clone(),
                choices: vec![0, 2],
            }),
            Content::Policy(PolicyChange::ShareHistory(false)),
            Content::Channel(ChannelChange::Create {
                name: "design".to_string(),
            }),
            Content::Channel(ChannelChange::CreateVoice {
                name: "General".to_string(),
            }),
            Content::Channel(ChannelChange::Rename {
                target: ChannelId([6; 32]),
                name: "design-2".to_string(),
            }),
            Content::Channel(ChannelChange::Delete {
                target: ChannelId([6; 32]),
            }),
            Content::Channel(ChannelChange::Topic {
                target: ChannelId([6; 32]),
                topic: "a topic".to_string(),
            }),
            Content::Channel(ChannelChange::Arrange {
                target: ChannelId([6; 32]),
                category: "Games".to_string(),
                rank: -3,
            }),
            Content::Channel(ChannelChange::Private {
                space: SpaceId([8; 32]),
                invited: vec![IdentityId([4u8; 32])],
                contacts: vec![vec![1, 2, 3]],
            }),
            Content::Edit {
                target: target.clone(),
                text: "fixed".to_string(),
                mentions: vec![],
            },
            Content::Delete {
                target: target.clone(),
            },
            Content::Reaction(Reaction {
                target,
                emoji: EmojiRef::Unicode("👍".to_string()),
                op: ReactionOp::Add,
            }),
            Content::Emoji(EmojiChange {
                name: "party".to_string(),
                image: file,
                op: ReactionOp::Add,
            }),
            Content::Call(CallEvent::Join(ChannelId([6; 32]))),
            Content::Call(CallEvent::Leave(ChannelId([6; 32]))),
            Content::Leave,
            Content::Moderate {
                target: MessageId([7; 32]),
                author: IdentityId([8; 32]),
            },
            Content::Personal(harmony_core_types::PersonalEntry {
                key: harmony_core_types::PersonalKey::Space(SpaceId([9; 32])),
                value: Some(harmony_core_types::PersonalValue::Space(
                    harmony_core_types::SpaceFollow {
                        joined: true,
                        name: "crew".to_string(),
                        contacts: vec![vec![1, 2, 3]],
                        topic_check: Some([4; 32]),
                    },
                )),
            }),
        ]
    }

    /// Every content kind round-trips, and the receiver rebuilds exactly the
    /// sender's message: same id, author, space, time, lifetime and content.
    #[test]
    fn every_content_kind_round_trips_with_the_senders_id() {
        for content in all_contents() {
            let sent = message(content);
            let bytes = encode_payload(&AppPayload::Chat(sent.clone())).expect("encode");
            assert_eq!(bytes[0], FRAME_VERSION);
            let got = decode_chat(&bytes, &space(), &author());
            assert_eq!(got, sent);
        }
    }

    /// Content kind numbers are a frozen wire contract.
    #[test]
    fn content_kind_numbers_are_frozen() {
        let kinds: Vec<u32> = all_contents()
            .iter()
            .map(|c| encode_content(c).expect("encode").0)
            .collect();
        // The seven channel changes share 7; 8 is reserved for `Admission`; pins
        // are 9, votes 10, policies 11, moderator removals 12 and personal
        // entries 13.
        assert_eq!(
            kinds,
            vec![0, 9, 10, 11, 7, 7, 7, 7, 7, 7, 7, 1, 2, 3, 4, 5, 5, 6, 12, 13]
        );
    }

    /// A `Leave` has an EMPTY body; any trailing bytes make it non-canonical, so it
    /// degrades to the inert placeholder instead of hashing two ways.
    #[test]
    fn a_leave_with_a_body_is_not_a_leave() {
        assert_eq!(
            decode_content(content_kinds::LEAVE, Vec::new()),
            Content::Leave
        );
        assert_eq!(
            decode_content(content_kinds::LEAVE, vec![0]),
            Content::Unknown {
                kind: content_kinds::LEAVE,
                raw: vec![0],
            }
        );
    }

    /// The author and space come from where the frame arrived, never from the
    /// frame: a different sender or arrival group yields a different message with a
    /// different id, so a member cannot speak for another or plant rows elsewhere.
    #[test]
    fn author_and_space_come_from_the_origin() {
        let sent = message(Content::Post(Post::text("hi")));
        let bytes = encode_payload(&AppPayload::Chat(sent.clone())).expect("encode");
        let mallory = IdentityId([8u8; 32]);
        let other = SpaceId::from_label("random");
        let as_mallory = decode_chat(&bytes, &space(), &mallory);
        assert_eq!(as_mallory.author, mallory);
        assert_ne!(as_mallory.id, sent.id);
        let elsewhere = decode_chat(&bytes, &other, &author());
        assert_eq!(elsewhere.space, other);
        assert_ne!(elsewhere.id, sent.id);
    }

    /// An unknown content kind decodes to the placeholder, keeps its exact bytes,
    /// and still gets the id the sender computed (ids hash the wire bytes).
    #[test]
    fn unknown_content_kind_is_a_placeholder_with_the_senders_id() {
        let wire = WireMessage {
            time: SendTime {
                logical: 5,
                wall_clock_ms: 7,
            },
            lifetime_ms: None,
            content_kind: 999,
            content_body: vec![0xab, 0xcd],
        };
        let bytes = encode_envelope(KIND_CHAT, postcard_body(&wire).expect("wire")).expect("env");
        let got = decode_chat(&bytes, &space(), &author());
        assert!(matches!(
            &got.content,
            Content::Unknown { kind: 999, raw } if raw == &[0xab, 0xcd]
        ));
        assert_eq!(
            got.id,
            message_id_raw(&author(), &space(), 5, 999, &[0xab, 0xcd])
        );
        // The placeholder re-hashes to the same id from the stored content.
        assert_eq!(
            message_id(&author(), &space(), 5, &got.content).expect("id"),
            got.id
        );
    }

    /// A known kind whose body does not decode, or decodes only by ignoring
    /// trailing bytes, is a placeholder too; it never takes a canonical id.
    #[test]
    fn malformed_or_non_canonical_body_is_a_placeholder() {
        let mut padded = postcard_body(&Post::text("hi")).expect("body");
        padded.push(0x00);
        for body in [vec![0xff, 0xff, 0xff], padded] {
            let content = decode_content(content_kinds::POST, body.clone());
            assert!(matches!(
                &content,
                Content::Unknown { kind: content_kinds::POST, raw } if raw == &body
            ));
        }
    }

    /// The non-chat envelope kinds round-trip under their registry numbers.
    #[test]
    fn non_chat_kinds_round_trip() {
        let profile = ProfileRecord {
            identity: IdentityId([5u8; 32]),
            device_key: harmony_core_types::SignatureKey::from_array(
                &[6u8; harmony_core_types::SIGNATURE_KEY_LEN],
            ),
            version: 3,
            display_name: "alice".to_string(),
            color: "#abcdef".to_string(),
            status: "around".to_string(),
            updated_ms: 9_000,
            avatar: None,
            signature: vec![0u8; harmony_core_types::SIGNATURE_LEN],
        };
        let payload = AppPayload::Profile(profile);
        let bytes = encode_payload(&payload).expect("encode");
        let envelope: AppEnvelope = decode_body(&bytes[1..]).expect("envelope");
        assert_eq!(envelope.kind, KIND_PROFILE);
        let got = decode_payload(&bytes, origin(&space(), &author()))
            .expect("decode")
            .expect("known kind");
        assert_eq!(format!("{got:?}"), format!("{payload:?}"));
    }

    /// Every signal kind round-trips under its registry number; an unknown signal
    /// kind is skipped and a bad version byte is a typed error.
    #[test]
    fn signals_round_trip() {
        let cases = vec![
            (
                signal_kinds::STATE,
                Signal::State(MemberState {
                    online: true,
                    availability: PresenceState::Away,
                    custom: "brb ☕".to_string(),
                    sharing_screen: true,
                    protocol: 7,
                    sent_ms: 12_345,
                }),
            ),
            (
                signal_kinds::TYPING,
                Signal::Typing(TypingBeat {
                    sent_ms: 42,
                    channel: ChannelId([5; 32]),
                }),
            ),
            (
                signal_kinds::WATCHING,
                Signal::Watching(WatchBeat {
                    sharers: vec![IdentityId([6; 32])],
                    sent_ms: 43,
                }),
            ),
            (
                signal_kinds::REACH,
                Signal::Reach(harmony_core_types::MediaReach {
                    endpoint: [7; 32],
                    relay_url: Some("https://relay.example/".into()),
                    direct_addrs: Vec::new(),
                    sent_ms: 44,
                }),
            ),
            (
                signal_kinds::REPAIR_ASK,
                Signal::RepairAsk(harmony_core_types::RepairAsk {
                    sent_ms: 45,
                    holder: harmony_core_types::DeviceId([1; 16]),
                    device: harmony_core_types::DeviceId([2; 16]),
                    from: 3,
                    below: 7,
                }),
            ),
            (
                signal_kinds::REPAIR_OP,
                Signal::RepairOp(harmony_core_types::RepairOp {
                    device: harmony_core_types::DeviceId([2; 16]),
                    seq: 6,
                    prev: Some([4; 32]),
                    author: IdentityId([5; 32]),
                    wire: vec![1, 2, 3],
                }),
            ),
        ];
        for (kind, signal) in cases {
            let bytes = encode_signal(&signal).expect("encode");
            assert_eq!(bytes[0], SIGNAL_VERSION);
            let envelope: AppEnvelope = decode_body(&bytes[1..]).expect("envelope");
            assert_eq!(envelope.kind, kind);
            let got = decode_signal(&bytes).expect("decode").expect("known");
            assert_eq!(format!("{got:?}"), format!("{signal:?}"));
        }
        let mut unknown = vec![SIGNAL_VERSION];
        unknown.extend(
            postcard_body(&AppEnvelope {
                kind: 99,
                body: vec![1],
            })
            .expect("env"),
        );
        assert!(matches!(decode_signal(&unknown), Ok(None)));
        // The retired per-field beat kinds (0 to 3) are skipped like any unknown kind.
        for retired in 0..4 {
            let mut old = vec![SIGNAL_VERSION];
            old.extend(
                postcard_body(&AppEnvelope {
                    kind: retired,
                    body: vec![1, 0],
                })
                .expect("env"),
            );
            assert!(matches!(decode_signal(&old), Ok(None)), "kind {retired}");
        }
        assert!(decode_signal(&[9, 0, 0]).is_err());
        assert!(decode_signal(&[]).is_err());
    }

    /// An envelope kind we do not know is skipped, never an error.
    #[test]
    fn unknown_envelope_kind_is_skipped() {
        let bytes = encode_envelope(99, vec![0xde, 0xad]).expect("env");
        assert!(matches!(
            decode_payload(&bytes, origin(&space(), &author())),
            Ok(None)
        ));
        assert!(!is_account_frame(&bytes));
    }

    /// A malformed body for a known kind, a malformed envelope, an unknown version
    /// byte (including the retired 1 and 2) and an empty frame are typed errors.
    #[test]
    fn malformed_frames_are_typed_errors() {
        let bad_body = encode_envelope(KIND_PROFILE, vec![0xff]).expect("env");
        let frames: Vec<Vec<u8>> = vec![
            bad_body,
            vec![FRAME_VERSION, 0xff, 0xff, 0xff, 0xff, 0xff],
            vec![1, 0, 0],
            vec![2, 0, 0],
            vec![0xaa, 0x01],
            vec![],
        ];
        for frame in frames {
            assert!(
                matches!(
                    decode_payload(&frame, origin(&space(), &author())),
                    Err(EngineError::Serialization(_))
                ),
                "{frame:?}"
            );
        }
    }

    /// `is_account_frame` recognises an account frame without decoding its body.
    #[test]
    fn detects_account_frames() {
        let account = encode_envelope(KIND_ACCOUNT, vec![0xff]).expect("env");
        assert!(is_account_frame(&account));
        let chat = encode_payload(&AppPayload::Chat(message(Content::Post(Post::text("x")))))
            .expect("encode");
        assert!(!is_account_frame(&chat));
        assert!(!is_account_frame(&[]));
    }

    /// A `Content::Unknown` placeholder is never sent: only its original author can
    /// vouch for its bytes.
    #[test]
    fn unknown_content_is_unsendable() {
        let placeholder = message(Content::Unknown {
            kind: 42,
            raw: vec![0x01, 0x02],
        });
        assert!(matches!(
            encode_payload(&AppPayload::Chat(placeholder)),
            Err(EngineError::UnsendableContent(42))
        ));
    }
}

#[cfg(test)]
mod linked_op_tests {
    use super::*;

    /// A chat op goes out as a linked op (protocol 31) and decodes with its
    /// number and link; the wire form served on repair rebuilds the same id.
    #[test]
    fn a_linked_op_round_trips_with_its_number_and_link() {
        let space = SpaceId([3; 32]);
        let author = IdentityId([4; 32]);
        let content = Content::Post(Post::text("hello"));
        let message = Message {
            id: message_id(&author, &space, 9, &content).expect("id"),
            space: space.clone(),
            author: author.clone(),
            time: SendTime {
                logical: 9,
                wall_clock_ms: 1,
            },
            content,
            lifetime_ms: None,
        };
        let number = OpNumber {
            seq: 5,
            prev: Some([8; 32]),
        };
        let bytes =
            encode_numbered(&AppPayload::Chat(message.clone()), Some(number)).expect("encode");
        let envelope: AppEnvelope = decode_body(&bytes[1..]).expect("envelope");
        assert_eq!(envelope.kind, KIND_LINKED_OP);
        let origin = FrameOrigin {
            space: &space,
            sender: &author,
        };
        let (payload, got) = decode_numbered(&bytes, origin)
            .expect("decode")
            .expect("known");
        assert_eq!(got, Some(number));
        match payload {
            AppPayload::Chat(m) => assert_eq!(m, message),
            other => panic!("expected chat, got {other:?}"),
        }
        let wire = encode_wire(&message).expect("wire");
        assert_eq!(
            message_from_wire(&author, &space, &wire).expect("from wire"),
            message
        );
        // Another author claims another id.
        assert_ne!(
            message_from_wire(&IdentityId([5; 32]), &space, &wire)
                .expect("from wire")
                .id,
            message.id
        );
    }
}
