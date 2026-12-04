//! The app-frame wire codec: the plaintext of every MLS application message.
//!
//! ```text
//! frame    = FRAME_VERSION ‖ postcard(AppEnvelope { kind: u32, body: Vec<u8> })
//! KIND_CHAT body = postcard(WireMessage { time, lifetime_ms, content_kind: u32, content_body })
//! ```
//!
//! One path for every logged message: the content travels as a `(content_kind,
//! content_body)` pair from the append-only [`content_kinds`] registry, never as a
//! postcard `Content` enum. A content kind this build does not know decodes to the
//! [`Content::Unknown`] placeholder, so it is still stored, ordered and replayed.
//!
//! The message header carries neither the id, the author nor the channel. The
//! receiver takes the author from the MLS-authenticated sender and the channel from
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

/// The wire form of a logged chat [`Message`]. Only the fields the receiver cannot
/// derive travel: the author is the MLS sender, the channel is the arrival group,
/// and the id is computed from the rest (see the module docs). Append fields to the
/// end only.
#[derive(Debug, Serialize, Deserialize)]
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
/// reach the wire.
pub(super) mod content_kinds {
    pub(in crate::engine) const TEXT: u32 = 0; // postcard(String)
    pub(in crate::engine) const FILE: u32 = 1; // postcard(FileRef)
    pub(in crate::engine) const CALL: u32 = 2; // postcard(CallEvent)
    pub(in crate::engine) const MENTION: u32 = 3; // postcard(TextBody)
    pub(in crate::engine) const REACTION: u32 = 4; // postcard(Reaction)
    pub(in crate::engine) const REPLY: u32 = 5; // postcard(ReplyBody)
    pub(in crate::engine) const EMOJI: u32 = 6; // postcard(EmojiChange)
    pub(in crate::engine) const EDIT: u32 = 7; // postcard(EditBody)
    pub(in crate::engine) const DELETE: u32 = 8; // postcard(MessageId)
}

/// Body of a [`Content::Mention`]: the text and the @-mentioned identities.
#[derive(Serialize, Deserialize)]
struct TextBody {
    text: String,
    mentions: Vec<IdentityId>,
}

/// Body of a [`Content::Reply`].
#[derive(Serialize, Deserialize)]
struct ReplyBody {
    reply_to: MessageId,
    text: String,
    mentions: Vec<IdentityId>,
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
        Content::Text(text) => (k::TEXT, postcard_body(text)?),
        Content::File(file) => (k::FILE, postcard_body(file)?),
        Content::Call(event) => (k::CALL, postcard_body(event)?),
        Content::Mention { text, mentions } => (
            k::MENTION,
            postcard_body(&TextBody {
                text: text.clone(),
                mentions: mentions.clone(),
            })?,
        ),
        Content::Reaction(reaction) => (k::REACTION, postcard_body(reaction)?),
        Content::Reply {
            reply_to,
            text,
            mentions,
        } => (
            k::REPLY,
            postcard_body(&ReplyBody {
                reply_to: reply_to.clone(),
                text: text.clone(),
                mentions: mentions.clone(),
            })?,
        ),
        Content::Emoji(change) => (k::EMOJI, postcard_body(change)?),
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
        Content::Unknown { kind, raw } => (*kind, raw.clone()),
    })
}

/// Decode a wire `(content_kind, content_body)` into a [`Content`]. Total: an
/// unknown kind, or a body that does not decode for a known kind, becomes the
/// [`Content::Unknown`] placeholder carrying the exact bytes.
pub(super) fn decode_content(content_kind: u32, content_body: Vec<u8>) -> Content {
    use content_kinds as k;
    let decoded = match content_kind {
        k::TEXT => decode_body::<String>(&content_body).map(Content::Text),
        k::FILE => decode_body::<FileRef>(&content_body).map(Content::File),
        k::CALL => decode_body::<CallEvent>(&content_body).map(Content::Call),
        k::MENTION => decode_body::<TextBody>(&content_body).map(|b| Content::Mention {
            text: b.text,
            mentions: b.mentions,
        }),
        k::REACTION => decode_body::<Reaction>(&content_body).map(Content::Reaction),
        k::REPLY => decode_body::<ReplyBody>(&content_body).map(|b| Content::Reply {
            reply_to: b.reply_to,
            text: b.text,
            mentions: b.mentions,
        }),
        k::EMOJI => decode_body::<EmojiChange>(&content_body).map(Content::Emoji),
        k::EDIT => decode_body::<EditBody>(&content_body).map(|b| Content::Edit {
            target: b.target,
            text: b.text,
            mentions: b.mentions,
        }),
        k::DELETE => {
            decode_body::<MessageId>(&content_body).map(|target| Content::Delete { target })
        }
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
/// `H("harmony-message-id:v2" ‖ author ‖ len(channel) ‖ channel ‖ logical ‖ content_kind ‖ len(body) ‖ body)`
/// with every integer little-endian (`u64` lengths). It hashes the WIRE bytes of the
/// content, so a receiver computes the same id from the bytes it received, for every
/// kind including ones it cannot decode.
pub(super) fn message_id(
    author: &IdentityId,
    channel: &ChannelId,
    logical: u64,
    content: &Content,
) -> Result<MessageId, EngineError> {
    let (kind, body) = encode_content(content)?;
    Ok(message_id_raw(author, channel, logical, kind, &body))
}

/// [`message_id`] over an already-encoded content body.
pub(super) fn message_id_raw(
    author: &IdentityId,
    channel: &ChannelId,
    logical: u64,
    content_kind: u32,
    content_body: &[u8],
) -> MessageId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"harmony-message-id:v2");
    hasher.update(&author.0);
    let chan = channel.0.as_bytes();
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
            (KIND_CHAT, postcard_body(&wire)?)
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
    pub(super) channel: &'a ChannelId,
    /// The account of the MLS-authenticated sending leaf.
    pub(super) sender: &'a IdentityId,
}

/// Inverse of [`encode_payload`]:
/// - `Ok(Some(_))`: a kind we know, decoded. A chat message is rebuilt with the
///   author and channel from `origin` and its id computed from the received bytes.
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
    let payload = match envelope.kind {
        KIND_CHAT => {
            let wire: WireMessage = decode_body(body)?;
            let id = message_id_raw(
                origin.sender,
                origin.channel,
                wire.time.logical,
                wire.content_kind,
                &wire.content_body,
            );
            AppPayload::Chat(Message {
                id,
                channel: origin.channel.clone(),
                author: origin.sender.clone(),
                time: wire.time,
                content: decode_content(wire.content_kind, wire.content_body),
                lifetime_ms: wire.lifetime_ms,
            })
        }
        KIND_PROFILE => AppPayload::Profile(decode_body(body)?),
        KIND_ACCOUNT => AppPayload::Account(decode_body(body)?),
        _ => return Ok(None),
    };
    Ok(Some(payload))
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
pub(super) mod signal_kinds {
    pub(in crate::engine) const PRESENCE: u32 = 0; // postcard(PresenceBeat)
    pub(in crate::engine) const VERSION: u32 = 1; // postcard(VersionBeat)
    pub(in crate::engine) const STATUS: u32 = 2; // postcard(StatusBeat)
    pub(in crate::engine) const SCREEN_SHARE: u32 = 3; // postcard(ScreenShareBeat)
    pub(in crate::engine) const TYPING: u32 = 4; // postcard(TypingBeat)
}

/// Encode a [`Signal`] into the body the signal lane seals.
pub(super) fn encode_signal(signal: &Signal) -> Result<Vec<u8>, EngineError> {
    use signal_kinds as k;
    let (kind, body) = match signal {
        Signal::Presence(beat) => (k::PRESENCE, postcard_body(beat)?),
        Signal::Version(beat) => (k::VERSION, postcard_body(beat)?),
        Signal::Status(beat) => (k::STATUS, postcard_body(beat)?),
        Signal::ScreenShare(beat) => (k::SCREEN_SHARE, postcard_body(beat)?),
        Signal::Typing(beat) => (k::TYPING, postcard_body(beat)?),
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
        k::PRESENCE => Signal::Presence(decode_body(body)?),
        k::VERSION => Signal::Version(decode_body(body)?),
        k::STATUS => Signal::Status(decode_body(body)?),
        k::SCREEN_SHARE => Signal::ScreenShare(decode_body(body)?),
        k::TYPING => Signal::Typing(decode_body(body)?),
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

    fn channel() -> ChannelId {
        ChannelId("general".to_string())
    }

    fn author() -> IdentityId {
        IdentityId([3u8; 32])
    }

    fn origin<'a>(channel: &'a ChannelId, sender: &'a IdentityId) -> FrameOrigin<'a> {
        FrameOrigin { channel, sender }
    }

    /// A message as the SENDER builds it: id computed by `message_id`.
    fn message(content: Content) -> Message {
        let time = SendTime {
            logical: 42,
            wall_clock_ms: 1_000,
        };
        Message {
            id: message_id(&author(), &channel(), time.logical, &content).expect("id"),
            channel: channel(),
            author: author(),
            time,
            content,
            lifetime_ms: Some(60_000),
        }
    }

    fn decode_chat(bytes: &[u8], channel: &ChannelId, sender: &IdentityId) -> Message {
        match decode_payload(bytes, origin(channel, sender)).expect("decode") {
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
            Content::Text("hi".to_string()),
            Content::File(file.clone()),
            Content::Call(CallEvent::Join),
            Content::Mention {
                text: "@bob hi".to_string(),
                mentions: vec![IdentityId([4u8; 32])],
            },
            Content::Reaction(Reaction {
                target: target.clone(),
                emoji: EmojiRef::Unicode("👍".to_string()),
                op: ReactionOp::Add,
            }),
            Content::Reply {
                reply_to: target.clone(),
                text: "yes".to_string(),
                mentions: vec![],
            },
            Content::Emoji(EmojiChange {
                name: "party".to_string(),
                image: file,
                op: ReactionOp::Add,
            }),
            Content::Edit {
                target: target.clone(),
                text: "fixed".to_string(),
                mentions: vec![],
            },
            Content::Delete { target },
        ]
    }

    /// Every content kind round-trips, and the receiver rebuilds exactly the
    /// sender's message: same id, author, channel, time, lifetime and content.
    #[test]
    fn every_content_kind_round_trips_with_the_senders_id() {
        for content in all_contents() {
            let sent = message(content);
            let bytes = encode_payload(&AppPayload::Chat(sent.clone())).expect("encode");
            assert_eq!(bytes[0], FRAME_VERSION);
            let got = decode_chat(&bytes, &channel(), &author());
            assert_eq!(format!("{got:?}"), format!("{sent:?}"));
        }
    }

    /// Content kind numbers are a frozen wire contract.
    #[test]
    fn content_kind_numbers_are_frozen() {
        let kinds: Vec<u32> = all_contents()
            .iter()
            .map(|c| encode_content(c).expect("encode").0)
            .collect();
        assert_eq!(kinds, vec![0, 1, 2, 3, 4, 5, 6, 7, 8]);
    }

    /// The author and channel come from where the frame arrived, never from the
    /// frame: a different sender or arrival group yields a different message with a
    /// different id, so a member cannot speak for another or plant rows elsewhere.
    #[test]
    fn author_and_channel_come_from_the_origin() {
        let sent = message(Content::Text("hi".to_string()));
        let bytes = encode_payload(&AppPayload::Chat(sent.clone())).expect("encode");
        let mallory = IdentityId([8u8; 32]);
        let other = ChannelId("random".to_string());
        let as_mallory = decode_chat(&bytes, &channel(), &mallory);
        assert_eq!(as_mallory.author, mallory);
        assert_ne!(as_mallory.id, sent.id);
        let elsewhere = decode_chat(&bytes, &other, &author());
        assert_eq!(elsewhere.channel, other);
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
        let got = decode_chat(&bytes, &channel(), &author());
        assert!(matches!(
            &got.content,
            Content::Unknown { kind: 999, raw } if raw == &[0xab, 0xcd]
        ));
        assert_eq!(
            got.id,
            message_id_raw(&author(), &channel(), 5, 999, &[0xab, 0xcd])
        );
        // The placeholder re-hashes to the same id from the stored content.
        assert_eq!(
            message_id(&author(), &channel(), 5, &got.content).expect("id"),
            got.id
        );
    }

    /// A known kind whose body does not decode, or decodes only by ignoring
    /// trailing bytes, is a placeholder too; it never takes a canonical id.
    #[test]
    fn malformed_or_non_canonical_body_is_a_placeholder() {
        let mut padded = postcard_body(&"hi".to_string()).expect("body");
        padded.push(0x00);
        for body in [vec![0xff, 0xff, 0xff], padded] {
            let content = decode_content(content_kinds::TEXT, body.clone());
            assert!(matches!(
                &content,
                Content::Unknown { kind: content_kinds::TEXT, raw } if raw == &body
            ));
        }
    }

    /// The non-chat envelope kinds round-trip under their registry numbers.
    #[test]
    fn non_chat_kinds_round_trip() {
        let profile = ProfileRecord {
            identity: IdentityId([5u8; 32]),
            device_key: [6u8; 32],
            version: 3,
            display_name: "alice".to_string(),
            color: "#abcdef".to_string(),
            status: "around".to_string(),
            updated_ms: 9_000,
            avatar: None,
            signature: [0u8; 64],
        };
        let payload = AppPayload::Profile(profile);
        let bytes = encode_payload(&payload).expect("encode");
        let envelope: AppEnvelope = decode_body(&bytes[1..]).expect("envelope");
        assert_eq!(envelope.kind, KIND_PROFILE);
        let got = decode_payload(&bytes, origin(&channel(), &author()))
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
                signal_kinds::PRESENCE,
                Signal::Presence(PresenceBeat {
                    online: true,
                    sent_ms: 12_345,
                }),
            ),
            (
                signal_kinds::VERSION,
                Signal::Version(VersionBeat { protocol: 7 }),
            ),
            (
                signal_kinds::STATUS,
                Signal::Status(StatusBeat {
                    state: PresenceState::Away,
                    custom: "brb ☕".to_string(),
                    sent_ms: 54_321,
                }),
            ),
            (
                signal_kinds::SCREEN_SHARE,
                Signal::ScreenShare(ScreenShareBeat {
                    sharing: true,
                    sent_ms: 77,
                }),
            ),
            (
                signal_kinds::TYPING,
                Signal::Typing(TypingBeat { sent_ms: 42 }),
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
        assert!(decode_signal(&[9, 0, 0]).is_err());
        assert!(decode_signal(&[]).is_err());
    }

    /// An envelope kind we do not know is skipped, never an error.
    #[test]
    fn unknown_envelope_kind_is_skipped() {
        let bytes = encode_envelope(99, vec![0xde, 0xad]).expect("env");
        assert!(matches!(
            decode_payload(&bytes, origin(&channel(), &author())),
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
                    decode_payload(&frame, origin(&channel(), &author())),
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
        let chat =
            encode_payload(&AppPayload::Chat(message(Content::Text("x".into())))).expect("encode");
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
