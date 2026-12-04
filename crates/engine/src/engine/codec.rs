//! The app-frame wire codec: the plaintext encoding of every `AppPayload`.

use super::*;

/// A forever-stable, kind-tagged, length-delimited wire frame for an app payload
/// (cross-version compat layer, Compat-M1; DEFERRED.md #93). `kind` selects the
/// payload (see the `KIND_*` registry); `body` is its opaque postcard bytes.
///
/// The point: an OLD peer always parses this struct (a `u32` + a length-prefixed
/// `Vec<u8>`), reads `kind`, and decodes `body` ONLY for a kind it KNOWS — an
/// unknown kind is SKIPPED, not a hard error, because postcard's `Vec<u8>`
/// length-prefix lets it walk past the body it can't interpret. New wire info
/// rides a NEW `kind` (append-only, mirroring the frozen `Content`-index rule),
/// NEVER a new positional field on an existing struct. Compat-M2 reuses this exact
/// pattern one layer down at the `Content` level.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct AppEnvelope {
    pub(super) kind: u32,
    pub(super) body: Vec<u8>,
}

/// The FRAMED wire form of a chat [`Message`] for the cross-version EXTENSION path
/// (`KIND_CHAT_EXT`; Compat-M2, DEFERRED.md #93). It splits the message's STABLE
/// HEADER from a LENGTH-DELIMITED `content_body`, where the legacy `KIND_CHAT` body
/// (`postcard(Message)`) is all-or-nothing: a peer that does not recognise
/// `content_kind` walks PAST the body (postcard's `Vec<u8>` length prefix does the
/// skip) and rebuilds the message with [`Content::Unknown`] — a visible "unsupported
/// message" placeholder rather than a silent drop.
///
/// The header (`id`/`channel`/`author`/`time`/`lifetime_ms`) carries exactly the
/// non-content [`Message`] fields and decodes even when the content does not, so the
/// reconstructed message keeps its REAL content-addressed id, author, time, and
/// lifetime (no `MessageId` recompute — the receive path never re-hashes) and the
/// author==MLS-sender binding still holds. Append fields to the END only, like any
/// versioned wire struct (the new-info-rides-a-new-kind rule still governs the OUTER
/// envelope).
///
/// In Compat-M2 nothing is ENCODED onto this path; a FUTURE top-level `Content`
/// variant routes its send here and adds a `content_kind` arm to
/// [`decode_framed_content`].
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct WireMessage {
    pub(super) id: MessageId,
    pub(super) channel: ChannelId,
    pub(super) author: IdentityId,
    pub(super) time: SendTime,
    pub(super) lifetime_ms: Option<u64>,
    /// Append-only framed-content discriminant (see [`decode_framed_content`]).
    pub(super) content_kind: u32,
    /// The postcard body of the inner `Content`, length-delimited so an unknown
    /// `content_kind` is skippable.
    pub(super) content_body: Vec<u8>,
}

/// Append-only registry of FRAMED `content_kind`s carried in a [`WireMessage`]
/// (`KIND_CHAT_EXT`; Compat-M2, DEFERRED.md #93). APPEND new kinds only — never
/// reorder/renumber (they ride the wire exactly like the frozen `Content`
/// discriminants and the outer `KIND_*` registry). A peer that does not recognise a
/// `content_kind` here decodes the message to a [`Content::Unknown`] placeholder
/// instead of dropping the frame (see [`decode_framed_content`]).
///
/// `CONTENT_KIND_REPLY` is the FIRST entry — the first production use of the framed
/// path. A [`Content::Reply`] is the new top-level variant that rides it, so a
/// pre-Reply peer placeholders the message instead of dropping it.
pub(super) const CONTENT_KIND_REPLY: u32 = 0;

/// A [`Content::Emoji`] custom-emoji set change (DEFERRED.md #90); the framed body is
/// `postcard(EmojiChange)`.
pub(super) const CONTENT_KIND_EMOJI: u32 = 1;

/// A [`Content::Edit`] of the author's own message; the framed body is
/// `postcard(EditBody)`.
pub(super) const CONTENT_KIND_EDIT: u32 = 2;

/// A [`Content::Delete`] of the author's own message; the framed body is
/// `postcard(MessageId)` (the target).
pub(super) const CONTENT_KIND_DELETE: u32 = 3;

/// The framed body of a [`Content::Edit`] under [`CONTENT_KIND_EDIT`]: the edited
/// message's id, its new text, and the @-mention ids captured for that text.
#[derive(Serialize, Deserialize)]
pub(super) struct EditBody {
    target: MessageId,
    text: String,
    mentions: Vec<IdentityId>,
}

/// The framed body of a [`Content::Reply`] carried under [`CONTENT_KIND_REPLY`]: the
/// reply's target id, the body text, and the captured @-mention ids. This is the
/// length-delimited `WireMessage::content_body`, so a pre-Reply peer that does not know
/// `CONTENT_KIND_REPLY` walks past it (postcard's `Vec<u8>` length prefix) and rebuilds
/// the message as a [`Content::Unknown`] placeholder. Mirrors `Content::Reply`'s shape;
/// append fields to the END only, like any versioned wire struct.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct ReplyBody {
    reply_to: MessageId,
    text: String,
    mentions: Vec<IdentityId>,
}

/// On-wire format tag for the app-frame payload encoding. The leading byte is the
/// HARD version boundary: an unknown byte is a typed error (a peer speaking a
/// framing we cannot length-parse, so we cannot safely skip within it). Within a
/// version, the soft/skippable evolution axis is the `AppEnvelope` `kind`.
pub(super) const APP_PAYLOAD_V1: u8 = 1; // legacy: `[V1] ‖ postcard(AppPayload)` (read-only courtesy)

pub(super) const APP_PAYLOAD_V2: u8 = 2; // current: `[V2] ‖ postcard(AppEnvelope{kind, body})`

/// Append-only registry of `AppEnvelope` wire kinds. APPEND new kinds only — never
/// reorder/renumber (these ride the wire exactly like the frozen `Content`
/// discriminants). Tier-0 core kinds (chat/profile/presence) must always interop.
pub(super) const KIND_CHAT: u32 = 0; // body = postcard(Message)

pub(super) const KIND_PROFILE: u32 = 1; // body = postcard(ProfileRecord)

pub(super) const KIND_PRESENCE: u32 = 2; // body = postcard(PresenceBeat)

/// The FRAMED chat-extension path (Compat-M2; DEFERRED.md #93). body =
/// postcard([`WireMessage`]) — a chat `Message` whose CONTENT is length-delimited, so
/// a future top-level `Content` variant degrades to a [`Content::Unknown`] placeholder
/// on an older peer instead of dropping. The CURRENT content set still rides
/// `KIND_CHAT` (no regression); NOTHING is emitted on this kind in M2 (the machinery
/// ships before any new variant uses it, exactly as `KIND_CHAT` etc. shipped in M1).
pub(super) const KIND_CHAT_EXT: u32 = 3;

/// The wire-protocol-version advertisement path (Compat-M3; DEFERRED.md #93). body =
/// postcard([`VersionBeat`]). A SKIPPABLE Tier-1 kind: a pre-M3 peer that doesn't know
/// it returns `Ok(None)` and skips the frame (the existing M1 unknown-kind path), so
/// adding it never breaks an older peer's chat/profile/presence (Tier-0) interop.
pub(super) const KIND_VERSION: u32 = 4;

/// The manual-status advertisement path (presence-status milestone). body =
/// postcard([`StatusBeat`]). A SKIPPABLE Tier-1 kind exactly like [`KIND_VERSION`]:
/// a peer that does not know it returns `Ok(None)` and skips the frame, so the
/// manual Active/Away/Dnd + custom overlay never breaks an older peer's presence
/// (Tier-0) interop — they just keep showing the plain online dot.
pub(super) const KIND_STATUS: u32 = 5;

/// The screen-share start/stop path (DEFERRED.md #85a). body =
/// postcard([`ScreenShareBeat`]). SKIPPABLE like [`KIND_STATUS`]: a peer that does not
/// know it skips the frame and falls back to the idle-timeout tile removal.
pub(super) const KIND_SCREEN_SHARE: u32 = 6;

/// An ephemeral typing beat: body = postcard([`TypingBeat`]). SKIPPABLE like
/// [`KIND_STATUS`].
pub(super) const KIND_TYPING: u32 = 7;

/// Identity v2 account record (log, device certs, revocations). Body =
/// postcard([`AccountAnnounce`]). Broadcast live and buffered for catch-up.
pub(super) const KIND_ACCOUNT: u32 = 8;

/// Canonical wire encoding of an [`AppPayload`] (the plaintext that is encrypted
/// into an app frame): `[APP_PAYLOAD_V2] ‖ postcard(AppEnvelope{ kind, body })`,
/// where `body` is the postcard of the INNER type (not the `AppPayload` enum). We
/// always EMIT V2; the V1 flat form is only READ (see [`decode_payload`]).
pub(super) fn encode_payload(payload: &AppPayload) -> Result<Vec<u8>, EngineError> {
    let (kind, body) = match payload {
        AppPayload::Chat(message) => encode_chat_body(message)?,
        AppPayload::Profile(record) => (KIND_PROFILE, postcard_body(record)?),
        AppPayload::Presence(beat) => (KIND_PRESENCE, postcard_body(beat)?),
        AppPayload::Version(beat) => (KIND_VERSION, postcard_body(beat)?),
        AppPayload::Status(beat) => (KIND_STATUS, postcard_body(beat)?),
        AppPayload::ScreenShare(beat) => (KIND_SCREEN_SHARE, postcard_body(beat)?),
        AppPayload::Typing(beat) => (KIND_TYPING, postcard_body(beat)?),
        AppPayload::Account(announce) => (KIND_ACCOUNT, postcard_body(announce)?),
    };
    let frame = postcard::to_allocvec(&AppEnvelope { kind, body })
        .map_err(|e| EngineError::Serialization(e.to_string()))?;
    let mut out = Vec::with_capacity(1 + frame.len());
    out.push(APP_PAYLOAD_V2);
    out.extend_from_slice(&frame);
    Ok(out)
}

/// Encode a chat [`Message`] into its `(wire kind, body)`. The CURRENT content set
/// (`Text`/`File`/`Call`/`Mention`/`Reaction`) rides the LEGACY `KIND_CHAT` path
/// (`postcard(Message)`) — UNCHANGED, so M1↔M2 chat has ZERO regression. A NEW
/// top-level variant rides the FRAMED `KIND_CHAT_EXT` path so an older peer renders a
/// [`Content::Unknown`] placeholder instead of dropping the frame (Compat-M2,
/// DEFERRED.md #93). The DECODE-ONLY [`Content::Unknown`] placeholder is refused
/// outright (re-emitting its raw bytes would corrupt the content-addressed id).
pub(super) fn encode_chat_body(message: &Message) -> Result<(u32, Vec<u8>), EngineError> {
    // Frame the stable header + a length-delimited content body under `content_kind`.
    let framed = |content_kind: u32, content_body: Vec<u8>| {
        let wire = WireMessage {
            id: message.id.clone(),
            channel: message.channel.clone(),
            author: message.author.clone(),
            time: message.time,
            lifetime_ms: message.lifetime_ms,
            content_kind,
            content_body,
        };
        Ok((KIND_CHAT_EXT, postcard_body(&wire)?))
    };
    match &message.content {
        Content::Unknown { kind, .. } => Err(EngineError::UnsendableContent(*kind)),
        // A reply is the first variant to ride the framed extension path: frame the
        // stable header + a length-delimited `ReplyBody` under `CONTENT_KIND_REPLY`.
        Content::Reply {
            reply_to,
            text,
            mentions,
        } => framed(
            CONTENT_KIND_REPLY,
            postcard_body(&ReplyBody {
                reply_to: reply_to.clone(),
                text: text.clone(),
                mentions: mentions.clone(),
            })?,
        ),
        // A custom-emoji set change rides the framed path too (#90).
        Content::Emoji(change) => framed(CONTENT_KIND_EMOJI, postcard_body(change)?),
        // Edits and deletes of the author's own messages.
        Content::Edit {
            target,
            text,
            mentions,
        } => framed(
            CONTENT_KIND_EDIT,
            postcard_body(&EditBody {
                target: target.clone(),
                text: text.clone(),
                mentions: mentions.clone(),
            })?,
        ),
        Content::Delete { target } => framed(CONTENT_KIND_DELETE, postcard_body(target)?),
        // The legacy content set stays on `KIND_CHAT` (no regression).
        Content::Text(_)
        | Content::File(_)
        | Content::Call(_)
        | Content::Mention { .. }
        | Content::Reaction(_) => Ok((KIND_CHAT, postcard_body(message)?)),
    }
}

/// Postcard-encode a value into an envelope `body`, mapping a serialization failure to
/// a typed [`EngineError`].
pub(super) fn postcard_body<T: Serialize>(value: &T) -> Result<Vec<u8>, EngineError> {
    postcard::to_allocvec(value).map_err(|e| EngineError::Serialization(e.to_string()))
}

/// Inverse of [`encode_payload`]. The return type distinguishes three outcomes so
/// an understood-but-unsupported wire KIND degrades WITHOUT error:
/// - `Ok(Some(_))`: a kind we know, decoded.
/// - `Ok(None)`: a V2 envelope whose `kind` we do not know — SKIP gracefully
///   (the caller advances nothing of state; the receive ratchet already moved).
/// - `Err(_)`: a malformed envelope/body for a KNOWN kind, an unparseable future
///   version byte, or empty bytes — a typed error, never a panic or a misparse.
///
/// Nothing else in the stack decodes an [`AppPayload`]: `relay` forwards opaque MLS
/// ciphertext and `store` logs already-typed `Message`s, so neither sees this
/// envelope. This function is the SOLE app-frame wire decoder.
pub(super) fn decode_payload(bytes: &[u8]) -> Result<Option<AppPayload>, EngineError> {
    match bytes.split_first() {
        Some((&APP_PAYLOAD_V2, frame)) => {
            let envelope: AppEnvelope = postcard::from_bytes(frame)
                .map_err(|e| EngineError::Serialization(e.to_string()))?;
            decode_envelope(&envelope)
        }
        // Read-old courtesy: a not-yet-upgraded peer still emits the flat V1 form.
        // We never EMIT V1, but a V2 peer must still understand it.
        Some((&APP_PAYLOAD_V1, body)) => postcard::from_bytes(body)
            .map(Some)
            .map_err(|e| EngineError::Serialization(e.to_string())),
        Some((&version, _)) => Err(EngineError::Serialization(format!(
            "unknown app-payload format version {version}"
        ))),
        None => Err(EngineError::Serialization("empty app payload".into())),
    }
}

/// Decode a V2 [`AppEnvelope`] into an [`AppPayload`], or `Ok(None)` for an unknown
/// (skippable) kind. A KNOWN kind whose `body` fails to decode is a typed error.
pub(super) fn decode_envelope(envelope: &AppEnvelope) -> Result<Option<AppPayload>, EngineError> {
    let payload = match envelope.kind {
        KIND_CHAT => AppPayload::Chat(decode_body(&envelope.body)?),
        KIND_PROFILE => AppPayload::Profile(decode_body(&envelope.body)?),
        KIND_PRESENCE => AppPayload::Presence(decode_body(&envelope.body)?),
        KIND_VERSION => AppPayload::Version(decode_body(&envelope.body)?),
        KIND_STATUS => AppPayload::Status(decode_body(&envelope.body)?),
        KIND_SCREEN_SHARE => AppPayload::ScreenShare(decode_body(&envelope.body)?),
        KIND_TYPING => AppPayload::Typing(decode_body(&envelope.body)?),
        KIND_ACCOUNT => AppPayload::Account(decode_body(&envelope.body)?),
        // The framed chat-extension path (Compat-M2). A MALFORMED `WireMessage` is a
        // typed error like any known kind's bad body; but an unknown (or undecodable)
        // INNER `content_kind` degrades to a `Content::Unknown` placeholder, NOT an
        // error — that graceful degrade is the headline. The reconstructed message
        // then flows through the SAME `process_live` Chat arm as any chat (author
        // binding, store-append in order, relay-forward of the original ciphertext).
        KIND_CHAT_EXT => {
            let wire: WireMessage = decode_body(&envelope.body)?;
            let content = decode_framed_content(wire.content_kind, wire.content_body);
            AppPayload::Chat(Message {
                id: wire.id,
                channel: wire.channel,
                author: wire.author,
                time: wire.time,
                content,
                lifetime_ms: wire.lifetime_ms,
            })
        }
        // Understood-but-unsupported: a NEWER peer's kind we cannot interpret.
        // Skip it (graceful degrade) rather than dropping the whole frame.
        _ => return Ok(None),
    };
    Ok(Some(payload))
}

/// Map a framed `content_kind` + its length-delimited `content_body` (from a
/// `KIND_CHAT_EXT` [`WireMessage`]) to a [`Content`]. This is the append-only
/// FRAMED-content registry — and it is EMPTY in Compat-M2: the current content set
/// rides the legacy `KIND_CHAT` path, so every `content_kind` is unknown here and
/// folds to the [`Content::Unknown`] placeholder.
///
/// A FUTURE top-level `Content` variant adds an arm that postcard-decodes
/// `content_body` into that variant; a body that FAILS to decode for a KNOWN kind
/// ALSO folds to `Content::Unknown` (every undecodable framed content becomes the
/// placeholder, never an error). `content_body` is consumed by value so the
/// placeholder retains the exact raw bytes (storable, persists in order).
pub(super) fn decode_framed_content(content_kind: u32, content_body: Vec<u8>) -> Content {
    match content_kind {
        // A reply: decode the framed `ReplyBody` back into `Content::Reply`. A body
        // that FAILS to decode (a corrupt/forged frame for the KNOWN kind) ALSO folds
        // to the placeholder — every undecodable framed content becomes `Unknown`,
        // never an error.
        CONTENT_KIND_REPLY => match decode_body::<ReplyBody>(&content_body) {
            Ok(reply) => Content::Reply {
                reply_to: reply.reply_to,
                text: reply.text,
                mentions: reply.mentions,
            },
            Err(_) => Content::Unknown {
                kind: content_kind,
                raw: content_body,
            },
        },
        // A custom-emoji set change (#90); an undecodable body is a placeholder too.
        CONTENT_KIND_EMOJI => match decode_body::<EmojiChange>(&content_body) {
            Ok(change) => Content::Emoji(change),
            Err(_) => Content::Unknown {
                kind: content_kind,
                raw: content_body,
            },
        },
        CONTENT_KIND_EDIT => match decode_body::<EditBody>(&content_body) {
            Ok(edit) => Content::Edit {
                target: edit.target,
                text: edit.text,
                mentions: edit.mentions,
            },
            Err(_) => Content::Unknown {
                kind: content_kind,
                raw: content_body,
            },
        },
        CONTENT_KIND_DELETE => match decode_body::<MessageId>(&content_body) {
            Ok(target) => Content::Delete { target },
            Err(_) => Content::Unknown {
                kind: content_kind,
                raw: content_body,
            },
        },
        // An unknown framed `content_kind` (a newer peer's variant): the placeholder.
        _ => Content::Unknown {
            kind: content_kind,
            raw: content_body,
        },
    }
}

/// Postcard-decode an envelope `body` into a known inner type; a malformed body is
/// a typed [`EngineError`], never a panic.
pub(super) fn decode_body<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, EngineError> {
    postcard::from_bytes(body).map_err(|e| EngineError::Serialization(e.to_string()))
}

/// Unit tests for the app-frame wire codec (Compat-M1; DEFERRED.md #93). These hit
/// the PRIVATE [`encode_payload`] / [`decode_payload`] and the `AppEnvelope` /
/// version / kind constants directly, so they live in-crate (a child module sees
/// the module's privates) rather than in `tests/`. Pure: no network/clock/crypto.
#[cfg(test)]
mod payload_codec_tests {
    use super::*;

    fn sample_message() -> Message {
        Message {
            id: MessageId([7u8; 32]),
            channel: ChannelId("general".to_string()),
            author: IdentityId([3u8; 32]),
            time: SendTime {
                logical: 42,
                wall_clock_ms: 1_000,
            },
            content: Content::Text("hi".to_string()),
            lifetime_ms: None,
        }
    }

    fn sample_profile() -> ProfileRecord {
        ProfileRecord {
            identity: IdentityId([5u8; 32]),
            device_key: [6u8; 32],
            version: 3,
            display_name: "alice".to_string(),
            color: "#abcdef".to_string(),
            status: "around".to_string(),
            updated_ms: 9_000,
            avatar: None,
            signature: [0u8; 64],
        }
    }

    fn sample_beat() -> PresenceBeat {
        PresenceBeat {
            online: true,
            sent_ms: 12_345,
        }
    }

    fn sample_version_beat() -> VersionBeat {
        VersionBeat { protocol: 7 }
    }

    fn sample_status_beat() -> StatusBeat {
        StatusBeat {
            state: PresenceState::Away,
            custom: "brb ☕".to_string(),
            sent_ms: 54_321,
        }
    }

    // === 1. Round-trip each kind: encode (V2) -> decode == Some(same). ===
    #[test]
    fn round_trips_chat() {
        let bytes = encode_payload(&AppPayload::Chat(sample_message())).expect("encode");
        assert_eq!(bytes[0], APP_PAYLOAD_V2, "we always emit V2");
        match decode_payload(&bytes).expect("decode") {
            Some(AppPayload::Chat(m)) => {
                assert_eq!(m.id, sample_message().id);
                assert!(matches!(m.content, Content::Text(t) if t == "hi"));
            }
            other => panic!("expected Some(Chat), got {other:?}"),
        }
    }

    #[test]
    fn round_trips_profile() {
        let bytes = encode_payload(&AppPayload::Profile(sample_profile())).expect("encode");
        match decode_payload(&bytes).expect("decode") {
            Some(AppPayload::Profile(r)) => {
                assert_eq!(r.identity, sample_profile().identity);
                assert_eq!(r.version, 3);
                assert_eq!(r.display_name, "alice");
            }
            other => panic!("expected Some(Profile), got {other:?}"),
        }
    }

    #[test]
    fn round_trips_presence() {
        let bytes = encode_payload(&AppPayload::Presence(sample_beat())).expect("encode");
        match decode_payload(&bytes).expect("decode") {
            Some(AppPayload::Presence(b)) => {
                assert!(b.online);
                assert_eq!(b.sent_ms, 12_345);
            }
            other => panic!("expected Some(Presence), got {other:?}"),
        }
    }

    /// Compat-M3 (#93): a [`VersionBeat`] rides its OWN append-only wire kind
    /// (`KIND_VERSION`=4) and round-trips. The wire kind is the skippable axis — an
    /// older peer that does not know kind 4 still returns `Ok(None)` (see
    /// `unknown_kind_is_skipped_not_errored`, which exercises an unknown kind), so the
    /// version advertisement degrades gracefully on a pre-M3 peer.
    #[test]
    fn round_trips_version() {
        let bytes = encode_payload(&AppPayload::Version(sample_version_beat())).expect("encode");
        assert_eq!(bytes[0], APP_PAYLOAD_V2, "we always emit V2");
        // It rides the dedicated version kind (peek past the V2 version byte).
        let envelope: AppEnvelope = postcard::from_bytes(&bytes[1..]).expect("envelope");
        assert_eq!(envelope.kind, KIND_VERSION, "version rides KIND_VERSION");
        match decode_payload(&bytes).expect("decode") {
            Some(AppPayload::Version(b)) => assert_eq!(b.protocol, 7),
            other => panic!("expected Some(Version), got {other:?}"),
        }
    }

    /// Presence-status milestone: a [`StatusBeat`] rides its OWN append-only wire kind
    /// (`KIND_STATUS`=5) and round-trips. SKIPPABLE like `KIND_VERSION`: a peer that
    /// does not know kind 5 returns `Ok(None)` (see `unknown_kind_is_skipped_not_errored`),
    /// so the manual-status overlay degrades gracefully on an older peer.
    #[test]
    fn round_trips_status() {
        let bytes = encode_payload(&AppPayload::Status(sample_status_beat())).expect("encode");
        assert_eq!(bytes[0], APP_PAYLOAD_V2, "we always emit V2");
        let envelope: AppEnvelope = postcard::from_bytes(&bytes[1..]).expect("envelope");
        assert_eq!(envelope.kind, KIND_STATUS, "status rides KIND_STATUS");
        match decode_payload(&bytes).expect("decode") {
            Some(AppPayload::Status(b)) => {
                assert_eq!(b.state, PresenceState::Away);
                assert_eq!(b.custom, "brb ☕");
                assert_eq!(b.sent_ms, 54_321);
            }
            other => panic!("expected Some(Status), got {other:?}"),
        }
    }

    /// #85a: a [`ScreenShareBeat`] rides its OWN append-only wire kind
    /// (`KIND_SCREEN_SHARE`=6) and round-trips.
    #[test]
    fn round_trips_screen_share() {
        let beat = ScreenShareBeat {
            sharing: true,
            sent_ms: 77,
        };
        let bytes = encode_payload(&AppPayload::ScreenShare(beat)).expect("encode");
        assert_eq!(bytes[0], APP_PAYLOAD_V2, "we always emit V2");
        let envelope: AppEnvelope = postcard::from_bytes(&bytes[1..]).expect("envelope");
        assert_eq!(envelope.kind, KIND_SCREEN_SHARE);
        match decode_payload(&bytes).expect("decode") {
            Some(AppPayload::ScreenShare(b)) => assert_eq!(b, beat),
            other => panic!("expected Some(ScreenShare), got {other:?}"),
        }
    }

    // === 2. An unknown V2 kind decodes to Ok(None) (skip), never an error. ===
    #[test]
    fn unknown_kind_is_skipped_not_errored() {
        let frame = postcard::to_allocvec(&AppEnvelope {
            kind: 99,
            body: vec![0xde, 0xad, 0xbe, 0xef],
        })
        .expect("encode envelope");
        let mut bytes = vec![APP_PAYLOAD_V2];
        bytes.extend_from_slice(&frame);
        assert!(
            matches!(decode_payload(&bytes), Ok(None)),
            "an understood-but-unsupported kind is skipped, not an error"
        );
    }

    // === 3. Read-old courtesy: a flat V1 frame still decodes to Some(..). ===
    #[test]
    fn reads_legacy_v1_frame() {
        // The pre-M1 wire form: `[V1] ‖ postcard(AppPayload)` (the WHOLE enum).
        let body = postcard::to_allocvec(&AppPayload::Chat(sample_message())).expect("encode v1");
        let mut bytes = vec![APP_PAYLOAD_V1];
        bytes.extend_from_slice(&body);
        match decode_payload(&bytes).expect("decode v1") {
            Some(AppPayload::Chat(m)) => assert_eq!(m.id, sample_message().id),
            other => panic!("expected Some(Chat) from V1, got {other:?}"),
        }
    }

    // === 4. Malformed -> typed EngineError, never a panic. ===
    #[test]
    fn known_kind_with_garbage_body_is_typed_error() {
        // A KNOWN kind (chat) whose body is not a valid postcard `Message`.
        let frame = postcard::to_allocvec(&AppEnvelope {
            kind: KIND_CHAT,
            body: vec![0xff, 0xff, 0xff],
        })
        .expect("encode envelope");
        let mut bytes = vec![APP_PAYLOAD_V2];
        bytes.extend_from_slice(&frame);
        assert!(
            matches!(decode_payload(&bytes), Err(EngineError::Serialization(_))),
            "a garbage body for a known kind is a typed error"
        );
    }

    #[test]
    fn bogus_version_byte_is_typed_error() {
        assert!(
            matches!(
                decode_payload(&[0xaa, 0x01, 0x02]),
                Err(EngineError::Serialization(_))
            ),
            "an unparseable future version byte is a typed error (drop), not a skip"
        );
    }

    #[test]
    fn empty_payload_is_typed_error() {
        assert!(matches!(
            decode_payload(&[]),
            Err(EngineError::Serialization(_))
        ));
    }

    // === Compat-M2: the framed chat-extension path (KIND_CHAT_EXT). ===

    /// Hand-frame a `KIND_CHAT_EXT` plaintext from `header` + a synthetic
    /// `content_kind`/`content_body` (the wire side of `encrypt_framed_content_for_test`,
    /// without the MLS layer), so the pure codec can be exercised in-crate.
    fn framed_plaintext(header: &Message, content_kind: u32, content_body: Vec<u8>) -> Vec<u8> {
        let wire = WireMessage {
            id: header.id.clone(),
            channel: header.channel.clone(),
            author: header.author.clone(),
            time: header.time,
            lifetime_ms: header.lifetime_ms,
            content_kind,
            content_body,
        };
        let body = postcard::to_allocvec(&wire).expect("encode wire message");
        let frame = postcard::to_allocvec(&AppEnvelope {
            kind: KIND_CHAT_EXT,
            body,
        })
        .expect("encode envelope");
        let mut bytes = vec![APP_PAYLOAD_V2];
        bytes.extend_from_slice(&frame);
        bytes
    }

    /// A framed frame whose INNER `content_kind` is unknown decodes to a
    /// `Content::Unknown` placeholder (NOT an error, NOT a skip), and the STABLE
    /// header (id/channel/author/time/lifetime) round-trips intact — so the message
    /// keeps its real identity and the author-binding can still be checked.
    #[test]
    fn framed_unknown_content_decodes_to_placeholder_with_header_intact() {
        let header = Message {
            lifetime_ms: Some(60_000),
            ..sample_message()
        };
        let body = vec![0xca, 0xfe, 0xba, 0xbe];
        let bytes = framed_plaintext(&header, 99, body.clone());
        match decode_payload(&bytes).expect("decode framed") {
            Some(AppPayload::Chat(m)) => {
                // Header survived verbatim (no MessageId recompute on the receive path).
                assert_eq!(m.id, header.id);
                assert_eq!(m.channel, header.channel);
                assert_eq!(m.author, header.author);
                assert_eq!(m.time, header.time);
                assert_eq!(m.lifetime_ms, header.lifetime_ms);
                // Unsupported content folded to the placeholder, retaining raw bytes.
                assert!(matches!(
                    m.content,
                    Content::Unknown { kind, raw } if kind == 99 && raw == body
                ));
            }
            other => panic!("expected Some(Chat) with Unknown content, got {other:?}"),
        }
    }

    /// A MALFORMED `WireMessage` body for `KIND_CHAT_EXT` (vs an unknown INNER kind)
    /// is a typed error — the envelope frame layer is still all-or-nothing; only the
    /// length-delimited INNER content degrades gracefully.
    #[test]
    fn framed_garbage_wire_message_is_typed_error() {
        let frame = postcard::to_allocvec(&AppEnvelope {
            kind: KIND_CHAT_EXT,
            body: vec![0xff, 0xff, 0xff],
        })
        .expect("encode envelope");
        let mut bytes = vec![APP_PAYLOAD_V2];
        bytes.extend_from_slice(&frame);
        assert!(matches!(
            decode_payload(&bytes),
            Err(EngineError::Serialization(_))
        ));
    }

    /// No regression: the CURRENT content set still rides the LEGACY `KIND_CHAT` path
    /// (so a Compat-M1 peer interops), and decodes to its TYPED `Content` — never the
    /// framed path, never `Content::Unknown`.
    #[test]
    fn current_content_rides_legacy_kind_chat() {
        let cases = [
            Content::Text("hi".to_string()),
            Content::Mention {
                text: "hey @bob".to_string(),
                mentions: vec![IdentityId([4u8; 32])],
            },
            Content::Reaction(Reaction {
                target: MessageId([1u8; 32]),
                emoji: EmojiRef::Unicode("👍".to_string()),
                op: ReactionOp::Add,
            }),
        ];
        for content in cases {
            let message = Message {
                content: content.clone(),
                ..sample_message()
            };
            let bytes = encode_payload(&AppPayload::Chat(message)).expect("encode");
            // The wire KIND is the legacy chat kind (peek past the V2 version byte).
            let envelope: AppEnvelope = postcard::from_bytes(&bytes[1..]).expect("envelope");
            assert_eq!(envelope.kind, KIND_CHAT, "current content rides KIND_CHAT");
            match decode_payload(&bytes).expect("decode") {
                Some(AppPayload::Chat(m)) => assert!(
                    !matches!(m.content, Content::Unknown { .. }),
                    "a known content never decodes to the placeholder"
                ),
                other => panic!("expected Some(Chat), got {other:?}"),
            }
        }
    }

    /// A `Content::Reply` is the FIRST top-level variant to ride the FRAMED
    /// `KIND_CHAT_EXT` path (Compat-M2): `encode_payload` emits it on `KIND_CHAT_EXT`
    /// (NOT the legacy `KIND_CHAT`) under the inner `CONTENT_KIND_REPLY`, and it
    /// round-trips back to an identical `Content::Reply` — stable header + reply payload
    /// intact. This is what makes a pre-Reply peer placeholder it (see
    /// `framed_unknown_content_decodes_to_placeholder_with_header_intact`) rather than
    /// drop it.
    #[test]
    fn reply_rides_framed_kind_chat_ext_and_round_trips() {
        let message = Message {
            content: Content::Reply {
                reply_to: MessageId([0x22; 32]),
                text: "agreed @bob".to_string(),
                mentions: vec![IdentityId([4u8; 32])],
            },
            ..sample_message()
        };
        let bytes = encode_payload(&AppPayload::Chat(message.clone())).expect("encode");
        // It rides the framed extension kind, not the legacy chat kind…
        let envelope: AppEnvelope = postcard::from_bytes(&bytes[1..]).expect("envelope");
        assert_eq!(
            envelope.kind, KIND_CHAT_EXT,
            "a reply rides the framed KIND_CHAT_EXT path, not legacy KIND_CHAT"
        );
        // …with the inner framed content kind = CONTENT_KIND_REPLY.
        let wire: WireMessage = postcard::from_bytes(&envelope.body).expect("wire message");
        assert_eq!(wire.content_kind, CONTENT_KIND_REPLY);
        // Round-trips back to an identical reply, header intact (no MessageId recompute).
        match decode_payload(&bytes).expect("decode") {
            Some(AppPayload::Chat(m)) => {
                assert_eq!(m.id, message.id);
                assert_eq!(m.author, message.author);
                assert_eq!(m.time, message.time);
                match m.content {
                    Content::Reply {
                        reply_to,
                        text,
                        mentions,
                    } => {
                        assert_eq!(reply_to, MessageId([0x22; 32]));
                        assert_eq!(text, "agreed @bob");
                        assert_eq!(mentions, vec![IdentityId([4u8; 32])]);
                    }
                    other => panic!("expected Reply, got {other:?}"),
                }
            }
            other => panic!("expected Some(Chat), got {other:?}"),
        }
    }

    /// #90: a custom-emoji set change rides the framed `KIND_CHAT_EXT` path under
    /// `CONTENT_KIND_EMOJI` and round-trips with its header intact.
    #[test]
    fn emoji_change_rides_framed_kind_chat_ext_and_round_trips() {
        let change = EmojiChange {
            name: "party_parrot".to_string(),
            image: FileRef {
                hash: [7u8; 32],
                size: 2_048,
                name: "party_parrot.gif".to_string(),
                mime: "image/gif".to_string(),
            },
            op: ReactionOp::Add,
        };
        let message = Message {
            content: Content::Emoji(change.clone()),
            ..sample_message()
        };
        let bytes = encode_payload(&AppPayload::Chat(message.clone())).expect("encode");
        let envelope: AppEnvelope = postcard::from_bytes(&bytes[1..]).expect("envelope");
        assert_eq!(envelope.kind, KIND_CHAT_EXT);
        let wire: WireMessage = postcard::from_bytes(&envelope.body).expect("wire message");
        assert_eq!(wire.content_kind, CONTENT_KIND_EMOJI);
        match decode_payload(&bytes).expect("decode") {
            Some(AppPayload::Chat(m)) => {
                assert_eq!(m.id, message.id);
                assert!(
                    matches!(&m.content, Content::Emoji(c) if *c == change),
                    "{:?}",
                    m.content
                );
            }
            other => panic!("expected Some(Chat), got {other:?}"),
        }
    }

    /// Edits and deletes ride the framed `KIND_CHAT_EXT` path under their own content
    /// kinds and round-trip intact.
    #[test]
    fn edit_and_delete_ride_framed_kinds_and_round_trip() {
        let target = MessageId([3u8; 32]);
        let cases = [
            (
                Content::Edit {
                    target: target.clone(),
                    text: "fixed typo".to_string(),
                    mentions: vec![IdentityId([5u8; 32])],
                },
                CONTENT_KIND_EDIT,
            ),
            (
                Content::Delete {
                    target: target.clone(),
                },
                CONTENT_KIND_DELETE,
            ),
        ];
        for (content, kind) in cases {
            let message = Message {
                content: content.clone(),
                ..sample_message()
            };
            let bytes = encode_payload(&AppPayload::Chat(message.clone())).expect("encode");
            let envelope: AppEnvelope = postcard::from_bytes(&bytes[1..]).expect("envelope");
            assert_eq!(envelope.kind, KIND_CHAT_EXT);
            let wire: WireMessage = postcard::from_bytes(&envelope.body).expect("wire");
            assert_eq!(wire.content_kind, kind);
            match decode_payload(&bytes).expect("decode") {
                Some(AppPayload::Chat(m)) => {
                    assert_eq!(m.id, message.id);
                    assert_eq!(
                        postcard::to_allocvec(&m.content).expect("enc"),
                        postcard::to_allocvec(&content).expect("enc"),
                    );
                }
                other => panic!("expected Some(Chat), got {other:?}"),
            }
        }
    }

    /// A typing beat rides its own skippable kind and round-trips.
    #[test]
    fn round_trips_typing() {
        let bytes =
            encode_payload(&AppPayload::Typing(TypingBeat { sent_ms: 42 })).expect("encode");
        let envelope: AppEnvelope = postcard::from_bytes(&bytes[1..]).expect("envelope");
        assert_eq!(envelope.kind, KIND_TYPING);
        assert!(matches!(
            decode_payload(&bytes).expect("decode"),
            Some(AppPayload::Typing(TypingBeat { sent_ms: 42 }))
        ));
    }

    /// `encode_payload` REFUSES to wire-send a `Content::Unknown` (it is a decode-only
    /// placeholder) — a typed error, never silent re-transmission of raw bytes.
    #[test]
    fn unknown_content_is_unsendable() {
        let message = Message {
            content: Content::Unknown {
                kind: 42,
                raw: vec![0x01, 0x02],
            },
            ..sample_message()
        };
        assert!(matches!(
            encode_payload(&AppPayload::Chat(message)),
            Err(EngineError::UnsendableContent(42))
        ));
    }
}
