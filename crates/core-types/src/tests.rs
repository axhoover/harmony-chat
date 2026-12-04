use super::*;

#[test]
fn channel_name_validation() {
    // Trims and accepts a normal name.
    assert_eq!(
        ChannelId::validate_name("  general  "),
        Ok("general".into())
    );
    // Empty (or whitespace-only) is rejected.
    assert!(ChannelId::validate_name("   ").is_err());
    // Exactly at the cap is allowed; one over is not.
    let at_cap: String = "a".repeat(MAX_CHANNEL_NAME_CHARS);
    assert_eq!(ChannelId::validate_name(&at_cap), Ok(at_cap.clone()));
    let over: String = "a".repeat(MAX_CHANNEL_NAME_CHARS + 1);
    assert!(ChannelId::validate_name(&over).is_err());
    // The cap counts scalar values, not bytes: 30 multi-byte chars is fine.
    let multibyte: String = "é".repeat(MAX_CHANNEL_NAME_CHARS);
    assert!(ChannelId::validate_name(&multibyte).is_ok());
}

fn record() -> ProfileRecord {
    ProfileRecord {
        identity: IdentityId([0u8; 32]),
        device_key: [5u8; 32],
        version: 1,
        display_name: "a".to_string(),
        color: "#000000".to_string(),
        status: String::new(),
        updated_ms: 0,
        avatar: None,
        signature: [0u8; 64],
    }
}

// === Acceptance test #1: postcard round-trip + stable signing input ===

#[test]
fn profile_record_postcard_round_trips() {
    let mut rec = record();
    rec.display_name = "Ada Lovelace".to_string();
    rec.status = "computing".to_string();
    rec.avatar = Some(AvatarRef {
        hash: [9u8; 32],
        size: 1234,
        mime: AvatarMime::Webp,
    });
    rec.signature = [3u8; 64];
    let bytes = postcard::to_allocvec(&rec).expect("serialize");
    let back: ProfileRecord = postcard::from_bytes(&bytes).expect("deserialize");
    assert_eq!(rec, back);
}

/// Golden: the signing input is re-derived INDEPENDENTLY here (not by calling
/// the production builder), pinning the exact byte layout. Changing the format
/// must change this test.
#[test]
fn signing_input_is_a_stable_golden() {
    let rec = record();
    let mut expected = Vec::new();
    expected.extend_from_slice(b"harmony-profile-record:v2");
    expected.extend_from_slice(&[0u8; 32]); // identity
    expected.extend_from_slice(&[5u8; 32]); // device_key
    expected.extend_from_slice(&1u64.to_le_bytes()); // version
    expected.extend_from_slice(&1u64.to_le_bytes()); // display_name len
    expected.push(b'a');
    expected.extend_from_slice(&7u64.to_le_bytes()); // color len
    expected.extend_from_slice(b"#000000");
    expected.extend_from_slice(&0u64.to_le_bytes()); // status len
    expected.extend_from_slice(&0u64.to_le_bytes()); // updated_ms
                                                     // avatar: None -> nothing appended.
    assert_eq!(rec.signing_bytes(), expected);
}

/// A `None` avatar appends nothing; a
/// `Some` avatar appends a marker + its fixed-width fields, and the two differ.
#[test]
fn avatar_extends_signing_input_only_when_present() {
    let none = record();
    let none_bytes = none.signing_bytes();

    let mut some = record();
    some.avatar = Some(AvatarRef {
        hash: [7u8; 32],
        size: 42,
        mime: AvatarMime::Png,
    });
    let mut expected = none_bytes.clone();
    expected.push(1);
    expected.extend_from_slice(&[7u8; 32]);
    expected.extend_from_slice(&42u32.to_le_bytes());
    expected.push(AvatarMime::Png.signing_tag());
    assert_eq!(some.signing_bytes(), expected);
    assert_ne!(some.signing_bytes(), none_bytes);
}

/// #25 (DEFERRED.md): the profile signing input is domain-separated AT OFFSET 0
/// from BOTH the MLS `SignContent` space and the attestation domain, so the shared
/// long-term Ed25519 key cannot be cross-protocol-confused. Regression guard on the
/// load-bearing prefixes; the full argument is on `ProfileRecord::signing_bytes`.
#[test]
fn profile_signing_domain_separation() {
    const PROFILE_DOMAIN: &[u8] = b"harmony-profile-record:v2";
    // openmls 0.8.1 LABEL_PREFIX (RFC 9420 §5.1.2: SignContent label = "MLS 1.0 " + Label).
    const MLS_LABEL_PREFIX: &[u8] = b"MLS 1.0 ";
    // Mirrors harmony_attestation::ATTEST_DOMAIN (hard-coded to keep core-types dep-free;
    // if either domain string ever changes, revisit this guard + the signing_bytes proof).
    const ATTEST_DOMAIN: &[u8] = b"harmony-endpoint-attestation-v2";

    let bytes = record().signing_bytes();

    // (1) Domain-tagged at offset 0.
    assert!(bytes.starts_with(PROFILE_DOMAIN));

    // (2) vs MLS: an MLS-signed string begins with a short (<= 0x3F) length-prefix
    //     then "MLS 1.0 ". This begins with 'h' (0x68 > 0x3F) and the raw domain,
    //     so no MLS SignContent serialization can equal it.
    assert_eq!(bytes[0], b'h');
    assert!(bytes[0] > 0x3F);
    assert!(!bytes[1..].starts_with(MLS_LABEL_PREFIX));
    assert!(!PROFILE_DOMAIN
        .windows(MLS_LABEL_PREFIX.len())
        .any(|w| w == MLS_LABEL_PREFIX));

    // (3) vs attestation: distinct domains, neither a prefix of the other.
    assert_ne!(PROFILE_DOMAIN, ATTEST_DOMAIN);
    assert!(!PROFILE_DOMAIN.starts_with(ATTEST_DOMAIN));
    assert!(!ATTEST_DOMAIN.starts_with(PROFILE_DOMAIN));
}

#[test]
fn signing_input_changes_with_every_signable_field() {
    let base = record().signing_bytes();
    let mut id = record();
    id.identity = IdentityId([1u8; 32]);
    let mut ver = record();
    ver.version = 2;
    let mut name = record();
    name.display_name = "b".to_string();
    let mut color = record();
    color.color = "#ffffff".to_string();
    let mut status = record();
    status.status = "x".to_string();
    let mut ts = record();
    ts.updated_ms = 1;
    for changed in [id, ver, name, color, status, ts] {
        assert_ne!(changed.signing_bytes(), base);
    }
    // The signature itself is NOT part of the signing input.
    let mut sig = record();
    sig.signature = [1u8; 64];
    assert_eq!(sig.signing_bytes(), base);
}

// === Acceptance test #2: profile field bounds ===

#[test]
fn display_name_scalar_bounds() {
    assert!(validate_profile_fields(&"x".repeat(64), "").is_ok());
    assert_eq!(
        validate_profile_fields(&"x".repeat(65), ""),
        Err(ProfileError::DisplayNameLength)
    );
}

#[test]
fn display_name_multibyte_within_caps_ok() {
    // 64 two-byte scalars = 128 UTF-8 bytes: within both the 64-scalar and the
    // 256-byte caps.
    let name = "é".repeat(64);
    assert_eq!(name.chars().count(), 64);
    assert!(name.len() <= DISPLAY_NAME_MAX_BYTES);
    assert!(validate_profile_fields(&name, "").is_ok());
}

#[test]
fn display_name_empty_or_whitespace_rejected() {
    assert_eq!(
        validate_profile_fields("", ""),
        Err(ProfileError::DisplayNameEmpty)
    );
    assert_eq!(
        validate_profile_fields("   ", ""),
        Err(ProfileError::DisplayNameEmpty)
    );
}

#[test]
fn status_scalar_bounds() {
    assert!(validate_profile_fields("ok", "").is_ok());
    assert!(validate_profile_fields("ok", &"s".repeat(140)).is_ok());
    assert_eq!(
        validate_profile_fields("ok", &"s".repeat(141)),
        Err(ProfileError::StatusLength)
    );
}

#[test]
fn control_chars_rejected_in_both_fields() {
    assert_eq!(
        validate_profile_fields("a\u{0}b", ""),
        Err(ProfileError::ControlChar)
    );
    assert_eq!(
        validate_profile_fields("ok", "line\nbreak"),
        Err(ProfileError::ControlChar)
    );
}

#[test]
fn record_validate_checks_color_and_avatar_cap() {
    let mut rec = record();
    rec.color = "red".to_string();
    assert_eq!(rec.validate(), Err(ProfileError::InvalidColor));

    let mut rec = record();
    rec.avatar = Some(AvatarRef {
        hash: [0u8; 32],
        size: MAX_AVATAR_BYTES + 1,
        mime: AvatarMime::Png,
    });
    assert_eq!(rec.validate(), Err(ProfileError::AvatarTooLarge));

    let mut rec = record();
    rec.avatar = Some(AvatarRef {
        hash: [0u8; 32],
        size: MAX_AVATAR_BYTES,
        mime: AvatarMime::Png,
    });
    assert!(rec.validate().is_ok());
}

// === File attachments (feature 4) ===

fn file_ref() -> FileRef {
    FileRef {
        hash: [3u8; 32],
        size: 1_024,
        name: "photo.png".to_string(),
        mime: "image/png".to_string(),
    }
}

#[test]
fn file_ref_validates_and_round_trips() {
    let f = file_ref();
    assert!(f.validate().is_ok());
    assert!(f.is_image());
    assert!(!f.is_video());
    let bytes = postcard::to_allocvec(&f).expect("serialize");
    let back: FileRef = postcard::from_bytes(&bytes).expect("deserialize");
    assert_eq!(f, back);

    // File content round-trips through postcard (the wire encoding of a message).
    let content = Content::File(f.clone());
    let cbytes = postcard::to_allocvec(&content).expect("serialize content");
    assert!(matches!(
        postcard::from_bytes::<Content>(&cbytes),
        Ok(Content::File(g)) if g == f
    ));
}

/// The `Content` variant ORDER is load-bearing: the postcard variant index is
/// part of the content-addressed `MessageId` and of stored rows, so `Text`=0 /
/// `File`=1 / `Call`=2 / `Mention`=3 / … / `Edit`=8 / `Delete`=9 must never be
/// renumbered. This pins them.
#[test]
fn content_variant_indices_are_stable() {
    assert_eq!(
        postcard::to_allocvec(&Content::Text(String::new())).unwrap()[0],
        0
    );
    assert_eq!(
        postcard::to_allocvec(&Content::File(file_ref())).unwrap()[0],
        1
    );
    assert_eq!(
        postcard::to_allocvec(&Content::Call(CallEvent::Join)).unwrap()[0],
        2
    );
    assert_eq!(
        postcard::to_allocvec(&Content::Mention {
            text: String::new(),
            mentions: Vec::new(),
        })
        .unwrap()[0],
        3
    );
    assert_eq!(
        postcard::to_allocvec(&Content::Reaction(Reaction {
            target: MessageId([0u8; 32]),
            emoji: EmojiRef::Unicode("👍".to_string()),
            op: ReactionOp::Add,
        }))
        .unwrap()[0],
        4
    );
    assert_eq!(
        postcard::to_allocvec(&Content::Unknown {
            kind: 7,
            raw: vec![1, 2, 3],
        })
        .unwrap()[0],
        5
    );
    assert_eq!(
        postcard::to_allocvec(&Content::Edit {
            target: MessageId([0u8; 32]),
            text: String::new(),
            mentions: Vec::new(),
        })
        .unwrap()[0],
        8
    );
    assert_eq!(
        postcard::to_allocvec(&Content::Delete {
            target: MessageId([0u8; 32]),
        })
        .unwrap()[0],
        9
    );
}

/// Which content kinds read as feed lines, can be edited, and carry text.
#[test]
fn content_line_editable_and_text_classification() {
    let target = MessageId([1u8; 32]);
    let text = Content::Text("hi".to_string());
    let file = Content::File(file_ref());
    let edit = Content::Edit {
        target: target.clone(),
        text: "x".to_string(),
        mentions: Vec::new(),
    };
    let delete = Content::Delete { target };
    assert!(text.is_chat_line() && text.is_editable());
    assert!(file.is_chat_line() && !file.is_editable());
    assert!(!edit.is_chat_line() && !edit.is_editable());
    assert!(!delete.is_chat_line() && !delete.is_editable());
    assert_eq!(text.text_and_mentions().map(|(t, _)| t), Some("hi"));
    assert!(file.text_and_mentions().is_none());
    assert!(edit.text_and_mentions().is_none());
}

/// `Content::Unknown` round-trips through postcard (the STORE path — it is the
/// decode-only placeholder for an unsupported framed content kind, persisted in
/// order so it survives a restart). It is NEVER wire-sent: `harmony-engine` refuses
/// to encode it; this only pins that it serializes/deserializes for the log.
#[test]
fn unknown_content_round_trips_for_the_store() {
    let content = Content::Unknown {
        kind: 99,
        raw: vec![0xde, 0xad, 0xbe, 0xef],
    };
    let bytes = postcard::to_allocvec(&content).expect("serialize");
    let back: Content = postcard::from_bytes(&bytes).expect("deserialize");
    assert!(matches!(
        back,
        Content::Unknown { kind, raw } if kind == 99 && raw == vec![0xde, 0xad, 0xbe, 0xef]
    ));
}

/// A `Content::Reaction` (and the `EmojiRef` / `ReactionOp` it carries) round-trips
/// through postcard, preserving the target id, the exact glyph, and the op. Reactions
/// ride this wire form inside an `AppPayload::Chat` like any other message.
#[test]
fn reaction_content_round_trips() {
    for op in [ReactionOp::Add, ReactionOp::Remove] {
        let content = Content::Reaction(Reaction {
            target: MessageId([7u8; 32]),
            emoji: EmojiRef::Unicode("🎉".to_string()),
            op,
        });
        let bytes = postcard::to_allocvec(&content).expect("serialize");
        let back: Content = postcard::from_bytes(&bytes).expect("deserialize");
        assert!(matches!(
            back,
            Content::Reaction(r)
                if r.target == MessageId([7u8; 32])
                    && r.emoji == EmojiRef::Unicode("🎉".to_string())
                    && r.op == op
        ));
    }
    assert_ne!(ReactionOp::Add, ReactionOp::Remove);
    // The glyph is the canonical aggregation key, reachable via `unicode()`.
    let emoji = EmojiRef::Unicode("😀".to_string());
    assert_eq!(emoji.unicode(), Some("😀"));
    let bytes = postcard::to_allocvec(&emoji).expect("serialize emoji");
    assert_eq!(
        postcard::from_bytes::<EmojiRef>(&bytes).expect("deserialize emoji"),
        emoji
    );
}

/// A `VersionBeat` (and the `AppPayload::Version` it rides) round-trips through
/// postcard, preserving the advertised wire-protocol version. The beat is the
/// ephemeral cross-version skew signal (Compat-M3, #93); it rides the app rail like
/// `AppPayload::Presence`.
#[test]
fn version_beat_round_trips() {
    let beat = VersionBeat { protocol: 7 };
    let bytes = postcard::to_allocvec(&beat).expect("serialize beat");
    let back: VersionBeat = postcard::from_bytes(&bytes).expect("deserialize beat");
    assert_eq!(back, beat);
    assert_eq!(back.protocol, 7);

    let payload = AppPayload::Version(beat);
    let bytes = postcard::to_allocvec(&payload).expect("serialize payload");
    let back: AppPayload = postcard::from_bytes(&bytes).expect("deserialize payload");
    assert!(matches!(back, AppPayload::Version(b) if b == beat));
}

/// A `Content::Mention` round-trips through postcard (its wire encoding inside a
/// message), preserving the exact captured id list and the typed text.
#[test]
fn mention_content_round_trips() {
    let content = Content::Mention {
        text: "hi @Ada and @Bob".to_string(),
        mentions: vec![IdentityId([1u8; 32]), IdentityId([2u8; 32])],
    };
    let bytes = postcard::to_allocvec(&content).expect("serialize");
    let back: Content = postcard::from_bytes(&bytes).expect("deserialize");
    assert!(matches!(
        back,
        Content::Mention { text, mentions }
            if text == "hi @Ada and @Bob"
                && mentions == vec![IdentityId([1u8; 32]), IdentityId([2u8; 32])]
    ));
}

/// A call event round-trips through postcard (its wire encoding inside a message),
/// and `Join`/`Leave` are distinct.
#[test]
fn call_event_round_trips() {
    for kind in [CallEvent::Join, CallEvent::Leave] {
        let content = Content::Call(kind);
        let bytes = postcard::to_allocvec(&content).expect("serialize");
        assert!(matches!(
            postcard::from_bytes::<Content>(&bytes),
            Ok(Content::Call(k)) if k == kind
        ));
    }
    assert_ne!(CallEvent::Join, CallEvent::Leave);
}

#[test]
fn inline_message_cap_leaves_gossip_headroom() {
    // The inline-broadcast cap (#7) must stay under iroh-gossip's ~4 KiB per-frame
    // limit so MLS + AppEnvelope + relay framing overhead fits; over-cap content
    // rides the blob rail instead.
    const { assert!(MAX_MESSAGE_CONTENT_BYTES < 4096) };
}

#[test]
fn file_ref_rejects_invalid_fields() {
    let mut f = file_ref();
    f.size = 0;
    assert_eq!(f.validate(), Err(FileError::Empty));

    let mut f = file_ref();
    f.size = MAX_FILE_BYTES + 1;
    assert_eq!(f.validate(), Err(FileError::TooLarge));

    let mut f = file_ref();
    f.name = "  ".to_string();
    assert_eq!(f.validate(), Err(FileError::NameEmpty));

    let mut f = file_ref();
    f.name = "bad\nname.png".to_string();
    assert_eq!(f.validate(), Err(FileError::ControlChar));

    // A video mime is detected for rendering.
    let mut f = file_ref();
    f.mime = "video/mp4".to_string();
    assert!(f.is_video());
    assert!(!f.is_image());
}
