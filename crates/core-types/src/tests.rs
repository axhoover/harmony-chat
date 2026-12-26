use super::*;

#[test]
fn space_name_validation() {
    // Trims and accepts a normal name.
    assert_eq!(SpaceId::validate_name("  general  "), Ok("general".into()));
    // Empty (or whitespace-only) is rejected.
    assert!(SpaceId::validate_name("   ").is_err());
    // Exactly at the cap is allowed; one over is not.
    let at_cap: String = "a".repeat(MAX_SPACE_NAME_CHARS);
    assert_eq!(SpaceId::validate_name(&at_cap), Ok(at_cap.clone()));
    let over: String = "a".repeat(MAX_SPACE_NAME_CHARS + 1);
    assert!(SpaceId::validate_name(&over).is_err());
    // The cap counts scalar values, not bytes: 30 multi-byte chars is fine.
    let multibyte: String = "é".repeat(MAX_SPACE_NAME_CHARS);
    assert!(SpaceId::validate_name(&multibyte).is_ok());
}

fn key(fill: u8) -> SignatureKey {
    SignatureKey::from_bytes(&[fill; SIGNATURE_KEY_LEN]).expect("exact length")
}

fn record() -> ProfileRecord {
    ProfileRecord {
        identity: IdentityId([0u8; 32]),
        device_key: key(5),
        version: 1,
        display_name: "a".to_string(),
        color: "#000000".to_string(),
        status: String::new(),
        updated_ms: 0,
        avatar: None,
        signature: vec![0u8; SIGNATURE_LEN],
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
    rec.signature = vec![3u8; SIGNATURE_LEN];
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
    expected.extend_from_slice(&[5u8; SIGNATURE_KEY_LEN]); // device_key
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
    sig.signature = vec![1u8; SIGNATURE_LEN];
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

    // An attachment post round-trips through postcard (the store encoding).
    let content = Content::Post(Post::file(f.clone()));
    let cbytes = postcard::to_allocvec(&content).expect("serialize content");
    assert_eq!(postcard::from_bytes::<Content>(&cbytes), Ok(content));
}

/// Which content kinds read as feed lines, can be edited, carry text, target
/// another op and reference blobs.
#[test]
fn content_classification() {
    let target = MessageId([1u8; 32]);
    let text = Content::Post(Post::text("hi"));
    let file = Content::Post(Post::file(file_ref()));
    let edit = Content::Edit {
        target: target.clone(),
        text: "x".to_string(),
        mentions: Vec::new(),
    };
    let delete = Content::Delete {
        target: target.clone(),
    };
    let reaction = Content::Reaction(Reaction {
        target: target.clone(),
        emoji: EmojiRef::Unicode("👍".to_string()),
        op: ReactionOp::Add,
    });
    assert!(text.is_chat_line() && text.is_editable());
    assert!(file.is_chat_line() && !file.is_editable());
    assert!(!edit.is_chat_line() && !edit.is_editable());
    assert!(!delete.is_chat_line() && !delete.is_editable());
    assert_eq!(text.text_and_mentions().map(|(t, _)| t), Some("hi"));
    assert!(edit.text_and_mentions().is_none());
    assert_eq!(text.target(), None);
    assert_eq!(edit.target(), Some(&target));
    assert_eq!(delete.target(), Some(&target));
    assert_eq!(reaction.target(), Some(&target));
    // A reply's quoted post is not a target (deleting it leaves the reply).
    let reply = Content::Post(Post::text("re").replying_to(target));
    assert_eq!(reply.target(), None);
    assert_eq!(file.file_refs(), vec![&file_ref()]);
    assert!(text.file_refs().is_empty());
}

/// The per-kind validation table.
#[test]
fn content_validation_table() {
    let ok = |c: Content| assert_eq!(c.validate(), Ok(()));
    ok(Content::Post(Post::text("hi")));
    ok(Content::Post(Post::file(file_ref())));
    ok(Content::Call(CallEvent::Join(crate::ChannelId([5; 32]))));
    ok(Content::Leave);
    ok(Content::Unknown {
        kind: 99,
        raw: vec![1],
    });
    assert_eq!(
        Content::Post(Post::default()).validate(),
        Err(ContentError::EmptyPost)
    );
    let many = Post {
        attachments: vec![file_ref(); MAX_POST_ATTACHMENTS + 1],
        ..Post::default()
    };
    assert_eq!(
        Content::Post(many).validate(),
        Err(ContentError::TooManyAttachments)
    );
    let mentions = vec![IdentityId([3u8; 32]); MAX_MENTIONS + 1];
    assert_eq!(
        Content::Post(Post::text("x").with_mentions(mentions.clone())).validate(),
        Err(ContentError::TooManyMentions)
    );
    assert_eq!(
        Content::Edit {
            target: MessageId([0u8; 32]),
            text: "x".to_string(),
            mentions,
        }
        .validate(),
        Err(ContentError::TooManyMentions)
    );
    let mut bad_file = file_ref();
    bad_file.size = MAX_FILE_BYTES + 1;
    assert!(matches!(
        Content::Post(Post::file(bad_file)).validate(),
        Err(ContentError::File(_))
    ));
    let react = |emoji: EmojiRef| {
        Content::Reaction(Reaction {
            target: MessageId([0u8; 32]),
            emoji,
            op: ReactionOp::Add,
        })
        .validate()
    };
    assert_eq!(react(EmojiRef::Unicode("🎉".to_string())), Ok(()));
    assert_eq!(
        react(EmojiRef::Unicode(String::new())),
        Err(ContentError::BadEmoji)
    );
    assert_eq!(
        react(EmojiRef::Unicode("x".repeat(MAX_EMOJI_GLYPH_BYTES + 1))),
        Err(ContentError::BadEmoji)
    );
    assert_eq!(
        react(EmojiRef::Custom {
            name: "Bad Name".to_string(),
            image: file_ref(),
        }),
        Err(ContentError::CustomEmoji(CustomEmojiError::NameChars))
    );
    assert_eq!(
        Content::Emoji(EmojiChange {
            name: "x".to_string(),
            image: file_ref(),
            op: ReactionOp::Add,
        })
        .validate(),
        Err(ContentError::CustomEmoji(CustomEmojiError::NameLength))
    );
}

/// `Content::Unknown` round-trips through postcard (the STORE path — it is the
/// decode-only placeholder for an unsupported wire content kind, persisted in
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

/// A post with mentions, a reply target and an attachment round-trips through
/// postcard (the store encoding), preserving every field.
#[test]
fn post_round_trips() {
    let content = Content::Post(Post {
        text: "hi @Ada and @Bob".to_string(),
        mentions: vec![IdentityId([1u8; 32]), IdentityId([2u8; 32])],
        reply_to: Some(MessageId([9u8; 32])),
        attachments: vec![file_ref()],
        channel: ChannelId([7u8; 32]),
        thread: Some(MessageId([3u8; 32])),
        poll: Some(Box::new(PollSpec {
            options: vec!["a".to_string(), "b".to_string()],
            multi: true,
        })),
    });
    let bytes = postcard::to_allocvec(&content).expect("serialize");
    assert_eq!(postcard::from_bytes::<Content>(&bytes), Ok(content));
}

/// Channel changes validate: a fair name passes; an empty, over-long or
/// control-bearing name fails; the general channel can be neither renamed nor
/// deleted. Each round-trips through postcard.
#[test]
fn channel_changes_validate_and_round_trip() {
    let other = ChannelId([3u8; 32]);
    let ok = [
        ChannelChange::Create {
            name: " design ".to_string(),
        },
        ChannelChange::CreateVoice {
            name: "General".to_string(),
        },
        ChannelChange::Rename {
            target: other,
            name: "design-2".to_string(),
        },
        ChannelChange::Delete { target: other },
        ChannelChange::Private {
            space: SpaceId([9u8; 32]),
            invited: vec![IdentityId([1u8; 32]), IdentityId([2u8; 32])],
            contacts: vec![vec![7u8; 40]],
        },
        ChannelChange::Private {
            space: SpaceId([9u8; 32]),
            invited: Vec::new(),
            contacts: Vec::new(),
        },
    ];
    for change in ok {
        let content = Content::Channel(change);
        assert_eq!(content.validate(), Ok(()));
        let bytes = postcard::to_allocvec(&content).expect("serialize");
        assert_eq!(postcard::from_bytes::<Content>(&bytes), Ok(content));
    }
    let bad = [
        ChannelChange::Create {
            name: "   ".to_string(),
        },
        ChannelChange::CreateVoice {
            name: "bell\u{7}".to_string(),
        },
        ChannelChange::Create {
            name: "x".repeat(MAX_CHANNEL_NAME_CHARS + 1),
        },
        ChannelChange::Create {
            name: "bell\u{7}".to_string(),
        },
        ChannelChange::Rename {
            target: ChannelId::GENERAL,
            name: "lobby".to_string(),
        },
        ChannelChange::Delete {
            target: ChannelId::GENERAL,
        },
        // Invited people need someone to ask.
        ChannelChange::Private {
            space: SpaceId([9u8; 32]),
            invited: vec![IdentityId([1u8; 32])],
            contacts: Vec::new(),
        },
        // No repeats.
        ChannelChange::Private {
            space: SpaceId([9u8; 32]),
            invited: vec![IdentityId([1u8; 32]), IdentityId([1u8; 32])],
            contacts: vec![vec![7u8; 40]],
        },
        ChannelChange::Private {
            space: SpaceId([9u8; 32]),
            invited: (0..=MAX_PRIVATE_INVITED as u8)
                .map(|i| IdentityId([i; 32]))
                .collect(),
            contacts: vec![vec![7u8; 40]],
        },
        ChannelChange::Private {
            space: SpaceId([9u8; 32]),
            invited: Vec::new(),
            contacts: vec![vec![7u8; MAX_PRIVATE_CONTACT_BYTES + 1]],
        },
    ];
    for change in bad {
        assert!(
            Content::Channel(change.clone()).validate().is_err(),
            "{change:?}"
        );
    }
    assert_eq!(Post::text("hi").channel, ChannelId::GENERAL);
}

/// A call event round-trips through postcard (its wire encoding inside a message),
/// names its voice channel, and can never name `#general` (a text channel).
#[test]
fn call_event_round_trips() {
    let room = crate::ChannelId([9; 32]);
    for kind in [CallEvent::Join(room), CallEvent::Leave(room)] {
        let content = Content::Call(kind);
        let bytes = postcard::to_allocvec(&content).expect("serialize");
        assert!(matches!(
            postcard::from_bytes::<Content>(&bytes),
            Ok(Content::Call(k)) if k == kind
        ));
        assert_eq!(kind.channel(), room);
    }
    assert_ne!(CallEvent::Join(room), CallEvent::Leave(room));
    assert!(CallEvent::Join(room).is_join() && !CallEvent::Leave(room).is_join());
    assert!(Content::Call(CallEvent::Join(room)).validate().is_ok());
    for event in [
        CallEvent::Join(crate::ChannelId::GENERAL),
        CallEvent::Leave(crate::ChannelId::GENERAL),
    ] {
        assert_eq!(
            Content::Call(event).validate(),
            Err(ContentError::GeneralChannel)
        );
    }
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

/// A poll needs a question and 2 to 10 distinct, trimmed, short options; a vote
/// lists distinct options in increasing order.
#[test]
fn polls_and_votes_validate() {
    let ok = |opts: &[&str]| {
        Content::Post(
            Post::text("q?").with_poll(opts.iter().map(|o| o.to_string()).collect(), false),
        )
        .validate()
    };
    assert!(ok(&["a", "b"]).is_ok());
    assert!(ok(&["a"]).is_err());
    assert!(ok(&["a", "a"]).is_err());
    assert!(ok(&["a", " b"]).is_err());
    assert!(ok(&["a", ""]).is_err());
    assert!(ok(&["a", "b\u{7}"]).is_err());
    assert!(ok(&["a", &"x".repeat(MAX_POLL_OPTION_CHARS + 1)]).is_err());
    let eleven: Vec<String> = (0..11).map(|i| i.to_string()).collect();
    let refs: Vec<&str> = eleven.iter().map(String::as_str).collect();
    assert!(ok(&refs).is_err());
    let no_question = Content::Post(Post::text(" ").with_poll(vec!["a".into(), "b".into()], false));
    assert!(no_question.validate().is_err());
    let vote = |choices: Vec<u8>| {
        Content::Vote(Vote {
            poll: MessageId([1; 32]),
            choices,
        })
        .validate()
    };
    assert!(vote(vec![]).is_ok());
    assert!(vote(vec![0, 3]).is_ok());
    assert!(vote(vec![3, 0]).is_err());
    assert!(vote(vec![1, 1]).is_err());
    assert!(vote(vec![10]).is_err());
}

#[test]
fn signature_key_enforces_its_length_on_every_path() {
    assert!(SignatureKey::from_bytes(&[0u8; SIGNATURE_KEY_LEN - 1]).is_none());
    assert!(SignatureKey::from_bytes(&[0u8; SIGNATURE_KEY_LEN + 1]).is_none());
    let k = key(7);
    assert_eq!(k.as_bytes().len(), SIGNATURE_KEY_LEN);
    // postcard (wire/disk) round-trips and refuses a wrong length.
    let bytes = postcard::to_allocvec(&k).expect("serialize");
    assert_eq!(
        postcard::from_bytes::<SignatureKey>(&bytes).expect("decode"),
        k
    );
    // A `Vec<u8>` encodes exactly like a byte string in postcard.
    let short = postcard::to_allocvec(&vec![7u8; 32]).expect("serialize");
    assert!(postcard::from_bytes::<SignatureKey>(&short).is_err());
}

/// R17 settings: a volume entry is refused past 2.0x (limit-1, limit, limit+1),
/// and a value from another family than its key is refused.
#[test]
fn personal_settings_are_checked_at_their_limits() {
    let who = IdentityId([3; 32]);
    let volume = |permille| {
        Content::Personal(PersonalEntry {
            key: PersonalKey::Volume(who.clone()),
            value: Some(PersonalValue::Volume(permille)),
        })
        .validate()
    };
    assert!(volume(MAX_PERSONAL_VOLUME_PERMILLE - 1).is_ok());
    assert!(volume(MAX_PERSONAL_VOLUME_PERMILLE).is_ok());
    assert!(volume(MAX_PERSONAL_VOLUME_PERMILLE + 1).is_err());
    let mismatched = Content::Personal(PersonalEntry {
        key: PersonalKey::Verified(who.clone()),
        value: Some(PersonalValue::Volume(1_000)),
    });
    assert!(mismatched.validate().is_err());
    for entry in [
        PersonalEntry {
            key: PersonalKey::Verified(who.clone()),
            value: Some(PersonalValue::Verified(Some([2; 32]))),
        },
        PersonalEntry {
            key: PersonalKey::Notify(None),
            value: Some(PersonalValue::Notify(NotifyChoice::Mentions)),
        },
        PersonalEntry {
            key: PersonalKey::PrivateLeft(SpaceId([4; 32])),
            value: Some(PersonalValue::PrivateLeft(true)),
        },
    ] {
        assert!(Content::Personal(entry).validate().is_ok());
    }
}
