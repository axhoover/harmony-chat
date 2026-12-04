//! Logged chat content: sending each content kind, revisions (edit/delete), resend,
//! files, and local deletion.

use super::*;

impl<S: EngineStore> Engine<S> {
    /// Send text to a channel, kept forever (no auto-deletion). Shorthand for
    /// [`Self::send_text_with_lifetime`] with `lifetime_ms = None`.
    pub fn send_text(
        &mut self,
        channel: &ChannelId,
        text: &str,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.send_text_with_lifetime(channel, text, None, now_ms)
    }

    /// Send text to a channel with an author-chosen auto-deletion window: tick
    /// Lamport, build a content-addressed [`Message`] stamped with `lifetime_ms`
    /// (`None` = keep forever), encrypt it, LOCAL-ECHO it into our own log, buffer
    /// it for store-and-forward, and emit the live [`Outbound`]. Every peer (and we
    /// ourselves) deletes the message once the window elapses — see the
    /// [`Engine::tick`] expiry sweep and the receive-path expiry drop.
    pub fn send_text_with_lifetime(
        &mut self,
        channel: &ChannelId,
        text: &str,
        lifetime_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.send_content(
            channel,
            Content::Text(text.to_string()),
            lifetime_ms,
            now_ms,
        )
    }

    /// Send a voice-call presence signal ([`Content::Call`]) on `channel`. Rides the
    /// SAME ordered, encrypted rail as chat (local-echo + store-and-forward), so call
    /// presence converges for offline peers too. Kept forever (`lifetime_ms = None`):
    /// it is a small status record, and the app folds the Join/Leave stream to derive
    /// who is in the call and to render the "started a call" / "Call ended" lines.
    pub fn send_call_event(
        &mut self,
        channel: &ChannelId,
        kind: CallEvent,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.send_content(channel, Content::Call(kind), None, now_ms)
    }

    /// Send an @-mention message ([`Content::Mention`]) on `channel`: the display
    /// `text` plus the EXACT [`IdentityId`]s the author selected at compose time.
    /// Rides the SAME path as [`Self::send_text_with_lifetime`] (local-echo +
    /// store-and-forward + the disappearing-message window). The RECEIVE path needs
    /// no change: a `Content::Mention` is just another `AppPayload::Chat(Message)`,
    /// so the author==MLS-sender binding (see `process_live`), the expiry drop, store
    /// append, and store-and-forward all apply unchanged — the engine never
    /// interprets `mentions` (it is rendered/flagged entirely in the app).
    pub fn send_mention(
        &mut self,
        channel: &ChannelId,
        text: &str,
        mentions: Vec<IdentityId>,
        lifetime_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.send_content(
            channel,
            Content::Mention {
                text: text.to_string(),
                mentions,
            },
            lifetime_ms,
            now_ms,
        )
    }

    /// Send a reaction ([`Content::Reaction`]) on `channel`: the local user `op`s
    /// `emoji` on `target`. Rides the SAME local-echo + store-and-forward path as
    /// [`Self::send_mention`]; `lifetime_ms` is `None` — a reaction has no independent
    /// auto-delete, and an orphaned reaction (its target later expired or was deleted)
    /// just folds onto a missing target and renders nothing.
    ///
    /// The RECEIVE path is ALREADY COMPLETE and needs no change: a `Content::Reaction`
    /// is just another `AppPayload::Chat(Message)`, so the author==MLS-sender binding
    /// (see [`Self::process_live`]) authenticates the reactor for free, `history()`
    /// returns it, and store / store-and-forward apply unchanged. The engine NEVER
    /// folds or interprets reactions — the app derives counts/chips from the ordered
    /// log (each `(target, emoji, reactor)` key is single-writer, so it converges with
    /// no conflict resolution).
    pub fn send_reaction(
        &mut self,
        channel: &ChannelId,
        target: MessageId,
        emoji: EmojiRef,
        op: ReactionOp,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        // A custom emoji must be valid before anything is ticked or sent (#90); every
        // receiver re-validates before fetching or showing it.
        if let Some((name, image)) = emoji.custom() {
            validate_custom_emoji(name, image)?;
        }
        self.send_content(
            channel,
            Content::Reaction(Reaction { target, emoji, op }),
            None,
            now_ms,
        )
    }

    /// Add a custom emoji to, or remove it from, `channel`'s shared emoji set
    /// (DEFERRED.md #90) by sending a logged [`Content::Emoji`]. The image must already
    /// be served from our blob store (the runner does that); only its [`FileRef`]
    /// travels. Validated with [`validate_custom_emoji`] before anything is ticked or
    /// sent. Never auto-deletes (`lifetime_ms` is `None`): the set must outlive the
    /// chat around it. The engine never folds the set; the app does, from the log.
    pub fn send_custom_emoji(
        &mut self,
        channel: &ChannelId,
        name: &str,
        image: FileRef,
        op: ReactionOp,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        validate_custom_emoji(name, &image)?;
        self.send_content(
            channel,
            Content::Emoji(EmojiChange {
                name: name.to_string(),
                image,
                op,
            }),
            None,
            now_ms,
        )
    }

    /// Send a reply ([`Content::Reply`]) on `channel`: the body `text` (with optional
    /// captured @-mentions) quoting the `reply_to` target. Rides the SAME local-echo +
    /// store-and-forward path as [`Self::send_mention`], so it inherits the
    /// content-addressed id, author==MLS-sender binding, and disappearing-message
    /// window for free.
    ///
    /// Unlike the current content set, a reply is a NEW top-level variant, so it rides
    /// the FRAMED `KIND_CHAT_EXT` wire path (see [`encode_chat_body`]) — a pre-Reply
    /// peer renders it as a [`Content::Unknown`] placeholder instead of dropping it
    /// (Compat-M2, DEFERRED.md #93). The receive path is otherwise unchanged: a decoded
    /// `Content::Reply` flows through [`Self::process_live`]'s Chat arm like any chat.
    pub fn send_reply(
        &mut self,
        channel: &ChannelId,
        reply_to: MessageId,
        text: &str,
        mentions: Vec<IdentityId>,
        lifetime_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.send_content(
            channel,
            Content::Reply {
                reply_to,
                text: text.to_string(),
                mentions,
            },
            lifetime_ms,
            now_ms,
        )
    }

    /// Edit one of our OWN earlier messages on `channel`: replace its text with
    /// `text` (+ the @-mentions captured for it) by sending a logged
    /// [`Content::Edit`]. Only text, mention and reply messages can be edited
    /// ([`Content::is_editable`]), and only by their author; anything else is refused
    /// with [`EngineError::NotRevisable`] before the clock ticks. The edit inherits
    /// the target's REMAINING auto-delete window, so edited text never outlives the
    /// message it replaces. The app folds edits from the log (newest wins).
    pub fn send_edit(
        &mut self,
        channel: &ChannelId,
        target: MessageId,
        text: &str,
        mentions: Vec<IdentityId>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let original = self.own_revisable(channel, &target, "edit", now_ms)?;
        if !original.content.is_editable() {
            return Err(EngineError::NotRevisable {
                action: "edit",
                reason: "only text messages can be edited",
            });
        }
        let lifetime = remaining_lifetime(&original, now_ms);
        self.send_content(
            channel,
            Content::Edit {
                target,
                text: text.to_string(),
                mentions,
            },
            lifetime,
            now_ms,
        )
    }

    /// Delete one of our OWN earlier messages on `channel` for everyone: send a
    /// logged [`Content::Delete`] (so peers, including ones that catch up later,
    /// hide it) and erase the target and our edits of it from our own log. Only a
    /// chat line ([`Content::is_chat_line`]) we authored can be deleted; anything
    /// else is refused with [`EngineError::NotRevisable`] before the clock ticks.
    /// The delete inherits the target's remaining auto-delete window.
    ///
    /// Peers that hold the message erase it too when the delete arrives (see
    /// [`Self::erase_deleted`]), but a deletion cannot reach a copy someone already
    /// saved elsewhere, and the relay still replays the target's ciphertext to a
    /// catching-up peer, which then hides it because the delete follows.
    pub fn send_delete(
        &mut self,
        channel: &ChannelId,
        target: MessageId,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let original = self.own_revisable(channel, &target, "delete", now_ms)?;
        if !original.content.is_chat_line() {
            return Err(EngineError::NotRevisable {
                action: "delete",
                reason: "only chat messages can be deleted",
            });
        }
        let lifetime = remaining_lifetime(&original, now_ms);
        self.batched(|engine| {
            let mut step = engine.send_content_unbatched(
                channel,
                Content::Delete {
                    target: target.clone(),
                },
                lifetime,
                now_ms,
            )?;
            engine.erase_deleted(channel, &original, &mut step)?;
            Ok(step)
        })
    }

    /// The message `target` from our own log, if WE authored it and it has not
    /// expired; otherwise [`EngineError::NotRevisable`]. Shared by edit and delete.
    pub(super) fn own_revisable(
        &self,
        channel: &ChannelId,
        target: &MessageId,
        action: &'static str,
        now_ms: u64,
    ) -> Result<Message, EngineError> {
        let original = self
            .store
            .get(channel, target)?
            .filter(|m| !m.is_expired(now_ms))
            .ok_or(EngineError::NotRevisable {
                action,
                reason: "it is not in this channel's history",
            })?;
        if original.author != self.me {
            return Err(EngineError::NotRevisable {
                action,
                reason: "it was sent by someone else",
            });
        }
        Ok(original)
    }

    /// Erase a deleted message `target` from `channel`'s log, together with every
    /// [`Content::Edit`] of it by its author, and surface one
    /// [`EngineEvent::MessageDeleted`] per erased row. The [`Content::Delete`] itself
    /// stays logged, so a later redelivery of the target is still hidden (the app
    /// folds it away). Only called once the delete's author is known to be the
    /// target's author.
    pub(super) fn erase_deleted(
        &mut self,
        channel: &ChannelId,
        target: &Message,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        // Deletions are rare user actions, so one scan for the target's edits is fine.
        let edits: Vec<MessageId> = self
            .store
            .history(channel)?
            .into_iter()
            .filter(|m| {
                m.author == target.author
                    && matches!(&m.content, Content::Edit { target: t, .. } if *t == target.id)
            })
            .map(|m| m.id)
            .collect();
        for id in std::iter::once(target.id.clone()).chain(edits) {
            self.store.remove(channel, &id)?;
            // Never resurrect it from the deferred-send queue either.
            if let Some(queued) = self.pending_sends.get_mut(channel) {
                queued.retain(|m| m.id != id);
            }
            step.events.push(EngineEvent::MessageDeleted {
                channel: channel.clone(),
                message: id,
            });
        }
        Ok(())
    }

    /// Shared send body for any [`Content`]: tick Lamport, build a content-addressed
    /// [`Message`] stamped with `lifetime_ms`, local-echo it into our own log, and
    /// dispatch it (broadcast now, or defer past a pending commit — see
    /// [`Engine::dispatch_send`]). See [`Engine::send_text_with_lifetime`] for the
    /// disappearing-message semantics.
    pub(super) fn send_content(
        &mut self,
        channel: &ChannelId,
        content: Content,
        lifetime_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.batched(|engine| engine.send_content_unbatched(channel, content, lifetime_ms, now_ms))
    }

    /// The body of [`Self::send_content`], run inside its store write batch.
    pub(super) fn send_content_unbatched(
        &mut self,
        channel: &ChannelId,
        content: Content,
        lifetime_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        // Don't tick the clock for a channel we cannot send to.
        if !matches!(self.channels.get(channel), Some(ChannelEntry::Active(_))) {
            return Err(EngineError::NotJoined(channel.clone()));
        }
        // #7 hard guard (defense in depth): refuse a content whose postcard size
        // exceeds the inline gossip cap BEFORE consuming a Lamport tick, an MLS
        // ratchet generation, or a local echo — so an oversize frame can never reach
        // the ~4 KiB-capped overlay. The app proactively blob-ifies an over-cap paste
        // (sends it as a `.txt`), but this closes #7 even for a rare mention-heavy
        // message the app's text-length check might underestimate.
        let content_len = postcard::to_allocvec(&content)
            .map_err(|e| EngineError::Serialization(e.to_string()))?
            .len();
        if content_len > MAX_MESSAGE_CONTENT_BYTES {
            return Err(EngineError::MessageTooLarge {
                len: content_len,
                max: MAX_MESSAGE_CONTENT_BYTES,
            });
        }
        let logical = self.clock.tick();
        let id = message_id(&self.me, channel, logical, &content)?;
        let message = Message {
            id,
            channel: channel.clone(),
            author: self.me.clone(),
            time: SendTime {
                logical,
                wall_clock_ms: now_ms,
            },
            content,
            lifetime_ms,
        };

        // Local echo into our own log immediately (the UI shows it at once).
        self.store.append(message.clone())?;
        let mut step = EngineStep::default();
        step.events
            .push(EngineEvent::MessageReceived(message.clone()));
        // Encrypt + broadcast now, OR defer if a commit is in flight (see
        // `dispatch_send` — never encrypt at an epoch we are about to supersede).
        self.dispatch_send(channel, message, now_ms, &mut step)?;
        Ok(step)
    }

    /// Re-send a previously-sent message (typically one the UI flagged as failed):
    /// look it up in the log by id and dispatch it at the channel's CURRENT epoch
    /// (re-encrypting — NOT replaying stale bytes, which a later epoch change would
    /// have made undecryptable). If a commit is in flight it is re-queued like a
    /// fresh send. A no-op (empty step) if the message is not in the log. Does not
    /// re-echo (the UI already shows it).
    pub fn resend(
        &mut self,
        channel: &ChannelId,
        message: &MessageId,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.batched(|engine| engine.resend_unbatched(channel, message, now_ms))
    }

    /// The body of [`Self::resend`], run inside its store write batch.
    pub(super) fn resend_unbatched(
        &mut self,
        channel: &ChannelId,
        message: &MessageId,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let mut step = EngineStep::default();
        if let Some(message) = self.store.get(channel, message)? {
            self.dispatch_send(channel, message, now_ms, &mut step)?;
        }
        Ok(step)
    }

    /// Send a file attachment: only the [`FileRef`] metadata travels on the wire
    /// (and is logged) — the bytes were already served as a blob by the runner and
    /// move out of band on demand. Validates the ref (caps), builds a
    /// [`Content::File`] [`Message`] stamped with `lifetime_ms`, local-echoes it, and
    /// dispatches it (queued behind a pending commit, same as text — see
    /// [`Self::dispatch_send`]). Records the file hash as locally available so we
    /// never try to fetch our own file. Returns [`EngineError::InvalidFile`] (and
    /// changes nothing) if the ref is invalid.
    pub fn send_file(
        &mut self,
        channel: &ChannelId,
        file: FileRef,
        lifetime_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.batched(|engine| engine.send_file_unbatched(channel, file, lifetime_ms, now_ms))
    }

    /// The body of [`Self::send_file`], run inside its store write batch.
    pub(super) fn send_file_unbatched(
        &mut self,
        channel: &ChannelId,
        file: FileRef,
        lifetime_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        if !matches!(self.channels.get(channel), Some(ChannelEntry::Active(_))) {
            return Err(EngineError::NotJoined(channel.clone()));
        }
        file.validate()
            .map_err(|e| EngineError::InvalidFile(e.to_string()))?;
        let logical = self.clock.tick();
        let content = Content::File(file.clone());
        let id = message_id(&self.me, channel, logical, &content)?;
        let message = Message {
            id,
            channel: channel.clone(),
            author: self.me.clone(),
            time: SendTime {
                logical,
                wall_clock_ms: now_ms,
            },
            content,
            lifetime_ms,
        };
        // We hold our own file's bytes already; never fetch them.
        self.available_files.insert(file.hash);
        self.store.append(message.clone())?;
        let mut step = EngineStep::default();
        step.events
            .push(EngineEvent::MessageReceived(message.clone()));
        self.dispatch_send(channel, message, now_ms, &mut step)?;
        Ok(step)
    }

    /// Intent: if `message` on `channel` is a [`Content::File`] whose BYTES we do not
    /// hold locally, emit a [`FileEffect::FetchFile`] to pull them from `peer`. Pure:
    /// no state change. The host calls this on a click-to-fetch (it has only the id).
    /// A no-op if the message is unknown, is not a file, or we already hold the bytes.
    /// A host that already holds the [`FileRef`] (a live-received file message)
    /// should call [`Self::fetch_file_ref_if_missing`] and skip the log lookup.
    pub fn fetch_file_if_missing(
        &mut self,
        channel: &ChannelId,
        message: &MessageId,
        peer: PeerHint,
    ) -> Result<EngineStep, EngineError> {
        match self.store.get(channel, message)?.map(|m| m.content) {
            Some(Content::File(file)) => Ok(self.fetch_file_ref_if_missing(file, peer)),
            _ => Ok(EngineStep::default()),
        }
    }

    /// Intent: emit a [`FileEffect::FetchFile`] for `file` from `peer` unless we
    /// already hold its BYTES. Pure (no state change, no store access). The host
    /// calls this with the [`FileRef`] of a file message it just received; `file`
    /// is the logged ref, so it is trusted exactly as much as that message.
    pub fn fetch_file_ref_if_missing(&self, file: FileRef, peer: PeerHint) -> EngineStep {
        let mut step = EngineStep::default();
        if !self.available_files.contains(&file.hash) {
            step.file_io.push(FileEffect::FetchFile {
                provider: peer,
                file,
            });
        }
        step
    }

    /// A fetch for `hash` completed: the runner's transport pulled the blob into the
    /// local store, bao-verified against `hash` as it streamed and size-checked against
    /// the [`FileRef`] (`harmony_transport::IrohTransport::fetch_file`). The bytes never
    /// pass through the engine (DEFERRED.md #24), so there is nothing left to verify
    /// here: mark the file locally available and emit [`EngineEvent::FileAvailable`].
    pub fn on_file_fetched(&mut self, hash: [u8; 32]) -> EngineStep {
        let mut step = EngineStep::default();
        self.available_files.insert(hash);
        step.events.push(EngineEvent::FileAvailable { hash });
        step
    }

    /// A blob fetch for a file failed (provider unreachable / sender offline, a
    /// timeout, an unknown hash, or a length/hash mismatch). Surfaces a soft
    /// [`EngineEvent::FileUnavailable`] so the UI can clear its "downloading" state
    /// and offer a retry; no state change here. The host MAY retry (a click-to-fetch);
    /// the engine never auto-retries.
    pub fn on_file_fetch_failed(&mut self, hash: [u8; 32], reason: String) -> EngineStep {
        let mut step = EngineStep::default();
        step.events
            .push(EngineEvent::FileUnavailable { hash, reason });
        step
    }

    /// Delete a locally-held message from the durable log by id.
    ///
    /// Intended for a FAILED send the user chooses to discard: that frame never
    /// reached anyone else, so dropping our local copy keeps no one out of sync.
    /// (Deleting a message others already hold removes it only HERE — there is no
    /// retraction protocol; that is a deliberate non-goal of this feature.) Emits
    /// [`EngineEvent::MessageDeleted`] so the UI can drop it from the feed.
    pub fn delete_message(
        &mut self,
        channel: &ChannelId,
        message: &MessageId,
    ) -> Result<EngineStep, EngineError> {
        self.store.remove(channel, message)?;
        // If it was still queued behind a pending commit (deleted before it ever
        // went out), drop it from the queue so the flush does not resurrect it.
        if let Some(queued) = self.pending_sends.get_mut(channel) {
            queued.retain(|m| &m.id != message);
        }
        let mut step = EngineStep::default();
        step.events.push(EngineEvent::MessageDeleted {
            channel: channel.clone(),
            message: message.clone(),
        });
        Ok(step)
    }
}

/// Content-addressed [`MessageId`]: BLAKE3 over the canonical, unambiguous
/// encoding of `(author, channel, logical, content)`. Identical inputs hash
/// identically on every peer, so a redelivered message maps to the same id and
/// `MessageLog::append` is idempotent.
pub(super) fn message_id(
    author: &IdentityId,
    channel: &ChannelId,
    logical: u64,
    content: &Content,
) -> Result<MessageId, EngineError> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"harmony-message-id:v1");
    hasher.update(&author.0);
    let chan = channel.0.as_bytes();
    hasher.update(&(chan.len() as u64).to_le_bytes());
    hasher.update(chan);
    hasher.update(&logical.to_le_bytes());
    let content_bytes =
        postcard::to_allocvec(content).map_err(|e| EngineError::Serialization(e.to_string()))?;
    hasher.update(&content_bytes);
    Ok(MessageId(*hasher.finalize().as_bytes()))
}

/// The lifetime an edit or delete of `target` carries so it expires exactly when
/// `target` does: `None` when `target` is kept forever, else the window left between
/// `now_ms` and `target`'s expiry (stamped from `now_ms`, so it lands on the same
/// instant). The caller has already refused an expired target.
pub(super) fn remaining_lifetime(target: &Message, now_ms: u64) -> Option<u64> {
    target
        .expires_at()
        .map(|at| at.saturating_sub(now_ms).max(1))
}
