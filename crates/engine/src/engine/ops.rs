//! Logged chat content: sending each content kind, revisions (edit/delete), resend,
//! files, and local deletion.

use super::*;

impl<S: EngineStore> Engine<S> {
    /// Send one logged op ([`Content`]) to `channel`: validate it, tick Lamport,
    /// build its content-addressed [`Message`] stamped with `lifetime_ms` (`None` =
    /// keep forever), LOCAL-ECHO it into our own log, and broadcast it (or defer it
    /// behind a pending commit, see [`Self::dispatch_send`]). Every logged feature
    /// (posts, files, replies, mentions, reactions, custom emoji, call presence,
    /// edits and deletes) goes through here.
    ///
    /// Checks, all before the clock ticks so a refusal changes nothing:
    /// - [`Content::validate`] (the per-kind table; [`EngineError::InvalidContent`]);
    /// - a [`Content::Unknown`] placeholder is never sent
    ///   ([`EngineError::UnsendableContent`]);
    /// - the encoded content fits inline ([`EngineError::MessageTooLarge`], #7);
    /// - an edit or delete must name one of OUR posts that is still in the log, and an
    ///   edit a post with text ([`EngineError::NotRevisable`]). Either one ignores
    ///   `lifetime_ms` and inherits the target's REMAINING window, so revised text
    ///   never outlives the post. A delete also erases the target and our edits of
    ///   it from our own log at once (see [`Self::erase_deleted`]).
    ///
    /// A post's attachments are recorded as locally held: the runner serves their
    /// bytes before calling this, so we never try to fetch our own file.
    pub fn send_op(
        &mut self,
        channel: &ChannelId,
        content: Content,
        lifetime_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        if let Content::Unknown { kind, .. } = &content {
            return Err(EngineError::UnsendableContent(*kind));
        }
        content.validate()?;
        match &content {
            Content::Edit { target, .. } => {
                let original = self.own_revisable(channel, target, "edit", now_ms)?;
                if !original.content.is_editable() {
                    return Err(EngineError::NotRevisable {
                        action: "edit",
                        reason: "only messages with text can be edited",
                    });
                }
                let lifetime = remaining_lifetime(&original, now_ms);
                self.send_content(channel, content, lifetime, now_ms)
            }
            Content::Delete { target } => {
                let original = self.own_revisable(channel, target, "delete", now_ms)?;
                if !original.content.is_chat_line() {
                    return Err(EngineError::NotRevisable {
                        action: "delete",
                        reason: "only chat messages can be deleted",
                    });
                }
                let lifetime = remaining_lifetime(&original, now_ms);
                self.batched(|engine| {
                    let mut step =
                        engine.send_content_unbatched(channel, content, lifetime, now_ms)?;
                    engine.erase_deleted(channel, &original, &mut step)?;
                    Ok(step)
                })
            }
            _ => self.send_content(channel, content, lifetime_ms, now_ms),
        }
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
        // The store's targets index lists the target's dependants without a scan.
        let edits: Vec<MessageId> = self
            .store
            .targeting(channel, &target.id)?
            .into_iter()
            .filter(|m| m.author == target.author && matches!(m.content, Content::Edit { .. }))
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

    /// Whether `message` is a post, or an edit of a post, that its author has
    /// already deleted: a [`Content::Delete`] by the same author targeting it is in
    /// our log (found through the store's targets index). The receive path drops
    /// such a message instead of logging it, so a delete erases its target whatever
    /// order the two arrive in.
    pub(super) fn already_deleted(
        &self,
        channel: &ChannelId,
        message: &Message,
    ) -> Result<bool, EngineError> {
        let target = match &message.content {
            Content::Post(_) => &message.id,
            Content::Edit { target, .. } => target,
            _ => return Ok(false),
        };
        Ok(self
            .store
            .targeting(channel, target)?
            .iter()
            .any(|m| m.author == message.author && matches!(m.content, Content::Delete { .. })))
    }

    /// Shared send body for any [`Content`] once [`Self::send_op`] checked it: tick
    /// Lamport, build a content-addressed [`Message`] stamped with `lifetime_ms`,
    /// local-echo it into our own log, and dispatch it (broadcast now, or defer past
    /// a pending commit — see [`Engine::dispatch_send`]).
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
        // We hold our own attachments' bytes already (the runner served them); never
        // fetch them.
        if let Content::Post(post) = &content {
            for file in &post.attachments {
                self.available_files.insert(file.hash);
            }
        }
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

    /// Intent: for each blob `message` on `channel` references ([`Content::file_refs`]:
    /// a post's attachments, a custom emoji's image) whose BYTES we do not hold
    /// locally, emit a [`FileEffect::FetchFile`] to pull it from `peer`. Pure: no
    /// state change. The host calls this on a click-to-fetch (it has only the id). A
    /// no-op if the message is unknown, references no blob, or we hold them all. A
    /// host that already holds the [`FileRef`] (a live-received post) should call
    /// [`Self::fetch_file_ref_if_missing`] and skip the log lookup.
    pub fn fetch_file_if_missing(
        &mut self,
        channel: &ChannelId,
        message: &MessageId,
        peer: PeerHint,
    ) -> Result<EngineStep, EngineError> {
        let mut step = EngineStep::default();
        if let Some(message) = self.store.get(channel, message)? {
            for file in message.content.file_refs() {
                let fetch = self.fetch_file_ref_if_missing(file.clone(), peer.clone());
                step.file_io.extend(fetch.file_io);
            }
        }
        Ok(step)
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

/// The lifetime an edit or delete of `target` carries so it expires exactly when
/// `target` does: `None` when `target` is kept forever, else the window left between
/// `now_ms` and `target`'s expiry (stamped from `now_ms`, so it lands on the same
/// instant). The caller has already refused an expired target.
pub(super) fn remaining_lifetime(target: &Message, now_ms: u64) -> Option<u64> {
    target
        .expires_at()
        .map(|at| at.saturating_sub(now_ms).max(1))
}
