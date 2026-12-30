//! Logged chat content: sending each content kind, revisions (edit/delete), resend,
//! files, and local deletion.

use super::*;

/// How far ahead of our own clock another device of our account may have stamped
/// a call op for ours to still be stamped after it (see
/// [`Engine::call_wall_clock`]): clocks synced over the network differ by far less.
pub(crate) const CALL_CLOCK_MAX_LEAD_MS: u64 = 5 * 60_000;

impl<S: EngineStore> Engine<S> {
    /// Whether `channel` is a listed VOICE channel of `space` (folded from the
    /// space's channel ops; the only kind that holds a call).
    pub fn is_voice_channel(
        &self,
        space: &SpaceId,
        channel: &ChannelId,
    ) -> Result<bool, EngineError> {
        let ops = self.store.space_meta(space)?;
        Ok(harmony_model::fold_channels(&ops).is_voice(channel))
    }

    /// The wall clock to stamp on a call op of ours in `space`: `now_ms`, or just
    /// past the newest call op of OUR ACCOUNT we hold when that one is stamped
    /// later (a sibling device whose clock runs a little ahead). Call ops are
    /// ordered by wall clock first (`harmony_model::CallOrderKey`), so this keeps
    /// every call op we have seen before ours, like a Lamport tick would. A sibling
    /// stamped more than [`CALL_CLOCK_MAX_LEAD_MS`] ahead is not followed: its
    /// clock is wrong, and only its own account's call ops suffer.
    fn call_wall_clock(&self, space: &SpaceId, now_ms: u64) -> Result<u64, EngineError> {
        let newest = self
            .store
            .space_meta(space)?
            .iter()
            .filter(|op| op.author == self.me && matches!(op.content, Content::Call(_)))
            .map(|op| op.time.wall_clock_ms)
            .max();
        Ok(match newest {
            Some(at) if at >= now_ms && at < now_ms.saturating_add(CALL_CLOCK_MAX_LEAD_MS) => {
                at.saturating_add(1)
            }
            _ => now_ms,
        })
    }

    /// The wall clock to stamp on a person's own entry ([`Content::Personal`]) of
    /// ours: `now_ms`, or just past the newest entry for the same key in any note
    /// to self of our account we hold, when that one is stamped at or after
    /// `now_ms`. Entries are ordered by wall clock first
    /// (`harmony_model::PersonalOrderKey`, the newest change wins), so this keeps
    /// every entry we have seen before ours, like a hybrid logical clock: a change
    /// made after seeing another wins over it whatever the two devices' clocks
    /// say. Unlike call ops this follows a held entry however far ahead it is
    /// dated: only the person's own devices write these, and an entry dated far
    /// in the future by a wrong clock must still be overridable. Read marks merge
    /// by union and keep `now_ms` (they carry a lifetime counted from it).
    fn personal_wall_clock(&self, content: &Content, now_ms: u64) -> Result<u64, EngineError> {
        let Content::Personal(entry) = content else {
            return Ok(now_ms);
        };
        if matches!(entry.key, harmony_core_types::PersonalKey::ReadMark { .. }) {
            return Ok(now_ms);
        }
        let mut newest: Option<u64> = None;
        for summary in self.direct_conversations() {
            if summary.peer != self.me {
                continue;
            }
            for op in self.store.space_meta(&summary.conversation)? {
                if op.author != self.me {
                    continue;
                }
                if let Content::Personal(held) = &op.content {
                    if held.key == entry.key {
                        newest = Some(
                            newest.map_or(op.time.wall_clock_ms, |n| n.max(op.time.wall_clock_ms)),
                        );
                    }
                }
            }
        }
        Ok(match newest {
            Some(at) if at >= now_ms => at.saturating_add(1),
            _ => now_ms,
        })
    }

    /// Send one logged op ([`Content`]) to `space`: validate it, tick Lamport,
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
    /// - a call JOIN must name a listed VOICE channel of the space
    ///   ([`EngineError::NotAVoiceChannel`]); a leave may name any non-general
    ///   channel, so a member can still leave a voice channel deleted under them.
    ///
    /// A post's attachments are recorded as locally held: the runner serves their
    /// bytes before calling this, so we never try to fetch our own file.
    pub fn send_op(
        &mut self,
        space: &SpaceId,
        content: Content,
        lifetime_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        if let Content::Unknown { kind, .. } = &content {
            return Err(EngineError::UnsendableContent(*kind));
        }
        content.validate()?;
        // A person's own entry goes only into their own note to self (R12), which is
        // active from its creation: check it before any request path.
        if matches!(content, Content::Personal(_)) {
            self.check_permitted(space, &content)?;
        }
        if self.is_direct(space) {
            if !direct::allowed_in_direct(&content) {
                return Err(EngineError::NotInDirect);
            }
            // Not accepted yet: the message rides the request.
            if !matches!(self.spaces.get(space), Some(SpaceEntry::Active(_))) {
                return self.batched(|engine| {
                    engine.send_request_item(space, content, lifetime_ms, now_ms)
                });
            }
        }
        self.check_permitted(space, &content)?;
        if let Content::Call(CallEvent::Join(channel)) = &content {
            if !self.is_voice_channel(space, channel)? {
                return Err(EngineError::NotAVoiceChannel(*channel));
            }
        }
        match &content {
            Content::Edit { target, .. } => {
                let original = self.own_revisable(space, target, "edit", now_ms)?;
                if !original.content.is_editable() {
                    return Err(EngineError::NotRevisable {
                        action: "edit",
                        reason: "only messages with text can be edited",
                    });
                }
                let lifetime = remaining_lifetime(&original, now_ms);
                self.send_content(space, content, lifetime, now_ms)
            }
            Content::Delete { target } => {
                let original = self.own_revisable(space, target, "delete", now_ms)?;
                if !original.content.is_chat_line() {
                    return Err(EngineError::NotRevisable {
                        action: "delete",
                        reason: "only chat messages can be deleted",
                    });
                }
                let lifetime = remaining_lifetime(&original, now_ms);
                self.batched(|engine| {
                    let mut step =
                        engine.send_content_unbatched(space, content, lifetime, now_ms)?;
                    engine.erase_deleted(space, &original, &mut step)?;
                    Ok(step)
                })
            }
            Content::Moderate { target, author } => {
                let original = self.moderatable(space, target, now_ms)?;
                if original.author != *author {
                    return Err(EngineError::BadTarget {
                        action: "remove",
                        reason: "the message was written by someone else",
                    });
                }
                let lifetime = remaining_lifetime(&original, now_ms);
                self.batched(|engine| {
                    let mut step =
                        engine.send_content_unbatched(space, content, lifetime, now_ms)?;
                    engine.erase_deleted(space, &original, &mut step)?;
                    Ok(step)
                })
            }
            Content::Policy(PolicyChange::ShareHistory(true)) => Err(EngineError::BadTarget {
                action: "share history with new members again",
                reason: "once switched off it stays off",
            }),
            Content::Pin(change) => {
                self.live_post(space, &change.target, "pin", now_ms)?;
                self.send_content(space, content, lifetime_ms, now_ms)
            }
            Content::Vote(vote) => {
                let poll = self.live_post(space, &vote.poll, "vote", now_ms)?;
                let spec = poll.content.post().and_then(|p| p.poll.as_ref()).ok_or(
                    EngineError::BadTarget {
                        action: "vote",
                        reason: "that message is not a poll",
                    },
                )?;
                if vote
                    .choices
                    .iter()
                    .any(|c| usize::from(*c) >= spec.options.len())
                {
                    return Err(EngineError::BadTarget {
                        action: "vote",
                        reason: "the poll has no such option",
                    });
                }
                if !spec.multi && vote.choices.len() > 1 {
                    return Err(EngineError::BadTarget {
                        action: "vote",
                        reason: "the poll allows one choice",
                    });
                }
                // A vote lives as long as its poll.
                let lifetime = remaining_lifetime(&poll, now_ms);
                self.send_content(space, content, lifetime, now_ms)
            }
            Content::Post(post) if post.thread.is_some() => {
                let root_id = post.thread.clone().ok_or(EngineError::BadTarget {
                    action: "reply in a thread",
                    reason: "no thread",
                })?;
                let root = self.live_post(space, &root_id, "reply in a thread", now_ms)?;
                let root_post = root.content.post().ok_or(EngineError::BadTarget {
                    action: "reply in a thread",
                    reason: "the thread root is not a message",
                })?;
                if root_post.thread.is_some() {
                    return Err(EngineError::BadTarget {
                        action: "reply in a thread",
                        reason: "a thread reply cannot start a thread",
                    });
                }
                if root_post.channel != post.channel {
                    return Err(EngineError::BadTarget {
                        action: "reply in a thread",
                        reason: "the thread is in another channel",
                    });
                }
                self.send_content(space, content, lifetime_ms, now_ms)
            }
            _ => self.send_content(space, content, lifetime_ms, now_ms),
        }
    }

    /// The post `target` from our log, if a moderator may remove it: still there,
    /// a chat line, and SOMEONE ELSE'S (our own posts are deleted with
    /// [`Content::Delete`]); otherwise [`EngineError::NotRevisable`].
    fn moderatable(
        &self,
        space: &SpaceId,
        target: &MessageId,
        now_ms: u64,
    ) -> Result<Message, EngineError> {
        const ACTION: &str = "remove";
        let original = self
            .store
            .get(space, target)?
            .filter(|m| !m.is_expired(now_ms))
            .ok_or(EngineError::NotRevisable {
                action: ACTION,
                reason: "it is not in this channel's history",
            })?;
        if original.author == self.me {
            return Err(EngineError::NotRevisable {
                action: ACTION,
                reason: "it is your own message; delete it instead",
            });
        }
        if !original.content.is_chat_line() {
            return Err(EngineError::NotRevisable {
                action: ACTION,
                reason: "only chat messages can be removed",
            });
        }
        Ok(original)
    }

    /// The post `target` from our log if it is there, unexpired and a post;
    /// otherwise [`EngineError::BadTarget`] for `action`.
    fn live_post(
        &self,
        space: &SpaceId,
        target: &MessageId,
        action: &'static str,
        now_ms: u64,
    ) -> Result<Message, EngineError> {
        self.store
            .get(space, target)?
            .filter(|m| !m.is_expired(now_ms) && m.content.is_chat_line())
            .ok_or(EngineError::BadTarget {
                action,
                reason: "that message is not in this space's history",
            })
    }

    /// The message `target` from our own log, if WE authored it and it has not
    /// expired; otherwise [`EngineError::NotRevisable`]. Shared by edit and delete.
    pub(super) fn own_revisable(
        &self,
        space: &SpaceId,
        target: &MessageId,
        action: &'static str,
        now_ms: u64,
    ) -> Result<Message, EngineError> {
        let original = self
            .store
            .get(space, target)?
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

    /// Erase a deleted message `target` from `space`'s log, together with every
    /// [`Content::Edit`] of it by its author, and surface one
    /// [`EngineEvent::MessageDeleted`] per erased row. The [`Content::Delete`] itself
    /// (or the moderator's [`Content::Moderate`]) stays logged, so a later
    /// redelivery of the target is still hidden (the app folds it away). Only called
    /// once the delete's author is known to be the target's author, or the removal
    /// is a permitted moderator's.
    pub(super) fn erase_deleted(
        &mut self,
        space: &SpaceId,
        target: &Message,
        step: &mut EngineStep,
    ) -> Result<(), EngineError> {
        // The store's targets index lists the target's dependants without a scan.
        let edits: Vec<MessageId> = self
            .store
            .targeting(space, &target.id)?
            .into_iter()
            .filter(|m| m.author == target.author && matches!(m.content, Content::Edit { .. }))
            .map(|m| m.id)
            .collect();
        for id in std::iter::once(target.id.clone()).chain(edits) {
            self.store.remove(space, &id)?;
            // Never resurrect it from the deferred-send queue either.
            if let Some(queued) = self.pending_sends.get_mut(space) {
                queued.retain(|m| m.id != id);
            }
            step.events.push(EngineEvent::MessageDeleted {
                space: space.clone(),
                message: id,
            });
        }
        Ok(())
    }

    /// Whether `message` is a post, or an edit of a post, that its author has
    /// already deleted or a moderator has removed: a [`Content::Delete`] by the same
    /// author, or any [`Content::Moderate`], targeting it is in our log (found
    /// through the store's targets index). The receive path drops
    /// such a message instead of logging it, so a delete erases its target whatever
    /// order the two arrive in.
    pub(super) fn already_deleted(
        &self,
        space: &SpaceId,
        message: &Message,
    ) -> Result<bool, EngineError> {
        let target = match &message.content {
            Content::Post(_) => &message.id,
            Content::Edit { target, .. } => target,
            _ => return Ok(false),
        };
        Ok(self
            .store
            .targeting(space, target)?
            .iter()
            .any(|m| match &m.content {
                Content::Delete { .. } => m.author == message.author,
                // Logged only if its author was permitted to remove THIS
                // author's posts, and it names whose post it removes.
                Content::Moderate { author, .. } => *author == message.author,
                _ => false,
            }))
    }

    /// Shared send body for any [`Content`] once [`Self::send_op`] checked it: tick
    /// Lamport, build a content-addressed [`Message`] stamped with `lifetime_ms`,
    /// local-echo it into our own log, and dispatch it (broadcast now, or defer past
    /// a pending commit — see [`Engine::dispatch_send`]).
    pub(super) fn send_content(
        &mut self,
        space: &SpaceId,
        content: Content,
        lifetime_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.batched(|engine| engine.send_content_unbatched(space, content, lifetime_ms, now_ms))
    }

    /// The body of [`Self::send_content`], run inside its store write batch.
    pub(super) fn send_content_unbatched(
        &mut self,
        space: &SpaceId,
        content: Content,
        lifetime_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        // Don't tick the clock for a space we cannot send to.
        if !matches!(self.spaces.get(space), Some(SpaceEntry::Active(_))) {
            return Err(EngineError::NotJoined(space.clone()));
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
        let wall_clock_ms = match &content {
            Content::Call(_) => self.call_wall_clock(space, now_ms)?,
            Content::Personal(_) => self.personal_wall_clock(&content, now_ms)?,
            _ => now_ms,
        };
        let logical = self.tick_clock(space);
        let id = message_id(&self.me, space, logical, &content)?;
        // We hold our own attachments' bytes already (the runner served them); never
        // fetch them.
        if let Content::Post(post) = &content {
            for file in &post.attachments {
                self.available_files.insert(file.hash);
            }
        }
        let message = Message {
            id,
            space: space.clone(),
            author: self.me.clone(),
            time: SendTime {
                logical,
                wall_clock_ms,
            },
            content,
            lifetime_ms,
        };

        // Local echo into our own log immediately (the UI shows it at once).
        self.store.append(message.clone())?;
        let mut step = EngineStep::default();
        step.events.push(EngineEvent::SentFromHere {
            space: space.clone(),
            message: message.id.clone(),
        });
        step.events
            .push(EngineEvent::MessageReceived(message.clone()));
        // Encrypt + broadcast now, OR defer if a commit is in flight (see
        // `dispatch_send` — never encrypt at an epoch we are about to supersede).
        self.dispatch_send(space, message, now_ms, &mut step)?;
        Ok(step)
    }

    /// Re-send a previously-sent message (typically one the UI flagged as failed):
    /// look it up in the log by id and dispatch it at the space's CURRENT epoch
    /// (re-encrypting — NOT replaying stale bytes, which a later epoch change would
    /// have made undecryptable). If a commit is in flight it is re-queued like a
    /// fresh send. A no-op (empty step) if the message is not in the log. Does not
    /// re-echo (the UI already shows it).
    pub fn resend(
        &mut self,
        space: &SpaceId,
        message: &MessageId,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.batched(|engine| engine.resend_unbatched(space, message, now_ms))
    }

    /// The body of [`Self::resend`], run inside its store write batch.
    pub(super) fn resend_unbatched(
        &mut self,
        space: &SpaceId,
        message: &MessageId,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let mut step = EngineStep::default();
        if let Some(message) = self.store.get(space, message)? {
            self.dispatch_send(space, message, now_ms, &mut step)?;
        }
        Ok(step)
    }

    /// Intent: for each blob `message` on `space` references ([`Content::file_refs`]:
    /// a post's attachments, a custom emoji's image) whose BYTES we do not hold
    /// locally, emit a [`FileEffect::FetchFile`] to pull it from `peer`. Pure: no
    /// state change. The host calls this on a click-to-fetch (it has only the id). A
    /// no-op if the message is unknown, references no blob, or we hold them all. A
    /// host that already holds the [`FileRef`] (a live-received post) should call
    /// [`Self::fetch_file_ref_if_missing`] and skip the log lookup.
    pub fn fetch_file_if_missing(
        &mut self,
        space: &SpaceId,
        message: &MessageId,
        peer: PeerHint,
    ) -> Result<EngineStep, EngineError> {
        let mut step = EngineStep::default();
        if let Some(message) = self.store.get(space, message)? {
            for file in message.content.file_refs() {
                let fetch = self.fetch_file_ref_if_missing(file.clone(), peer.clone());
                step.append(fetch);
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
            step.push(FileEffect::FetchFile {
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
        space: &SpaceId,
        message: &MessageId,
    ) -> Result<EngineStep, EngineError> {
        self.store.remove(space, message)?;
        // If it was still queued behind a pending commit (deleted before it ever
        // went out), drop it from the queue so the flush does not resurrect it.
        if let Some(queued) = self.pending_sends.get_mut(space) {
            queued.retain(|m| &m.id != message);
        }
        let mut step = EngineStep::default();
        step.events.push(EngineEvent::MessageDeleted {
            space: space.clone(),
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
