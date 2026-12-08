//! The space CONTEXT (DEFERRED.md #117): name, description, icon, invite keys and
//! approvals, held in the MLS group context so every member agrees on it per epoch
//! and a joiner receives it inside its Welcome.
//!
//! - Encoding: `[CONTEXT_VERSION] ‖ postcard(SpaceContext)`. Any other version is
//!   unreadable (refresh rule: no older form is read).
//! - Changes: [`Engine::edit_space_context`] stages a GroupContextExtensions commit
//!   through the normal pending-commit path (one commit in flight, relay tie-break,
//!   [`CommitIntent::UpdateContext`] returned on a lost epoch so the host may
//!   re-originate the EDIT on the winner's context).
//! - Admission: [`Engine::admission`] checks a joiner's invite proof against the
//!   context; [`Engine::add_member_admitted`] bundles the invite's use count (and
//!   the approval it consumes) into the add commit itself.
//! - Foreign changes pass [`context_guard`] before they are merged, which runs
//!   [`authorize_context_change`]: the one place a later roles change adds its
//!   permission checks.

use super::*;
use harmony_account::invite::InviteProof;
use harmony_core_types::{Admission, ContextEdit, InviteKey, SpaceContext};

/// The version byte in front of an encoded [`SpaceContext`].
pub const CONTEXT_VERSION: u8 = 1;

/// Encode a context for the group context.
pub fn encode_space_context(context: &SpaceContext) -> Result<Vec<u8>, EngineError> {
    let mut out = vec![CONTEXT_VERSION];
    out.extend(
        postcard::to_allocvec(context).map_err(|e| EngineError::Serialization(e.to_string()))?,
    );
    Ok(out)
}

/// Decode [`encode_space_context`] output; any other version or a body that does
/// not decode is an error.
pub fn decode_space_context(bytes: &[u8]) -> Result<SpaceContext, EngineError> {
    match bytes.split_first() {
        Some((&CONTEXT_VERSION, body)) => postcard::from_bytes(body)
            .map_err(|e| EngineError::Serialization(format!("space context: {e}"))),
        Some((v, _)) => Err(EngineError::Serialization(format!(
            "space context version {v} is not {CONTEXT_VERSION}"
        ))),
        None => Err(EngineError::Serialization("empty space context".into())),
    }
}

/// Why a context change is refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ContextRefusal {
    #[error("the new context is invalid: {0}")]
    Invalid(String),
    #[error("the roles slot can only be changed by the roles rules")]
    Roles,
}

/// Whether `committer` may change the space context from `old` to `new`.
///
/// Today any member may change the metadata, invites and approvals (there are no
/// roles yet); nobody may change the reserved `roles` slot. This is the hook the
/// roles work replaces with its permission checks. It must stay deterministic: every
/// member runs it on the same agreed state and must reach the same answer.
pub fn authorize_context_change(
    old: &SpaceContext,
    new: &SpaceContext,
    _committer: &IdentityId,
) -> Result<(), ContextRefusal> {
    new.validate()
        .map_err(|e| ContextRefusal::Invalid(e.to_string()))?;
    if new.roles != old.roles {
        return Err(ContextRefusal::Roles);
    }
    Ok(())
}

/// The [`harmony_crypto::ContextGuard`] every group carries: decode both sides and
/// run [`authorize_context_change`]. Removing the context, or a new context this
/// build cannot read, is refused; an unreadable OLD context counts as empty.
pub(super) fn context_guard(
    old: Option<&[u8]>,
    new: Option<&[u8]>,
    committer: &IdentityId,
) -> Result<(), String> {
    let new = match new {
        Some(bytes) => decode_space_context(bytes).map_err(|e| e.to_string())?,
        None => return Err("a commit may not remove the space context".into()),
    };
    let old = old
        .and_then(|bytes| decode_space_context(bytes).ok())
        .unwrap_or_default();
    authorize_context_change(&old, &new, committer).map_err(|e| e.to_string())
}

/// The result of [`Engine::admission`]: whose device asks, and what to do with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmissionCheck {
    /// The account whose device the KeyPackage carries (from its verified
    /// credential).
    pub account: IdentityId,
    /// The device key.
    pub device: harmony_core_types::SignatureKey,
    pub admission: Admission,
}

impl<S: EngineStore> Engine<S> {
    /// `space`'s current context, if we are a member and it is readable.
    pub fn space_context(&self, space: &SpaceId) -> Option<SpaceContext> {
        match self.spaces.get(space) {
            Some(SpaceEntry::Active(active)) => active
                .group
                .space_context()
                .and_then(|bytes| decode_space_context(bytes).ok()),
            _ => None,
        }
    }

    /// The invite `key` of `space`, from the current context or else from the
    /// context our own staged commit would install (an invite created a moment
    /// ago). `None` if neither holds it.
    pub fn invite_entry(
        &self,
        space: &SpaceId,
        key: &InviteKey,
    ) -> Option<harmony_core_types::InviteEntry> {
        let Some(SpaceEntry::Active(active)) = self.spaces.get(space) else {
            return None;
        };
        [
            active.group.space_context(),
            active.group.pending_space_context(),
        ]
        .into_iter()
        .flatten()
        .filter_map(|bytes| decode_space_context(bytes).ok())
        .find_map(|context| context.invite(key).cloned())
    }

    /// Stage a commit applying `edit` to `space`'s context. Like every commit it
    /// is PENDING until finalized; a second local commit is refused meanwhile
    /// ([`EngineError::CommitInFlight`]). An edit that would break a limit is
    /// refused before anything is staged.
    pub fn edit_space_context(
        &mut self,
        space: &SpaceId,
        edit: &ContextEdit,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let current = self
            .space_context(space)
            .ok_or_else(|| EngineError::NoSpaceContext(space.clone()))?;
        let next = current
            .apply(edit, now_ms)
            .map_err(|e| EngineError::InvalidSpaceContext(e.to_string()))?;
        authorize_context_change(&current, &next, &self.me)
            .map_err(|e| EngineError::InvalidSpaceContext(e.to_string()))?;
        let encoded = encode_space_context(&next)?;
        let commit = {
            let active = match self.spaces.get_mut(space) {
                Some(SpaceEntry::Active(a)) => a,
                _ => return Err(EngineError::NotJoined(space.clone())),
            };
            if commit::commit_blocked(active) {
                return Err(EngineError::CommitInFlight(space.clone()));
            }
            let commit = active.group.update_space_context(&self.signer, &encoded)?;
            commit::check_commit_size(space, active, &self.config, &commit, None)?;
            active.pending = Some(PendingCommit {
                commit_bytes: commit.clone(),
                intent: CommitIntent::UpdateContext { edit: edit.clone() },
                issued_at_ms: now_ms,
                welcome: None,
                welcome_route: None,
                revived: false,
            });
            commit
        };
        self.persist_staged(space)?;
        let mut step = broadcast_live(space, &commit);
        self.emit_sync_if_changed(space, &mut step);
        Ok(step)
    }

    /// What to do with a request to join `space` with `key_package`, carrying
    /// `proof` that the joiner holds an invite (or none).
    ///
    /// - A NEW device of an account already in the space (device linking) is
    ///   admitted without an invite.
    /// - Otherwise the proof must verify for exactly this KeyPackage, and the
    ///   space's context decides ([`SpaceContext::admission`]).
    pub fn admission(
        &self,
        space: &SpaceId,
        key_package: &[u8],
        proof: Option<&InviteProof>,
        now_ms: u64,
    ) -> Result<AdmissionCheck, EngineError> {
        let device = device_in_key_package(key_package)?;
        let active = match self.spaces.get(space) {
            Some(SpaceEntry::Active(a)) => a,
            _ => return Err(EngineError::NotJoined(space.clone())),
        };
        let check = |admission| AdmissionCheck {
            account: device.identity.clone(),
            device: device.device_key.clone(),
            admission,
        };
        // A new device of a member account needs no invite, but only while that
        // account still has a leaf that is NOT departing: an account that left
        // (every leaf departing) comes back through an invite like anyone else.
        let account_stays = active.group.devices().iter().any(|(_, d)| {
            d.identity == device.identity && !self.is_departing(space, &d.device_key)
        });
        if account_stays && !self.is_departing(space, &device.device_key) {
            return Ok(check(Admission::Admit { invite: None }));
        }
        let context = self
            .space_context(space)
            .ok_or_else(|| EngineError::NoSpaceContext(space.clone()))?;
        let invite = match proof {
            Some(proof) if proof.verify_join(space, key_package) => Some(&proof.key),
            Some(_) => {
                return Ok(check(Admission::Refused(
                    harmony_core_types::InviteRefusal::BadProof,
                )))
            }
            None => None,
        };
        let admission = context.admission(&device.identity, invite, now_ms);
        // An invite we created a moment ago may still sit in our own staged
        // commit: let that context decide too. The add itself waits for the
        // staged commit to finalize (one commit in flight) and is re-checked then.
        if let Admission::Refused(harmony_core_types::InviteRefusal::Unknown) = admission {
            if let Some(staged) = active
                .group
                .pending_space_context()
                .and_then(|bytes| decode_space_context(bytes).ok())
            {
                return Ok(check(staged.admission(&device.identity, invite, now_ms)));
            }
        }
        Ok(check(admission))
    }

    /// [`Self::add_member_routed`] for a joiner [`Self::admission`] admitted
    /// through `invite`: the same add commit also counts the invite's use and
    /// consumes the account's approval, if any.
    pub fn add_member_admitted(
        &mut self,
        space: &SpaceId,
        key_package: &[u8],
        route: Option<PeerHint>,
        invite: Option<InviteKey>,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let device = device_in_key_package(key_package)?;
        let context = match self.space_context(space) {
            Some(current) => {
                let next = current.admitted(&device.identity, invite.as_ref());
                if next == current {
                    None
                } else {
                    Some(encode_space_context(&next)?)
                }
            }
            None => None,
        };
        self.add_member_with_context(space, key_package, route, context, now_ms)
    }

    /// Emit [`EngineEvent::SpaceContextChanged`] if `space`'s context differs from
    /// the one we last reported.
    pub(super) fn emit_context_if_changed(&mut self, space: &SpaceId, step: &mut EngineStep) {
        let Some(SpaceEntry::Active(active)) = self.spaces.get(space) else {
            return;
        };
        let Some(bytes) = active.group.space_context() else {
            return;
        };
        if self.context_seen.get(space).map(Vec::as_slice) == Some(bytes) {
            return;
        }
        let bytes = bytes.to_vec();
        match decode_space_context(&bytes) {
            Ok(context) => {
                step.events.push(EngineEvent::SpaceContextChanged {
                    space: space.clone(),
                    context,
                });
                self.context_seen.insert(space.clone(), bytes);
            }
            Err(e) => step.events.push(EngineEvent::Warning(format!(
                "unreadable space context: {e}"
            ))),
        }
    }
}
