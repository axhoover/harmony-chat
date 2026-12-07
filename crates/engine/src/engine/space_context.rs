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
    #[error("the roles change is refused: {0}")]
    Roles(#[from] harmony_core_types::RolesRefusal),
    #[error("the role table is unreadable")]
    RolesUnreadable,
    #[error(
        "changing the space's name, description, icon or tags needs the manage-space permission"
    )]
    Meta,
    #[error("that change to the invites is not permitted")]
    Invites,
    #[error("approving a request to join needs the admit-members permission")]
    Approvals,
}

/// Whether `committer` may change the space context from `old` to `new`, judged by
/// the role table in `old` (the roles of the epoch the commit was made in).
///
/// - `roles`: [`RoleTable::authorize_change`](harmony_core_types::RoleTable::authorize_change).
/// - metadata: needs `MANAGE_SPACE`.
/// - invites: a NEW invite needs `CREATE_INVITES`, must name the committer as its
///   creator and start at zero uses. REMOVING one needs `MANAGE_INVITES`, unless the
///   committer created it, it is used up, or it carries an expiry (expired invites
///   are pruned by whoever changes the context next, and this check has no clock).
///   The only change to a kept invite is ONE more use, open to every member: it
///   rides the add commit of whoever admitted the joiner.
/// - approvals: adding one needs `ADMIT_MEMBERS`; removing one is open to every
///   member (the add commit that admits the account consumes it).
///
/// It must stay deterministic: every member runs it on the same agreed state and
/// must reach the same answer. No clock, no local state.
pub fn authorize_context_change(
    old: &SpaceContext,
    new: &SpaceContext,
    committer: &IdentityId,
) -> Result<(), ContextRefusal> {
    use harmony_core_types::Permissions;
    new.validate()
        .map_err(|e| ContextRefusal::Invalid(e.to_string()))?;
    // An old table we cannot read is sealed: nobody may change anything.
    let table = super::roles::decode_roles(&old.roles)
        .unwrap_or_else(|_| harmony_core_types::RoleTable::sealed());
    let mine = table.permissions_of(committer);

    if new.roles != old.roles {
        let next =
            super::roles::decode_roles(&new.roles).map_err(|_| ContextRefusal::RolesUnreadable)?;
        table.authorize_change(&next, committer)?;
    }
    if new.meta != old.meta && !mine.contains(Permissions::MANAGE_SPACE) {
        return Err(ContextRefusal::Meta);
    }

    let mut used = 0u32;
    for invite in &new.invites {
        match old.invites.iter().find(|i| i.key == invite.key) {
            None => {
                let allowed = mine.contains(Permissions::CREATE_INVITES)
                    && invite.creator == *committer
                    && invite.uses == 0;
                if !allowed {
                    return Err(ContextRefusal::Invites);
                }
            }
            Some(before) if before == invite => {}
            Some(before) => {
                let mut bumped = before.clone();
                bumped.uses = bumped.uses.saturating_add(1);
                used += 1;
                if bumped != *invite || used > 1 {
                    return Err(ContextRefusal::Invites);
                }
            }
        }
    }
    for invite in &old.invites {
        if new.invites.iter().any(|i| i.key == invite.key) {
            continue;
        }
        let used_up = invite.max_uses.is_some_and(|max| invite.uses >= max);
        let allowed = mine.contains(Permissions::MANAGE_INVITES)
            || invite.creator == *committer
            || used_up
            || invite.expires_ms.is_some();
        if !allowed {
            return Err(ContextRefusal::Invites);
        }
    }

    let approves_someone = new.approved.iter().any(|a| !old.approved.contains(a));
    if approves_someone && !mine.contains(Permissions::ADMIT_MEMBERS) {
        return Err(ContextRefusal::Approvals);
    }
    Ok(())
}

/// The context after `edit`. A roles edit is applied here (the engine owns the
/// roles slot's encoding); everything else is [`SpaceContext::apply`].
pub fn apply_context_edit(
    current: &SpaceContext,
    edit: &ContextEdit,
    now_ms: u64,
) -> Result<SpaceContext, EngineError> {
    let invalid = |e: String| EngineError::InvalidSpaceContext(e);
    match edit {
        ContextEdit::Roles(roles_edit) => {
            let table = super::roles::decode_roles(&current.roles)?;
            let next_table = table
                .apply(roles_edit)
                .map_err(|e| invalid(e.to_string()))?;
            let mut next = current.clone();
            next.roles = super::roles::encode_roles(&next_table)?;
            next.validate().map_err(|e| invalid(e.to_string()))?;
            Ok(next)
        }
        _ => current
            .apply(edit, now_ms)
            .map_err(|e| invalid(e.to_string())),
    }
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
        let next = apply_context_edit(&current, edit, now_ms)?;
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
        if active.group.is_member(&device.identity) && !self.is_departing(space, &device.device_key)
        {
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
