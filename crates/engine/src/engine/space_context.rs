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

/// How many optional fields at the end of [`SpaceContext`] a stored context
/// may lack (`direct`, `parent`, `deletion_notice`).
const TRAILING_OPTIONAL_FIELDS: usize = 3;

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
            .or_else(|e| {
                // A context written before its LAST optional fields existed
                // (`direct`: v0.3.0; `parent`: v0.3.2 and older;
                // `deletion_notice`: protocol 28 and older) ends where they
                // would start; their absence means `None` (postcard's 0x00). So
                // existing spaces keep their stored state.
                (1..=TRAILING_OPTIONAL_FIELDS)
                    .find_map(|missing| {
                        let mut padded = body.to_vec();
                        padded.resize(body.len() + missing, 0);
                        postcard::from_bytes(&padded).ok()
                    })
                    .ok_or(e)
            })
            .map_err(|e| EngineError::Serialization(format!("space context: {e}"))),
        Some((v, _)) => Err(EngineError::Serialization(format!(
            "space context version {v} is not {CONTEXT_VERSION}"
        ))),
        None => Err(EngineError::Serialization("empty space context".into())),
    }
}

/// Whether this build reads ALL of an encoded context, so an edit it makes keeps
/// everything in it (logic review L4). A newer build adds context information
/// only as new fields at the END of [`SpaceContext`]; postcard ignores trailing
/// bytes, so an older build still READS what it knows (name, roles, bans, ...)
/// but must never write the context back without the part it skipped. The one
/// tolerated difference is a context written before its last optional fields
/// existed (shorter by one zero byte per missing field; see
/// [`decode_space_context`]).
pub fn context_fully_read(bytes: &[u8]) -> bool {
    let Ok(context) = decode_space_context(bytes) else {
        return false;
    };
    let Ok(again) = encode_space_context(&context) else {
        return false;
    };
    again.len() >= bytes.len()
        && again.len() - bytes.len() <= TRAILING_OPTIONAL_FIELDS
        && again.starts_with(bytes)
        && again[bytes.len()..].iter().all(|b| *b == 0)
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
    #[error("changing the space's relay needs the manage-space permission")]
    Depot,
    #[error("that change to the invites is not permitted")]
    Invites,
    #[error("approving a request to join needs the admit-members permission")]
    Approvals,
    #[error("the commit adds a member with no invite use, approval or admit-members permission")]
    Admission,
    #[error("the commit counts an invite use or drops an approval without adding that member")]
    Unmatched,
    #[error("the commit removes a member its author may not remove")]
    Removal,
    #[error("the space was deleted: its context is final and it admits nobody")]
    Deleted,
    #[error("only the owner may delete the space, in their own name")]
    Delete,
    #[error("a deletion needs the owner's signed deletion notice, matching it")]
    DeletionNotice,
    #[error("that ban is not permitted (it needs ban-members and a higher rank, in the banner's own name)")]
    Ban,
    #[error("lifting a ban needs the ban-members permission")]
    Unban,
    #[error("the commit adds a device of a banned account")]
    BannedAdd,
    #[error("a direct conversation's context never changes, and only its two accounts' devices may join it")]
    Direct,
    #[error("ownership can only go to a member of the space")]
    OwnerNotMember,
    #[error("a member who leaves the space keeps no role in it")]
    RolesKept,
    #[error("a private channel's parent space never changes")]
    Parent,
}

/// The accounts in `removed` that hold no leaf after the commit (each once).
fn gone_accounts<'a>(removed: &'a [IdentityId], seated: &[IdentityId]) -> Vec<&'a IdentityId> {
    let mut gone: Vec<&IdentityId> = removed.iter().filter(|a| !seated.contains(a)).collect();
    gone.sort();
    gone.dedup();
    gone
}

/// `context` with every role of the accounts a commit removes for good taken
/// away (the accounts in `removed` that are not in `seated`). Unchanged for a
/// direct conversation, a deleted space (its context is final), a table this
/// build cannot read, or when none of them held a role.
pub fn without_roles_of_gone(
    context: &SpaceContext,
    removed: &[IdentityId],
    seated: &[IdentityId],
) -> Result<SpaceContext, ContextRefusal> {
    let gone = gone_accounts(removed, seated);
    if gone.is_empty() || context.direct.is_some() || context.deleted.is_some() {
        return Ok(context.clone());
    }
    let Ok(table) = super::roles::decode_roles(&context.roles) else {
        return Ok(context.clone());
    };
    let next = gone
        .iter()
        .fold(table.clone(), |t, account| t.without_member(account));
    if next == table {
        return Ok(context.clone());
    }
    Ok(SpaceContext {
        roles: super::roles::encode_roles(&next).map_err(|_| ContextRefusal::RolesUnreadable)?,
        ..context.clone()
    })
}

/// Whether the owner `new` names holds a leaf once the commit is merged
/// (`seated`: every account with a leaf afterwards). Ownership handed to an
/// account outside the space (it left, was removed, or the giver's view was
/// stale) would leave the space with nobody who can delete it, hand it on or do
/// what only the owner may, for good. Deterministic: `seated` is agreed state.
/// A context whose owner does not change, or whose roles are unreadable (refused
/// elsewhere), passes.
pub fn authorize_owner(
    old: &SpaceContext,
    new: &SpaceContext,
    seated: &[IdentityId],
) -> Result<(), ContextRefusal> {
    if new.roles == old.roles {
        return Ok(());
    }
    let owner_of = |ctx: &SpaceContext| {
        super::roles::decode_roles(&ctx.roles)
            .ok()
            .and_then(|table| table.owner)
    };
    match owner_of(new) {
        Some(owner) if owner_of(old).as_ref() != Some(&owner) && !seated.contains(&owner) => {
            Err(ContextRefusal::OwnerNotMember)
        }
        _ => Ok(()),
    }
}

/// Whether `committer` may change the space context from `old` to `new`, judged by
/// the role table in `old` (the roles of the epoch the commit was made in).
///
/// - `roles`: [`RoleTable::authorize_change`](harmony_core_types::RoleTable::authorize_change).
/// - metadata and the depot (relay): need `MANAGE_SPACE`.
/// - invites: a NEW invite needs `CREATE_INVITES`, must name the committer as its
///   creator and start at zero uses. REMOVING one needs `MANAGE_INVITES`, unless the
///   committer created it, it is used up, or it carries an expiry (expired invites
///   are pruned by whoever changes the context next, and this check has no clock).
///   The only change to a kept invite is ONE more use, open to every member: it
///   rides the add commit of whoever admitted the joiner.
/// - approvals: adding one needs `ADMIT_MEMBERS`; removing one is open to every
///   member HERE (the add commit that admits the account consumes it), and
///   [`authorize_commit`] then requires that the account really is added.
///
/// - bans: a NEW ban needs [`RoleTable::may_ban`](harmony_core_types::RoleTable::may_ban)
///   (`BAN_MEMBERS` and a strictly higher rank than the account, never oneself or
///   the owner) and must name the committer as `by`; an existing ban never
///   changes in place; lifting one needs `BAN_MEMBERS`. Judged on the role table
///   of the OLD context, so a ban and a role change in one commit cannot help
///   each other.
///
/// - deletion (DEFERRED.md #119): only the OWNER (anyone, in a table with no
///   owner) may set [`SpaceContext::deleted`], naming themselves as `by`; once it
///   is set, the context never changes again.
///
/// It must stay deterministic: every member runs it on the same agreed state and
/// must reach the same answer. No clock, no local state.
pub fn authorize_context_change(
    old: &SpaceContext,
    new: &SpaceContext,
    committer: &IdentityId,
) -> Result<(), ContextRefusal> {
    use harmony_core_types::Permissions;
    // A direct conversation's context is fixed when the group is created, and a
    // space never becomes one (nor the reverse).
    if (old.direct.is_some() || new.direct.is_some()) && new != old {
        return Err(ContextRefusal::Direct);
    }
    if old.deleted.is_some() && new != old {
        return Err(ContextRefusal::Deleted);
    }
    // A private channel's parent is fixed when it is created.
    if new.parent != old.parent {
        return Err(ContextRefusal::Parent);
    }
    new.validate()
        .map_err(|e| ContextRefusal::Invalid(e.to_string()))?;
    // An old table we cannot read is sealed: nobody may change anything.
    let table = super::roles::decode_roles(&old.roles)
        .unwrap_or_else(|_| harmony_core_types::RoleTable::sealed());
    let mine = table.permissions_of(committer);

    if let Some(deletion) = &new.deleted {
        // `old.deleted` is None here (a deleted context never changes).
        let owner = table.is_owner(committer) || table.owner.is_none();
        if !owner || deletion.by != *committer {
            return Err(ContextRefusal::Delete);
        }
        // The deleting commit carries the owner's signed notice, which members
        // keep after forgetting the space and hand to a member who was away
        // (logic review L10). It must name the committer and the same time and
        // be signed by a device of that account. The notice also names the space;
        // this rule does not know the group's id, so whoever stores or applies a
        // notice checks that part ([`Engine::apply_deletion_notice`]).
        let signed = new
            .deletion_notice
            .as_deref()
            .and_then(|bytes| harmony_account::DeletionNotice::from_bytes(bytes).ok())
            .is_some_and(|notice| {
                notice.by == *committer && notice.at_ms == deletion.at_ms && notice.verify().is_ok()
            });
        if !signed {
            return Err(ContextRefusal::DeletionNotice);
        }
    }

    if new.roles != old.roles {
        let next =
            super::roles::decode_roles(&new.roles).map_err(|_| ContextRefusal::RolesUnreadable)?;
        table.authorize_change(&next, committer)?;
    }
    if new.meta != old.meta && !mine.contains(Permissions::MANAGE_SPACE) {
        return Err(ContextRefusal::Meta);
    }
    if new.depot != old.depot && !mine.contains(Permissions::MANAGE_SPACE) {
        return Err(ContextRefusal::Depot);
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
                // A use counts only on an invite that still had one left (expiry
                // needs a clock and stays with the admitter; the count does not).
                let had_room = before.max_uses.is_none_or(|max| before.uses < max);
                if bumped != *invite || used > 1 || !had_room {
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

    for ban in &new.banned {
        match old.ban(&ban.account) {
            Some(before) if before == ban => {}
            Some(_) => return Err(ContextRefusal::Ban),
            None => {
                if ban.by != *committer || !table.may_ban(committer, &ban.account) {
                    return Err(ContextRefusal::Ban);
                }
            }
        }
    }
    let lifts_a_ban = old.banned.iter().any(|b| !new.is_banned(&b.account));
    let may_unban = table.owner.is_none() || mine.contains(Permissions::BAN_MEMBERS);
    if lifts_a_ban && !may_unban {
        return Err(ContextRefusal::Unban);
    }
    Ok(())
}

/// Whether `committer` may make a commit that changes the context from `old` to
/// `new`, ADDS the leaves in `added` and REMOVES a leaf of each account in
/// `removed`. This is the whole rule every member applies to every foreign commit
/// (and the engine to its own, so an honest client never makes a commit its peers
/// refuse). On top of [`authorize_context_change`]:
///
/// - **Adds.** A new device of an account that already has a leaf is always
///   allowed. Every NEW account must be covered: by an approval the same commit
///   consumes, by the ONE invite use the same commit counts, or by the
///   committer's `ADMIT_MEMBERS` permission. So an invite is enforced by every
///   member, not only by the admitter.
/// - **No unmatched bookkeeping.** An invite use counts only in a commit that adds
///   a new account, and an approval disappears only when its account is added or
///   the committer holds `ADMIT_MEMBERS` (taking the approval back).
/// - **Removes.** A leaf of the committer's own account, or of an account the
///   committer outranks while holding `KICK_MEMBERS`
///   ([`RoleTable::may_remove`](harmony_core_types::RoleTable::may_remove)); the
///   owner's leaves only by the owner's own devices. A leaf of an account that is
///   BANNED in the new context may be removed by anyone: the ban itself was
///   authorized (by this commit, under the rule above, or by an earlier one).
/// - **Bans.** No commit adds a leaf of an account banned in the old or the new
///   context, not even a new device of it.
///
/// - **Direct conversations** ([`SpaceContext::direct`]): the context never
///   changes, and a commit may add or remove only leaves of the two accounts. No
///   role, invite or approval applies: either party may add its own new device or
///   the other's (an accepted request), and remove any leaf (a revoked device,
///   or the other party leaving the conversation).
///
/// Like the context rule it is deterministic: only the agreed group state and the
/// commit itself, no clock and no local knowledge (so a revoked or departed
/// device of ANOTHER account is removed by someone with `KICK_MEMBERS`, not by
/// whoever happens to know about it).
pub fn authorize_commit(
    old: &SpaceContext,
    new: &SpaceContext,
    committer: &IdentityId,
    added: &[harmony_crypto::AddedLeaf],
    removed: &[IdentityId],
    seated: &[IdentityId],
) -> Result<(), ContextRefusal> {
    use harmony_core_types::Permissions;
    // An account whose LAST leaf this commit removes (kicked, left, banned) loses
    // its roles in the same commit, so rejoining never brings them back (logic
    // review L3). Dropping them needs no permission of its own: the removal
    // itself was authorized below. So the change is judged from the context
    // with those roles already gone, and a commit that keeps any is refused.
    let stripped = without_roles_of_gone(old, removed, seated)?;
    if new != &stripped {
        authorize_context_change(&stripped, new, committer)?;
    }
    if let Ok(table) = super::roles::decode_roles(&new.roles) {
        let gone = gone_accounts(removed, seated);
        if old.direct.is_none()
            && old.deleted.is_none()
            && table.members.iter().any(|m| gone.contains(&&m.account))
        {
            return Err(ContextRefusal::RolesKept);
        }
    }
    if let Some(parties) = &old.direct {
        let outsider = |account: &IdentityId| !parties.includes(account);
        if outsider(committer)
            || added.iter().any(|leaf| outsider(&leaf.account))
            || removed.iter().any(outsider)
        {
            return Err(ContextRefusal::Direct);
        }
        return Ok(());
    }
    // A deleted space admits nobody, whatever the commit claims.
    if (old.deleted.is_some() || new.deleted.is_some()) && !added.is_empty() {
        return Err(ContextRefusal::Deleted);
    }
    // Nor does any space admit a banned account, by any path.
    if added
        .iter()
        .any(|leaf| old.is_banned(&leaf.account) || new.is_banned(&leaf.account))
    {
        return Err(ContextRefusal::BannedAdd);
    }
    let table = super::roles::decode_roles(&old.roles)
        .unwrap_or_else(|_| harmony_core_types::RoleTable::sealed());
    let admits = table
        .permissions_of(committer)
        .contains(Permissions::ADMIT_MEMBERS);

    let mut newcomers: Vec<&IdentityId> = added
        .iter()
        .filter(|leaf| !leaf.already_member)
        .map(|leaf| &leaf.account)
        .collect();
    newcomers.sort();
    newcomers.dedup();
    // At most one invite gains a use per commit (the context rule above).
    let used_invite = old.invites.iter().find(|before| {
        new.invites
            .iter()
            .any(|invite| before.key == invite.key && before.uses != invite.uses)
    });
    let invite_used = used_invite.is_some();
    // A use of an approval-mode invite admits nobody by itself: its newcomer must
    // also consume an approval (as the honest admitter's commit does), or a
    // modified client could skip the approval step.
    let covered_by_invite = used_invite.is_some_and(|invite| !invite.approval);
    let consumed =
        |account: &IdentityId| old.approved.contains(account) && !new.approved.contains(account);
    let uncovered = newcomers.iter().filter(|a| !consumed(a)).count();
    if !admits && uncovered > usize::from(covered_by_invite) {
        return Err(ContextRefusal::Admission);
    }
    if invite_used && newcomers.is_empty() {
        return Err(ContextRefusal::Unmatched);
    }
    let dropped_unadmitted = old.approved.iter().any(|account| {
        !new.approved.contains(account) && !added.iter().any(|leaf| &leaf.account == account)
    });
    if dropped_unadmitted && !admits {
        return Err(ContextRefusal::Unmatched);
    }
    if removed
        .iter()
        .any(|target| !table.may_remove(committer, target) && !new.is_banned(target))
    {
        return Err(ContextRefusal::Removal);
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
/// run [`authorize_commit`]. Removing the context, or a new context this build
/// cannot read, is refused; an unreadable OLD context counts as empty. A commit
/// that changes neither the context nor the membership (a key update) passes.
pub(super) fn context_guard(change: &harmony_crypto::CommitChange<'_>) -> Result<(), String> {
    if change.new_context == change.old_context
        && change.added.is_empty()
        && change.removed.is_empty()
    {
        return Ok(());
    }
    let new = match change.new_context {
        Some(bytes) => decode_space_context(bytes).map_err(|e| e.to_string())?,
        None => return Err("a commit may not remove the space context".into()),
    };
    let old = change
        .old_context
        .and_then(|bytes| decode_space_context(bytes).ok())
        .unwrap_or_default();
    authorize_commit(
        &old,
        &new,
        change.committer,
        change.added,
        change.removed,
        change.seated,
    )
    .and_then(|()| authorize_owner(&old, &new, change.seated))
    .map_err(|e| e.to_string())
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
    /// Whether we may rewrite `space`'s context: it exists and this build reads
    /// all of it ([`context_fully_read`]); otherwise
    /// [`EngineError::ContextNeedsUpdate`] (or [`EngineError::NoSpaceContext`]).
    pub fn check_context_editable(&self, space: &SpaceId) -> Result<(), EngineError> {
        let bytes = match self.spaces.get(space) {
            Some(SpaceEntry::Active(active)) => active.group.space_context(),
            _ => return Err(EngineError::NotJoined(space.clone())),
        };
        match bytes {
            None => Err(EngineError::NoSpaceContext(space.clone())),
            Some(bytes) if decode_space_context(bytes).is_err() => {
                Err(EngineError::NoSpaceContext(space.clone()))
            }
            Some(bytes) if !context_fully_read(bytes) => {
                Err(EngineError::ContextNeedsUpdate(space.clone()))
            }
            Some(_) => Ok(()),
        }
    }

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
        self.check_context_editable(space)?;
        let current = self
            .space_context(space)
            .ok_or_else(|| EngineError::NoSpaceContext(space.clone()))?;
        let next = apply_context_edit(&current, edit, now_ms)?;
        // Every banned account that still has a leaf leaves in the same commit
        // (normally just the one this edit bans).
        let evicted = self.banned_with_leaves(space, &next);
        let seated = self.seated_after(space, &evicted);
        // Those accounts lose their roles in the same commit (L3).
        let next = without_roles_of_gone(&next, &evicted, &seated)
            .map_err(|e| EngineError::InvalidSpaceContext(e.to_string()))?;
        // The rule our peers apply to this commit.
        authorize_commit(&current, &next, &self.me, &[], &evicted, &seated)
            .and_then(|()| authorize_owner(&current, &next, &self.staying_members(space, &evicted)))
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
            let commit =
                active
                    .group
                    .update_space_context_removing(&self.signer, &encoded, &evicted)?;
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

    /// The accounts banned in `context` that still have a leaf in `space`'s group.
    fn banned_with_leaves(&self, space: &SpaceId, context: &SpaceContext) -> Vec<IdentityId> {
        let Some(SpaceEntry::Active(active)) = self.spaces.get(space) else {
            return Vec::new();
        };
        let members = active.group.members();
        context
            .banned
            .iter()
            .map(|ban| ban.account.clone())
            .filter(|account| members.contains(account))
            .collect()
    }

    /// BAN `account` from `space`: one commit that adds it to the context's ban
    /// list and removes every one of its devices. Needs
    /// [`Permissions::BAN_MEMBERS`](harmony_core_types::Permissions::BAN_MEMBERS) and
    /// a strictly higher rank, which every member checks before applying it. While
    /// the ban stands no invite, approval or Admit members lets the account (or
    /// any new device of it) back in. Pending until it finalizes, like any commit.
    pub fn ban_member(
        &mut self,
        space: &SpaceId,
        account: &IdentityId,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        if !self.role_table(space).may_ban(&self.me, account) {
            return Err(EngineError::NotPermitted {
                needed: harmony_core_types::Permissions::BAN_MEMBERS,
            });
        }
        let edit = ContextEdit::Ban(harmony_core_types::BanEntry {
            account: account.clone(),
            by: self.me.clone(),
            at_ms: now_ms,
        });
        self.edit_space_context(space, &edit, now_ms)
    }

    /// Lift the ban on `account` in `space` (needs Ban members). It can then
    /// join again with a new invite.
    pub fn unban_member(
        &mut self,
        space: &SpaceId,
        account: &IdentityId,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        self.edit_space_context(space, &ContextEdit::Unban(account.clone()), now_ms)
    }

    /// DELETE `space` for every member (DEFERRED.md #119): stage the commit that
    /// marks its context deleted. Only the owner may (every member checks it), and
    /// it is final. Like any context edit it is pending until it finalizes; once it
    /// does (here or on any member, whenever they catch up) the space's history
    /// is erased, nothing more is sent or stored, nobody is admitted, and
    /// [`EngineEvent::SpaceDeleted`] fires. The host keeps the space joined but
    /// hidden for a while, so it keeps relaying the deletion, then forgets it.
    pub fn delete_space(
        &mut self,
        space: &SpaceId,
        now_ms: u64,
    ) -> Result<EngineStep, EngineError> {
        let edit = self.deletion_edit(space, now_ms)?;
        self.edit_space_context(space, &edit, now_ms)
    }

    /// Whether `space` was deleted, and by whom / when.
    pub fn space_deletion(&self, space: &SpaceId) -> Option<&harmony_core_types::SpaceDeletion> {
        self.deleted.get(space)
    }

    /// Every deleted space we are still joined to (hidden, relaying the
    /// deletion), with its deletion record.
    pub fn deleted_spaces(&self) -> Vec<(SpaceId, harmony_core_types::SpaceDeletion)> {
        self.deleted
            .iter()
            .map(|(space, deletion)| (space.clone(), deletion.clone()))
            .collect()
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
        // A deleted space admits nobody, not even a new device of a member.
        if self.deleted.contains_key(space) {
            return Ok(check(Admission::Refused(
                harmony_core_types::InviteRefusal::SpaceDeleted,
            )));
        }
        // A banned account is let in by nothing, not even as a new device.
        if self
            .space_context(space)
            .is_some_and(|context| context.is_banned(&device.identity))
        {
            return Ok(check(Admission::Refused(
                harmony_core_types::InviteRefusal::Banned,
            )));
        }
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

    /// Whether WE may make `edit` to `context` (the space's current one): the edit
    /// applies cleanly and our roles allow the change. What
    /// [`Self::edit_space_context`] checks, without staging anything, so a shell
    /// can refuse an edit before queueing it.
    pub fn check_context_edit(
        &self,
        context: &SpaceContext,
        edit: &ContextEdit,
        now_ms: u64,
    ) -> Result<(), EngineError> {
        let next = apply_context_edit(context, edit, now_ms)?;
        authorize_commit(context, &next, &self.me, &[], &[], &[])
            .map_err(|e| EngineError::InvalidSpaceContext(e.to_string()))
    }

    /// The encoded context a commit removing the devices in `devices` (by key or,
    /// via [`Self::removal_context`], by account) must install, if it changes:
    /// every account that loses its LAST leaf loses its roles too (L3). `None`
    /// when nothing changes.
    pub(super) fn removal_context_for_devices(
        &self,
        space: &SpaceId,
        devices: &[SignatureKey],
    ) -> Result<Option<Vec<u8>>, EngineError> {
        let roster = match self.spaces.get(space) {
            Some(SpaceEntry::Active(a)) => a.group.devices(),
            _ => return Err(EngineError::NotJoined(space.clone())),
        };
        let (out, stay): (Vec<_>, Vec<_>) = roster
            .into_iter()
            .partition(|(_, d)| devices.contains(&d.device_key));
        let removed: Vec<IdentityId> = out.into_iter().map(|(_, d)| d.identity).collect();
        let seated: Vec<IdentityId> = stay.into_iter().map(|(_, d)| d.identity).collect();
        let Some(current) = self.space_context(space) else {
            return Ok(None);
        };
        let next = without_roles_of_gone(&current, &removed, &seated)
            .map_err(|e| EngineError::InvalidSpaceContext(e.to_string()))?;
        if next == current {
            return Ok(None);
        }
        self.check_context_editable(space)?;
        Ok(Some(encode_space_context(&next)?))
    }

    /// [`Self::removal_context_for_devices`] for every device of `accounts`.
    pub(super) fn removal_context(
        &self,
        space: &SpaceId,
        accounts: &[IdentityId],
    ) -> Result<Option<Vec<u8>>, EngineError> {
        let keys: Vec<SignatureKey> = match self.spaces.get(space) {
            Some(SpaceEntry::Active(a)) => a
                .group
                .devices()
                .into_iter()
                .filter(|(_, d)| accounts.contains(&d.identity))
                .map(|(_, d)| d.device_key)
                .collect(),
            _ => return Err(EngineError::NotJoined(space.clone())),
        };
        self.removal_context_for_devices(space, &keys)
    }

    /// The accounts of `space` that hold a leaf once every leaf of `removed` is
    /// gone: the agreed roster our peers check a commit against.
    pub(super) fn seated_after(&self, space: &SpaceId, removed: &[IdentityId]) -> Vec<IdentityId> {
        match self.spaces.get(space) {
            Some(SpaceEntry::Active(a)) => a
                .group
                .members()
                .into_iter()
                .filter(|account| !removed.contains(account))
                .collect(),
            _ => Vec::new(),
        }
    }

    /// The accounts of `space` that keep a leaf: every account with a device that
    /// is not departing (a `Leave` we saw), less `evicted`. Our own view, so we
    /// never hand ownership to someone we know is on the way out, even though our
    /// peers can only check the agreed roster ([`authorize_owner`]).
    fn staying_members(&self, space: &SpaceId, evicted: &[IdentityId]) -> Vec<IdentityId> {
        let departing = self.departing_devices(space);
        match self.spaces.get(space) {
            Some(SpaceEntry::Active(a)) => a
                .group
                .devices()
                .into_iter()
                .filter(|(_, d)| !departing.contains(&d.device_key))
                .map(|(_, d)| d.identity)
                .filter(|account| !evicted.contains(account))
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect(),
            _ => Vec::new(),
        }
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
                let newly_deleted = match &context.deleted {
                    Some(deletion) if !self.deleted.contains_key(space) => Some(deletion.clone()),
                    _ => None,
                };
                let notice = newly_deleted
                    .as_ref()
                    .and_then(|_| context.deletion_notice.clone());
                step.events.push(EngineEvent::SpaceContextChanged {
                    space: space.clone(),
                    context: Box::new(context),
                });
                self.context_seen.insert(space.clone(), bytes);
                if let Some(deletion) = newly_deleted {
                    self.deleted.insert(space.clone(), deletion.clone());
                    // Keep the owner's notice for members who come back after
                    // everyone forgot the space (logic review L10).
                    if let Some(notice) = &notice {
                        if let Err(e) = self.keep_tombstone(space, notice) {
                            step.events.push(EngineEvent::Warning(format!(
                                "could not keep the tombstone of a deleted space: {e}"
                            )));
                        }
                    }
                    step.events.push(EngineEvent::SpaceDeleted {
                        space: space.clone(),
                        deletion,
                    });
                }
            }
            Err(e) => step.events.push(EngineEvent::Warning(format!(
                "unreadable space context: {e}"
            ))),
        }
    }
}
