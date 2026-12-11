//! A space's CONTEXT: the state every member must agree on exactly, carried in the
//! space's MLS group context (one application extension, `crypto`), so it changes
//! only by commit, every member holds the same value per epoch, and a joiner
//! receives it inside its Welcome.
//!
//! It holds the space's metadata (name, description, icon, tags), its INVITE KEYS
//! (each a public key whose 32-byte secret seed travels in an invite link), the
//! accounts a member APPROVED to join, and an opaque slot reserved for roles.
//!
//! These are plain types and pure rules. The wire encoding lives in the engine and
//! the signature checks in `harmony-account`.

use crate::{FileRef, IdentityId};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Most characters in a space description.
pub const MAX_SPACE_DESCRIPTION_CHARS: usize = 300;
/// Most tags on a space.
pub const MAX_SPACE_TAGS: usize = 5;
/// Most characters in one tag.
pub const MAX_SPACE_TAG_CHARS: usize = 24;
/// Most live invites a space holds at once.
pub const MAX_INVITES: usize = 64;
/// Most characters in an invite's label.
pub const MAX_INVITE_LABEL_CHARS: usize = 40;
/// Most accounts approved to join and not yet admitted.
pub const MAX_APPROVED: usize = 64;
/// Most bytes in the opaque roles slot.
pub const MAX_ROLES_BYTES: usize = 16 * 1024;
/// Most characters in the note a joiner sends with a request to join.
pub const MAX_JOIN_NOTE_CHARS: usize = 200;
/// Most characters in the name a joiner gives with a request to join.
pub const MAX_JOIN_NAME_CHARS: usize = 64;
/// How long past its expiry an invite stays in the context before an edit
/// prunes it (see [`SpaceContext::pruned`]).
pub const INVITE_PRUNE_GRACE_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// An invite's public key (Ed25519). The matching 32-byte seed is the secret an
/// invite link carries; a joiner proves it holds the seed by signing its
/// KeyPackage (`harmony_account::invite`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct InviteKey(pub [u8; 32]);

impl std::fmt::Debug for InviteKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "InviteKey({})", crate::hex_short(&self.0))
    }
}

/// Everything about a space that members must agree on exactly.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceContext {
    pub meta: SpaceMeta,
    /// Live invites, oldest first. Revoking one removes it.
    pub invites: Vec<InviteEntry>,
    /// Accounts a member approved to join, not yet admitted. An approved account
    /// is admitted on its next request, whatever invite it used; admitting it
    /// removes it from this list.
    pub approved: Vec<IdentityId>,
    /// Reserved for roles (a later change defines its encoding). Empty today, and
    /// kept unchanged by every edit this crate makes.
    pub roles: Vec<u8>,
    /// The space's depot (an always-on store-and-forward folder, shown as
    /// "Relay"), if it has one. Changing it needs Manage space.
    pub depot: Option<crate::DepotConfig>,
    /// Set once the owner DELETED the space (DEFERRED.md #119). Final: a deleted
    /// context accepts no further change and admits nobody, and every member
    /// erases the space's history once it applies the deleting commit.
    pub deleted: Option<SpaceDeletion>,
}

/// Who deleted a space, and when (by their clock; shown, and used to bound how
/// long members keep relaying the deletion to members who were offline).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceDeletion {
    /// The account that deleted it (must be the committer, and the owner).
    pub by: IdentityId,
    /// Wall-clock ms on the deleter's device.
    pub at_ms: u64,
}

/// A space's descriptive metadata.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceMeta {
    /// The space's name (validated by [`crate::SpaceId::validate_name`]).
    pub name: String,
    pub description: String,
    /// The space's icon, a blob served by members.
    pub icon: Option<FileRef>,
    /// Lowercase topic tags.
    pub tags: Vec<String>,
    /// Members may show this space to people they share another space with.
    pub discoverable: bool,
    /// A DNS domain this space claims (normalized, see
    /// [`crate::normalize_domain`]). Shown only once the domain's
    /// `_harmony.<domain>` TXT records list this space ([`crate::DomainRecords`]).
    pub domain: Option<String>,
}

/// One invite.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteEntry {
    pub key: InviteKey,
    /// The account that created it.
    pub creator: IdentityId,
    /// Wall-clock ms at creation (as the creator's clock said).
    pub created_ms: u64,
    /// Wall-clock ms after which it no longer admits anyone. `None` = never.
    pub expires_ms: Option<u64>,
    /// The most accounts it admits. `None` = no limit.
    pub max_uses: Option<u32>,
    /// Accounts it has admitted so far (incremented by the add commit itself).
    pub uses: u32,
    /// A member must approve each account that uses it.
    pub approval: bool,
    /// A short note for the space's members ("for the conference").
    pub label: String,
}

/// Why an invite does not admit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Error)]
pub enum InviteRefusal {
    #[error("this invite does not exist or was revoked")]
    Unknown,
    #[error("this invite has expired")]
    Expired,
    #[error("this invite has been used up")]
    UsedUp,
    #[error("the invite proof does not verify")]
    BadProof,
    #[error("this space was deleted")]
    SpaceDeleted,
}

/// What a space does with a request to join.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    /// Admit now; the add commit records a use of `invite`, if any.
    Admit { invite: Option<InviteKey> },
    /// A member must approve this account first.
    NeedsApproval { invite: InviteKey },
    /// Refused.
    Refused(InviteRefusal),
}

/// Why a [`SpaceContext`] is invalid.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum SpaceContextError {
    #[error("invalid space name: {0}")]
    Name(String),
    #[error("the description is longer than {MAX_SPACE_DESCRIPTION_CHARS} characters")]
    Description,
    #[error("at most {MAX_SPACE_TAGS} tags of 1 to {MAX_SPACE_TAG_CHARS} lowercase letters, digits or dashes")]
    Tags,
    #[error("at most {MAX_INVITES} invites")]
    TooManyInvites,
    #[error("an invite label is longer than {MAX_INVITE_LABEL_CHARS} characters")]
    InviteLabel,
    #[error("two invites share a key")]
    DuplicateInvite,
    #[error("an invite's use limit is zero")]
    ZeroUses,
    #[error("at most {MAX_APPROVED} approved accounts")]
    TooManyApproved,
    #[error("the roles slot is larger than {MAX_ROLES_BYTES} bytes")]
    Roles,
    #[error("text contains a control character")]
    ControlChar,
    #[error("a roles edit is applied by the engine, not here")]
    RolesEdit,
    #[error("not a valid domain name")]
    Domain,
    #[error(transparent)]
    Depot(#[from] crate::DepotConfigError),
    #[error("this space was deleted and can no longer change")]
    Deleted,
}

fn has_control(s: &str) -> bool {
    s.chars().any(char::is_control)
}

/// Whether `tag` is a valid tag: 1 to [`MAX_SPACE_TAG_CHARS`] of `a-z`, `0-9`, `-`.
pub fn valid_space_tag(tag: &str) -> bool {
    let n = tag.chars().count();
    (1..=MAX_SPACE_TAG_CHARS).contains(&n)
        && tag
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

impl SpaceMeta {
    /// Check every field against its limit.
    pub fn validate(&self) -> Result<(), SpaceContextError> {
        match crate::SpaceId::validate_name(&self.name) {
            Ok(trimmed) if trimmed == self.name => {}
            Ok(_) => return Err(SpaceContextError::Name("surrounding spaces".into())),
            Err(e) => return Err(SpaceContextError::Name(e)),
        }
        if self.description.chars().count() > MAX_SPACE_DESCRIPTION_CHARS {
            return Err(SpaceContextError::Description);
        }
        if self
            .description
            .chars()
            .any(|c| c.is_control() && c != '\n')
            || has_control(&self.name)
        {
            return Err(SpaceContextError::ControlChar);
        }
        if self.tags.len() > MAX_SPACE_TAGS || !self.tags.iter().all(|t| valid_space_tag(t)) {
            return Err(SpaceContextError::Tags);
        }
        if let Some(domain) = &self.domain {
            if crate::normalize_domain(domain).as_ref() != Some(domain) {
                return Err(SpaceContextError::Domain);
            }
        }
        Ok(())
    }
}

impl InviteEntry {
    /// Whether this invite still admits at `now_ms`.
    pub fn check(&self, now_ms: u64) -> Result<(), InviteRefusal> {
        if self.expires_ms.is_some_and(|t| now_ms >= t) {
            return Err(InviteRefusal::Expired);
        }
        if self.max_uses.is_some_and(|m| self.uses >= m) {
            return Err(InviteRefusal::UsedUp);
        }
        Ok(())
    }
}

impl SpaceContext {
    /// A new space's context: just its name.
    pub fn new(name: String) -> Self {
        Self {
            meta: SpaceMeta {
                name,
                ..SpaceMeta::default()
            },
            ..Self::default()
        }
    }

    /// Check every limit. A context that fails is never committed by this build.
    pub fn validate(&self) -> Result<(), SpaceContextError> {
        self.meta.validate()?;
        if self.invites.len() > MAX_INVITES {
            return Err(SpaceContextError::TooManyInvites);
        }
        let mut keys = std::collections::BTreeSet::new();
        for invite in &self.invites {
            if invite.label.chars().count() > MAX_INVITE_LABEL_CHARS {
                return Err(SpaceContextError::InviteLabel);
            }
            if has_control(&invite.label) {
                return Err(SpaceContextError::ControlChar);
            }
            if invite.max_uses == Some(0) {
                return Err(SpaceContextError::ZeroUses);
            }
            if !keys.insert(invite.key) {
                return Err(SpaceContextError::DuplicateInvite);
            }
        }
        if self.approved.len() > MAX_APPROVED {
            return Err(SpaceContextError::TooManyApproved);
        }
        if self.roles.len() > MAX_ROLES_BYTES {
            return Err(SpaceContextError::Roles);
        }
        if let Some(depot) = &self.depot {
            depot.validate()?;
        }
        Ok(())
    }

    /// The live invite with `key`.
    pub fn invite(&self, key: &InviteKey) -> Option<&InviteEntry> {
        self.invites.iter().find(|i| &i.key == key)
    }

    /// Whether `account` was approved to join.
    pub fn is_approved(&self, account: &IdentityId) -> bool {
        self.approved.contains(account)
    }

    /// What to do with a request to join from `account` that proved it holds the
    /// seed of `invite` (`None`: no invite). Signature checks happen BEFORE this.
    pub fn admission(
        &self,
        account: &IdentityId,
        invite: Option<&InviteKey>,
        now_ms: u64,
    ) -> Admission {
        if self.deleted.is_some() {
            return Admission::Refused(InviteRefusal::SpaceDeleted);
        }
        if self.is_approved(account) {
            return Admission::Admit {
                invite: invite.copied().filter(|k| self.invite(k).is_some()),
            };
        }
        let Some(key) = invite else {
            return Admission::Refused(InviteRefusal::Unknown);
        };
        let Some(entry) = self.invite(key) else {
            return Admission::Refused(InviteRefusal::Unknown);
        };
        if let Err(refusal) = entry.check(now_ms) {
            return Admission::Refused(refusal);
        }
        if entry.approval {
            Admission::NeedsApproval { invite: *key }
        } else {
            Admission::Admit { invite: Some(*key) }
        }
    }

    /// The context after admitting `account` through `invite`: the invite counts
    /// one more use, and the account leaves the approved list.
    pub fn admitted(&self, account: &IdentityId, invite: Option<&InviteKey>) -> Self {
        let mut next = self.clone();
        if let Some(key) = invite {
            if let Some(entry) = next.invites.iter_mut().find(|i| &i.key == key) {
                entry.uses = entry.uses.saturating_add(1);
            }
        }
        next.approved.retain(|a| a != account);
        next
    }

    /// The context with used-up invites, and invites expired for more than
    /// [`INVITE_PRUNE_GRACE_MS`], dropped (housekeeping folded into the next
    /// change). The grace is there because `now_ms` is the EDITING member's
    /// clock: a member whose clock runs ahead by less than the grace cannot
    /// delete invites that are still valid for everyone else.
    pub fn pruned(&self, now_ms: u64) -> Self {
        let mut next = self.clone();
        next.invites.retain(|i| {
            let used_up = i.max_uses.is_some_and(|m| i.uses >= m);
            let long_expired = i
                .expires_ms
                .is_some_and(|t| now_ms >= t.saturating_add(INVITE_PRUNE_GRACE_MS));
            !used_up && !long_expired
        });
        next
    }
}

/// What someone holding an invite sees before joining (DEFERRED.md #117): the
/// space's metadata and how many accounts it has, as one member reported it.
/// Served only to a requester that proves it holds a live invite.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceCard {
    pub meta: SpaceMeta,
    /// Accounts in the space when the card was served.
    pub members: u32,
}

/// One change to a space's context, as a member asks for it. Applied to the
/// context AS IT IS when the commit is staged ([`SpaceContext::apply`]), so an edit
/// re-originated after its commit lost an epoch does not undo the winner's change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContextEdit {
    /// Replace the metadata.
    SetMeta(SpaceMeta),
    /// Add an invite (its `uses` must be 0).
    CreateInvite(InviteEntry),
    /// Remove an invite.
    RevokeInvite(InviteKey),
    /// Let `account` in on its next request.
    Approve(IdentityId),
    /// Take back an approval not used yet.
    Unapprove(IdentityId),
    /// Change the space's roles. The roles slot is opaque here, so
    /// [`SpaceContext::apply`] refuses this edit: the engine, which owns the slot's
    /// encoding, applies it.
    Roles(crate::RolesEdit),
    /// Set or clear the space's depot ([`SpaceContext::depot`]).
    SetDepot(Option<crate::DepotConfig>),
    /// Delete the space for everyone. Only the owner may, naming themselves in
    /// `by`; it is final ([`SpaceContext::deleted`]).
    Delete(SpaceDeletion),
}

impl SpaceContext {
    /// The context after `edit`, with expired and used-up invites dropped. Fails if
    /// the result breaks a limit.
    pub fn apply(&self, edit: &ContextEdit, now_ms: u64) -> Result<Self, SpaceContextError> {
        if self.deleted.is_some() {
            return Err(SpaceContextError::Deleted);
        }
        let mut next = self.pruned(now_ms);
        match edit {
            ContextEdit::SetMeta(meta) => next.meta = meta.clone(),
            ContextEdit::CreateInvite(invite) => {
                let mut invite = invite.clone();
                invite.uses = 0;
                next.invites.push(invite);
            }
            ContextEdit::RevokeInvite(key) => next.invites.retain(|i| &i.key != key),
            ContextEdit::Approve(account) => {
                if !next.approved.contains(account) {
                    next.approved.push(account.clone());
                }
            }
            ContextEdit::Unapprove(account) => next.approved.retain(|a| a != account),
            ContextEdit::Roles(_) => return Err(SpaceContextError::RolesEdit),
            ContextEdit::SetDepot(depot) => next.depot = depot.clone(),
            ContextEdit::Delete(deletion) => next.deleted = Some(deletion.clone()),
        }
        next.validate()?;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invite(tag: u8, expires_ms: Option<u64>, max_uses: Option<u32>, uses: u32) -> InviteEntry {
        InviteEntry {
            key: InviteKey([tag; 32]),
            creator: IdentityId([0; 32]),
            created_ms: 0,
            expires_ms,
            max_uses,
            uses,
            approval: false,
            label: String::new(),
        }
    }

    #[test]
    fn a_deleted_context_refuses_every_edit_and_admits_nobody() {
        let mut context = SpaceContext::new("club".into());
        context.invites = vec![invite(1, None, None, 0)];
        let deletion = SpaceDeletion {
            by: IdentityId([7; 32]),
            at_ms: 5,
        };
        let deleted = context
            .apply(&ContextEdit::Delete(deletion.clone()), 10)
            .expect("delete applies");
        assert_eq!(deleted.deleted, Some(deletion.clone()));
        assert_eq!(
            deleted.apply(&ContextEdit::Approve(IdentityId([1; 32])), 10),
            Err(SpaceContextError::Deleted)
        );
        assert_eq!(
            deleted.apply(&ContextEdit::Delete(deletion), 10),
            Err(SpaceContextError::Deleted)
        );
        // The invite that admitted before admits nobody now.
        let key = InviteKey([1; 32]);
        assert_eq!(
            context.admission(&IdentityId([2; 32]), Some(&key), 10),
            Admission::Admit { invite: Some(key) }
        );
        assert_eq!(
            deleted.admission(&IdentityId([2; 32]), Some(&key), 10),
            Admission::Refused(InviteRefusal::SpaceDeleted)
        );
    }

    #[test]
    fn pruning_drops_used_up_invites_and_expired_ones_only_after_the_grace() {
        let mut context = SpaceContext::new("club".into());
        context.invites = vec![
            invite(1, Some(1_000), None, 0),
            invite(2, None, Some(2), 2),
            invite(3, None, None, 5),
        ];
        // Expired, but within the grace: a fast clock on the editor cannot drop it.
        let kept: Vec<u8> = context
            .pruned(1_000 + INVITE_PRUNE_GRACE_MS - 1)
            .invites
            .iter()
            .map(|i| i.key.0[0])
            .collect();
        assert_eq!(kept, vec![1, 3]);
        let kept: Vec<u8> = context
            .pruned(1_000 + INVITE_PRUNE_GRACE_MS)
            .invites
            .iter()
            .map(|i| i.key.0[0])
            .collect();
        assert_eq!(kept, vec![3]);
    }
}
