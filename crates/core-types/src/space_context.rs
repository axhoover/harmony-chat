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
/// Most bytes in a space's icon image (the same cap as a profile picture: the
/// runner re-encodes every icon to a small square PNG, so a real one is far
/// smaller). Checked on every context, so a commit carrying a larger icon is
/// refused by every member.
pub const MAX_SPACE_ICON_BYTES: u64 = crate::MAX_AVATAR_BYTES as u64;
/// The image types a space icon may have: still images every webview draws.
/// (The runner only ever makes PNG; the others are accepted so a later build can
/// choose a smaller encoding without a protocol change.)
pub const SPACE_ICON_MIMES: [&str; 3] = ["image/png", "image/webp", "image/jpeg"];
/// Most live invites a space holds at once.
pub const MAX_INVITES: usize = 64;
/// Most characters in an invite's label.
pub const MAX_INVITE_LABEL_CHARS: usize = 40;
/// Most accounts approved to join and not yet admitted.
pub const MAX_APPROVED: usize = 64;
/// Most accounts a space can ban (each entry costs ~72 bytes in every commit
/// and Welcome, which carry the whole context).
pub const MAX_BANS: usize = 256;
/// Most bytes in the opaque roles slot.
pub const MAX_ROLES_BYTES: usize = 16 * 1024;
/// The largest encoded owner-signed deletion notice ([`SpaceContext::deletion_notice`]):
/// a device credential (≤ 80 KiB), a signature and a few fields.
pub const MAX_DELETION_NOTICE_BYTES: usize = 88 * 1024;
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
    /// Accounts BANNED from the space, oldest first. A banned account is admitted
    /// by nobody (no invite, approval or Admit members lets it in), none of its
    /// devices may be added, and the commit that bans it also removes its leaves.
    /// Unbanning takes it off the list; it then needs a new invite like anyone.
    pub banned: Vec<BanEntry>,
    /// Set once the owner DELETED the space (DEFERRED.md #119). Final: a deleted
    /// context accepts no further change and admits nobody, and every member
    /// erases the space's history once it applies the deleting commit.
    pub deleted: Option<SpaceDeletion>,
    /// Set when this group is a DIRECT CONVERSATION, not a space
    /// (docs/direct-messages.md): the one or two accounts whose devices may hold a
    /// leaf. Fixed at creation; a direct context never changes, admits nobody by
    /// invite, and holds no roles, invites, approvals, bans or relay.
    pub direct: Option<DirectParties>,
    /// Set when this space is a PRIVATE CHANNEL of another space (the PARENT):
    /// fixed at creation and never changed. Members of a private channel follow
    /// the parent's membership (logic review L9): a member banned or removed
    /// from the parent, or who left it, leaves the private channel too. Only this
    /// agreed field ties the two, never a folded link (a history bundle can feed
    /// links). New context information goes in a new field at the END of this
    /// struct (see `context_fully_read` in the engine).
    pub parent: Option<crate::SpaceId>,
    /// The owner's SIGNED deletion notice (`harmony_account::DeletionNotice`,
    /// encoded; logic review L10), set by the deleting commit together with
    /// [`Self::deleted`]. Members keep it after they forget the space and hand
    /// it to a member who was away too long to get the commit. Opaque here: the
    /// engine checks that the owner signed it.
    pub deletion_notice: Option<Vec<u8>>,
}

/// The accounts of a direct conversation: two people, or one account talking
/// to itself (notes to self). Kept sorted and distinct so every member encodes
/// the same bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectParties {
    pub accounts: Vec<IdentityId>,
}

impl DirectParties {
    /// The parties of a conversation between `a` and `b` (the same account twice
    /// is a note-to-self conversation).
    pub fn new(a: &IdentityId, b: &IdentityId) -> Self {
        let mut accounts = vec![a.clone(), b.clone()];
        accounts.sort();
        accounts.dedup();
        Self { accounts }
    }

    /// Whether `account` is a party.
    pub fn includes(&self, account: &IdentityId) -> bool {
        self.accounts.contains(account)
    }

    /// The other party as seen by `me` (`me` itself for notes to self), or
    /// `None` if `me` is not a party.
    pub fn peer_of(&self, me: &IdentityId) -> Option<IdentityId> {
        if !self.includes(me) {
            return None;
        }
        Some(
            self.accounts
                .iter()
                .find(|a| *a != me)
                .unwrap_or(me)
                .clone(),
        )
    }

    fn validate(&self) -> Result<(), SpaceContextError> {
        let sorted = self.accounts.windows(2).all(|w| w[0] < w[1]);
        if !(1..=2).contains(&self.accounts.len()) || !sorted {
            return Err(SpaceContextError::Direct);
        }
        Ok(())
    }
}

/// One banned account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BanEntry {
    /// The banned account.
    pub account: IdentityId,
    /// Who banned it (must be the committer of the banning commit).
    pub by: IdentityId,
    /// Wall-clock ms on the banner's device (shown only).
    pub at_ms: u64,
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
    /// The space's icon (its picture in the space list), a blob served by the
    /// members who hold it and fetched on demand; only this reference travels.
    /// Checked by [`validate_space_icon`].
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
    #[error("you are banned from this space")]
    Banned,
    #[error("a direct conversation takes no invites")]
    DirectConversation,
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
    #[error(
        "the space icon must be a PNG, WebP or JPEG image of at most {MAX_SPACE_ICON_BYTES} bytes"
    )]
    Icon,
    #[error("a roles edit is applied by the engine, not here")]
    RolesEdit,
    #[error("not a valid domain name")]
    Domain,
    #[error(transparent)]
    Depot(#[from] crate::DepotConfigError),
    #[error("this space was deleted and can no longer change")]
    Deleted,
    #[error("at most {MAX_BANS} banned accounts")]
    TooManyBans,
    #[error("an account is banned twice")]
    DuplicateBan,
    #[error("a banned account cannot be approved to join")]
    BannedApproved,
    #[error("a direct conversation names one or two accounts and holds nothing else")]
    Direct,
    #[error("a deletion notice must come with the deletion and be at most {MAX_DELETION_NOTICE_BYTES} bytes")]
    DeletionNotice,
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

/// Whether `icon` may be a space's icon: a valid [`FileRef`] naming a still
/// image ([`SPACE_ICON_MIMES`]) of 1 to [`MAX_SPACE_ICON_BYTES`] bytes.
pub fn validate_space_icon(icon: &FileRef) -> Result<(), SpaceContextError> {
    icon.validate().map_err(|_| SpaceContextError::Icon)?;
    if !SPACE_ICON_MIMES.contains(&icon.mime.as_str()) || icon.size > MAX_SPACE_ICON_BYTES {
        return Err(SpaceContextError::Icon);
    }
    Ok(())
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
        if let Some(icon) = &self.icon {
            validate_space_icon(icon)?;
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
        // A direct conversation has no name or other metadata (checked below).
        if self.direct.is_none() {
            self.meta.validate()?;
        }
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
        if self.banned.len() > MAX_BANS {
            return Err(SpaceContextError::TooManyBans);
        }
        let mut banned = std::collections::BTreeSet::new();
        for ban in &self.banned {
            if !banned.insert(&ban.account) {
                return Err(SpaceContextError::DuplicateBan);
            }
        }
        if self.approved.iter().any(|a| banned.contains(a)) {
            return Err(SpaceContextError::BannedApproved);
        }
        if let Some(depot) = &self.depot {
            depot.validate()?;
        }
        if let Some(notice) = &self.deletion_notice {
            if self.deleted.is_none() || notice.len() > MAX_DELETION_NOTICE_BYTES {
                return Err(SpaceContextError::DeletionNotice);
            }
        }
        if let Some(direct) = &self.direct {
            direct.validate()?;
            let bare = self.meta == SpaceMeta::default()
                && self.invites.is_empty()
                && self.approved.is_empty()
                && self.roles.is_empty()
                && self.depot.is_none()
                && self.banned.is_empty()
                && self.deleted.is_none();
            if !bare {
                return Err(SpaceContextError::Direct);
            }
        }
        Ok(())
    }

    /// The live invite with `key`.
    pub fn invite(&self, key: &InviteKey) -> Option<&InviteEntry> {
        self.invites.iter().find(|i| &i.key == key)
    }

    /// Whether `account` is banned.
    pub fn is_banned(&self, account: &IdentityId) -> bool {
        self.ban(account).is_some()
    }

    /// The ban on `account`, if any.
    pub fn ban(&self, account: &IdentityId) -> Option<&BanEntry> {
        self.banned.iter().find(|b| &b.account == account)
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
        if self.direct.is_some() {
            return Admission::Refused(InviteRefusal::DirectConversation);
        }
        if self.is_banned(account) {
            return Admission::Refused(InviteRefusal::Banned);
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
    /// Ban an account: nobody can admit it while the ban stands, and the banning
    /// commit removes its devices. Needs Ban members and a strictly higher rank
    /// than the account; `by` must be the committer. Takes back any approval.
    Ban(BanEntry),
    /// Lift the ban on an account (needs Ban members). It can then join again
    /// with a new invite.
    Unban(IdentityId),
    /// Delete the space for everyone. Only the owner may, naming themselves in
    /// `by`; it is final ([`SpaceContext::deleted`]). `notice` is the owner's
    /// signed deletion notice ([`SpaceContext::deletion_notice`]).
    Delete {
        deletion: SpaceDeletion,
        notice: Vec<u8>,
    },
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
            ContextEdit::Ban(ban) => {
                if !next.is_banned(&ban.account) {
                    next.banned.push(ban.clone());
                }
                next.approved.retain(|a| a != &ban.account);
            }
            ContextEdit::Unban(account) => next.banned.retain(|b| &b.account != account),
            ContextEdit::Delete { deletion, notice } => {
                next.deleted = Some(deletion.clone());
                next.deletion_notice = Some(notice.clone());
            }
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

    fn icon(mime: &str, size: u64) -> FileRef {
        FileRef {
            hash: [9; 32],
            size,
            name: "space-icon.png".into(),
            mime: mime.into(),
        }
    }

    #[test]
    fn a_space_icon_must_be_a_small_still_image() {
        let mut context = SpaceContext::new("club".into());
        for mime in SPACE_ICON_MIMES {
            context.meta.icon = Some(icon(mime, MAX_SPACE_ICON_BYTES));
            assert_eq!(context.validate(), Ok(()), "{mime}");
        }
        for bad in [
            icon("image/png", MAX_SPACE_ICON_BYTES + 1),
            icon("image/png", 0),
            icon("image/gif", 100),
            icon("image/svg+xml", 100),
            icon("video/mp4", 100),
            icon("", 100),
            FileRef {
                name: String::new(),
                ..icon("image/png", 100)
            },
        ] {
            context.meta.icon = Some(bad.clone());
            assert_eq!(context.validate(), Err(SpaceContextError::Icon), "{bad:?}");
        }
        context.meta.icon = None;
        assert_eq!(context.validate(), Ok(()));
    }

    #[test]
    fn setting_meta_with_an_oversize_icon_is_refused() {
        let context = SpaceContext::new("club".into());
        let meta = SpaceMeta {
            icon: Some(icon("image/png", MAX_SPACE_ICON_BYTES + 1)),
            ..context.meta.clone()
        };
        assert_eq!(
            context.apply(&ContextEdit::SetMeta(meta), 0),
            Err(SpaceContextError::Icon)
        );
        let meta = SpaceMeta {
            icon: Some(icon("image/png", 4096)),
            ..context.meta.clone()
        };
        let next = context
            .apply(&ContextEdit::SetMeta(meta), 0)
            .expect("valid icon");
        assert_eq!(next.meta.icon.map(|i| i.size), Some(4096));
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
            .apply(
                &ContextEdit::Delete {
                    deletion: deletion.clone(),
                    notice: vec![1, 2, 3],
                },
                10,
            )
            .expect("delete applies");
        assert_eq!(deleted.deleted, Some(deletion.clone()));
        assert_eq!(
            deleted.apply(&ContextEdit::Approve(IdentityId([1; 32])), 10),
            Err(SpaceContextError::Deleted)
        );
        assert_eq!(
            deleted.apply(
                &ContextEdit::Delete {
                    deletion,
                    notice: vec![1, 2, 3]
                },
                10
            ),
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
    fn a_banned_account_is_admitted_by_nothing_and_loses_its_approval() {
        let mut context = SpaceContext::new("club".into());
        context.invites = vec![invite(1, None, None, 0)];
        let key = InviteKey([1; 32]);
        let mallory = IdentityId([3; 32]);
        context = context
            .apply(&ContextEdit::Approve(mallory.clone()), 10)
            .expect("approve");
        let ban = BanEntry {
            account: mallory.clone(),
            by: IdentityId([7; 32]),
            at_ms: 11,
        };
        let banned = context
            .apply(&ContextEdit::Ban(ban.clone()), 11)
            .expect("ban applies");
        assert!(banned.is_banned(&mallory));
        assert!(
            !banned.is_approved(&mallory),
            "the ban takes back the approval"
        );
        for invite in [Some(&key), None] {
            assert_eq!(
                banned.admission(&mallory, invite, 12),
                Admission::Refused(InviteRefusal::Banned)
            );
        }
        // Banning twice keeps one entry; approving a banned account is refused.
        let again = banned
            .apply(&ContextEdit::Ban(ban), 12)
            .expect("idempotent");
        assert_eq!(again.banned.len(), 1);
        assert_eq!(
            banned.apply(&ContextEdit::Approve(mallory.clone()), 12),
            Err(SpaceContextError::BannedApproved)
        );
        // Unbanning lets the invite admit again.
        let lifted = banned
            .apply(&ContextEdit::Unban(mallory.clone()), 13)
            .expect("unban");
        assert_eq!(
            lifted.admission(&mallory, Some(&key), 14),
            Admission::Admit { invite: Some(key) }
        );
        // Someone else is unaffected by the ban.
        assert_eq!(
            banned.admission(&IdentityId([4; 32]), Some(&key), 12),
            Admission::Admit { invite: Some(key) }
        );
    }

    #[test]
    fn the_ban_list_is_capped_and_has_no_duplicates() {
        let entry = |n: u16| BanEntry {
            account: {
                let mut id = [0u8; 32];
                id[..2].copy_from_slice(&n.to_le_bytes());
                IdentityId(id)
            },
            by: IdentityId([0xff; 32]),
            at_ms: 0,
        };
        let mut context = SpaceContext::new("club".into());
        context.banned = (0..MAX_BANS as u16).map(entry).collect();
        assert_eq!(context.validate(), Ok(()));
        context.banned.push(entry(MAX_BANS as u16));
        assert_eq!(context.validate(), Err(SpaceContextError::TooManyBans));
        context.banned = vec![entry(1), entry(1)];
        assert_eq!(context.validate(), Err(SpaceContextError::DuplicateBan));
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
