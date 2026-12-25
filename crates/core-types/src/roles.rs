//! Roles and permissions of a space.
//!
//! A space's [`RoleTable`] says who OWNS the space, which ROLES exist (ranked,
//! highest first), which members hold which roles, and what a member with no role
//! may do (`everyone`). It lives in the space's agreed context (the `roles` slot of
//! the MLS group context), so it changes only by commit and every member holds the
//! same table in the same epoch.
//!
//! These are plain types and PURE, DETERMINISTIC rules: every member runs
//! [`RoleTable::authorize_change`] on the same agreed state and must reach the
//! same answer. The byte encoding lives in the engine.
//!
//! The rules, in short:
//! - The OWNER holds every permission and outranks every role.
//! - A member's permissions are `everyone` plus those of each role they hold;
//!   [`Permissions::ADMINISTRATOR`] implies all of them.
//! - A member's RANK is that of their highest role. With
//!   [`Permissions::MANAGE_ROLES`] they may create, edit, delete, reorder, grant
//!   and revoke roles STRICTLY BELOW their rank, and may never hand out a
//!   permission they do not hold themselves.
//! - Only the owner may transfer ownership.
//! - A table with NO owner (the empty slot) gives every member every permission.
//!   A new space always names its founder as owner, so this is only the total
//!   fallback for a context without roles.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{Content, IdentityId, ReactionOp};

/// Most roles in one space.
pub const MAX_ROLES: usize = 50;
/// Most characters in a role's name.
pub const MAX_ROLE_NAME_CHARS: usize = 32;
/// Most members that hold at least one role (bounded by the context slot's size).
pub const MAX_ROLE_MEMBERS: usize = 256;

/// A set of permissions, as a bit set. Bits this build does not know are KEPT
/// (a newer build's permission survives an edit made by an older one) and grant
/// nothing here.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
pub struct Permissions(pub u64);

impl Permissions {
    /// No permission.
    pub const NONE: Permissions = Permissions(0);
    /// Every permission, present and future.
    pub const ALL: Permissions = Permissions(u64::MAX);

    /// Implies every other permission.
    pub const ADMINISTRATOR: Permissions = Permissions(1 << 0);
    /// Change the space's name, description, icon, tags and discoverability.
    pub const MANAGE_SPACE: Permissions = Permissions(1 << 1);
    /// Create, edit, delete, reorder, grant and revoke roles below one's own rank.
    pub const MANAGE_ROLES: Permissions = Permissions(1 << 2);
    /// Create, rename and delete channels.
    pub const MANAGE_CHANNELS: Permissions = Permissions(1 << 3);
    /// Edit and revoke any invite (not only one's own).
    pub const MANAGE_INVITES: Permissions = Permissions(1 << 4);
    /// Approve requests to join.
    pub const ADMIT_MEMBERS: Permissions = Permissions(1 << 5);
    /// Remove a lower-ranked member from the space (all their devices). They can
    /// come back with a valid invite.
    pub const KICK_MEMBERS: Permissions = Permissions(1 << 6);
    /// Delete other members' messages, and pin or unpin messages.
    pub const MANAGE_MESSAGES: Permissions = Permissions(1 << 7);
    // Bit 8 is reserved for removing other members' custom emoji.
    /// Post messages.
    pub const SEND_MESSAGES: Permissions = Permissions(1 << 9);
    /// React to messages.
    pub const ADD_REACTIONS: Permissions = Permissions(1 << 10);
    /// Attach files to a post.
    pub const ATTACH_FILES: Permissions = Permissions(1 << 11);
    /// Add custom emoji.
    pub const ADD_EMOJI: Permissions = Permissions(1 << 12);
    /// Create invites (and revoke one's own).
    pub const CREATE_INVITES: Permissions = Permissions(1 << 13);
    /// Join the space's call.
    pub const JOIN_CALLS: Permissions = Permissions(1 << 14);
    // Bit 15 is reserved for sharing a screen in a call.
    /// Ban a lower-ranked account (removing its devices and keeping it out of
    /// the space until unbanned), and lift any ban.
    pub const BAN_MEMBERS: Permissions = Permissions(1 << 16);
    /// Ask another member of this space to start a direct conversation
    /// (docs/direct-messages.md). Checked by the RECIPIENT on each request that
    /// arrives through this space; conversations already started are not affected.
    pub const SEND_DIRECT_MESSAGES: Permissions = Permissions(1 << 17);

    /// What a member with no role may do in a new space: take part, not manage.
    pub const DEFAULT_EVERYONE: Permissions = Permissions(
        Self::SEND_MESSAGES.0
            | Self::ADD_REACTIONS.0
            | Self::ATTACH_FILES.0
            | Self::ADD_EMOJI.0
            | Self::CREATE_INVITES.0
            | Self::JOIN_CALLS.0
            | Self::SEND_DIRECT_MESSAGES.0,
    );

    /// Every permission this build knows AND ENFORCES, with its stable name, in
    /// display order. A permission is added here only together with its check.
    pub const NAMED: [(Permissions, &'static str); 16] = [
        (Self::ADMINISTRATOR, "administrator"),
        (Self::MANAGE_SPACE, "manage_space"),
        (Self::MANAGE_ROLES, "manage_roles"),
        (Self::MANAGE_CHANNELS, "manage_channels"),
        (Self::MANAGE_INVITES, "manage_invites"),
        (Self::ADMIT_MEMBERS, "admit_members"),
        (Self::KICK_MEMBERS, "kick_members"),
        (Self::BAN_MEMBERS, "ban_members"),
        (Self::MANAGE_MESSAGES, "manage_messages"),
        (Self::SEND_MESSAGES, "send_messages"),
        (Self::ADD_REACTIONS, "add_reactions"),
        (Self::ATTACH_FILES, "attach_files"),
        (Self::ADD_EMOJI, "add_emoji"),
        (Self::CREATE_INVITES, "create_invites"),
        (Self::JOIN_CALLS, "join_calls"),
        (Self::SEND_DIRECT_MESSAGES, "send_direct_messages"),
    ];

    /// Whether every bit of `other` is set here.
    pub const fn contains(self, other: Permissions) -> bool {
        self.0 & other.0 == other.0
    }

    /// The bits set in either.
    pub const fn union(self, other: Permissions) -> Permissions {
        Permissions(self.0 | other.0)
    }

    /// The bits set here and not in `other`.
    pub const fn without(self, other: Permissions) -> Permissions {
        Permissions(self.0 & !other.0)
    }

    /// Whether no bit is set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// What these bits actually allow: [`Self::ADMINISTRATOR`] implies everything.
    pub const fn effective(self) -> Permissions {
        if self.contains(Self::ADMINISTRATOR) {
            Self::ALL
        } else {
            self
        }
    }
}

impl core::fmt::Debug for Permissions {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Permissions({:#x})", self.0)
    }
}

impl core::ops::BitOr for Permissions {
    type Output = Permissions;
    fn bitor(self, rhs: Permissions) -> Permissions {
        self.union(rhs)
    }
}

/// A role's id: unique within its table and never reused (see
/// [`RoleTable::next_role`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RoleId(pub u32);

/// One role.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Role {
    pub id: RoleId,
    /// Trimmed, 1 to [`MAX_ROLE_NAME_CHARS`] characters, no control characters.
    pub name: String,
    /// Display colour (RGB) for members whose highest coloured role this is.
    pub color: Option<[u8; 3]>,
    pub permissions: Permissions,
}

/// The roles one member holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberRoles {
    pub account: IdentityId,
    /// Sorted, without repeats, never empty.
    pub roles: Vec<RoleId>,
}

/// A space's owner, roles and role assignments. See the module docs for the rules.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleTable {
    /// The space's owner. `None` only in the empty table of a context without
    /// roles, where every member holds every permission.
    pub owner: Option<IdentityId>,
    /// What a member with no role may do.
    pub everyone: Permissions,
    /// The roles by RANK, highest first.
    pub roles: Vec<Role>,
    /// Who holds which roles, sorted by account; members with no role are absent.
    pub members: Vec<MemberRoles>,
    /// The id the next created role takes. Only ever grows, so an id is never
    /// reused for a different role.
    pub next_role: u32,
}

impl Default for RoleTable {
    fn default() -> Self {
        RoleTable {
            owner: None,
            everyone: Permissions::DEFAULT_EVERYONE,
            roles: Vec::new(),
            members: Vec::new(),
            next_role: 0,
        }
    }
}

/// Why a [`RoleTable`] is invalid, or an edit cannot be applied.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum RolesError {
    #[error("at most {MAX_ROLES} roles")]
    TooManyRoles,
    #[error("a role name must be 1 to {MAX_ROLE_NAME_CHARS} characters with no control characters or surrounding spaces")]
    Name,
    #[error("two roles share an id")]
    DuplicateRole,
    #[error("a role's id is not below the table's next id")]
    RoleIdOutOfRange,
    #[error("at most {MAX_ROLE_MEMBERS} members may hold roles")]
    TooManyMembers,
    #[error("the member list is not sorted by account without repeats")]
    MembersUnsorted,
    #[error("a member's role list is empty, unsorted or has repeats")]
    MemberRolesMalformed,
    #[error("a member holds a role that does not exist")]
    UnknownRole,
    #[error("no such role")]
    NoSuchRole,
    #[error("the role table has no room for another role id")]
    IdsExhausted,
}

/// Why a change to the role table is refused.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum RolesRefusal {
    #[error("the new role table is invalid: {0}")]
    Invalid(#[from] RolesError),
    #[error("changing roles needs the manage-roles permission")]
    NotAllowed,
    #[error("only the owner may transfer ownership")]
    Owner,
    #[error("a space with an owner must keep one")]
    OwnerRemoved,
    #[error("a role at or above your own rank cannot be changed, moved or outranked")]
    Rank,
    #[error("you cannot grant a permission you do not hold")]
    Escalation,
    #[error("role ids must not be reused")]
    IdReuse,
}

/// One intended change to a role table. An edit is applied to the table AS IT
/// STANDS when the change is made ([`RoleTable::apply`]), so an edit that lost a
/// commit race can be applied again to the winner's table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RolesEdit {
    /// Add a role at the BOTTOM of the ranking.
    CreateRole {
        name: String,
        color: Option<[u8; 3]>,
        permissions: Permissions,
    },
    /// Replace a role's name, colour and permissions.
    UpdateRole {
        id: RoleId,
        name: String,
        color: Option<[u8; 3]>,
        permissions: Permissions,
    },
    /// Delete a role and take it from everyone who holds it.
    DeleteRole { id: RoleId },
    /// Move a role to just above `before`, or to the bottom when `None`.
    MoveRole { id: RoleId, before: Option<RoleId> },
    /// Give `account` a role (no change if they hold it).
    Grant { account: IdentityId, role: RoleId },
    /// Take a role from `account` (no change if they do not hold it).
    Revoke { account: IdentityId, role: RoleId },
    /// Set what a member with no role may do.
    SetEveryone { permissions: Permissions },
    /// Make `to` the owner.
    TransferOwnership { to: IdentityId },
}

/// Check a role name; the trimmed form must equal the name itself.
pub fn valid_role_name(name: &str) -> bool {
    let n = name.chars().count();
    (1..=MAX_ROLE_NAME_CHARS).contains(&n)
        && name.trim() == name
        && !name.chars().any(char::is_control)
}

impl RoleTable {
    /// A table under which NOBODY may do anything that needs a permission: what a
    /// member assumes when a space's roles are unreadable to its build (it must
    /// not guess). Its owner is the all-zero id, which no account has.
    pub fn sealed() -> Self {
        RoleTable {
            owner: Some(IdentityId([0; 32])),
            everyone: Permissions::NONE,
            ..RoleTable::default()
        }
    }

    /// A new space's table: `owner` owns it, no roles yet.
    pub fn founded_by(owner: IdentityId) -> Self {
        RoleTable {
            owner: Some(owner),
            ..RoleTable::default()
        }
    }

    /// Check every structural rule and limit.
    pub fn validate(&self) -> Result<(), RolesError> {
        if self.roles.len() > MAX_ROLES {
            return Err(RolesError::TooManyRoles);
        }
        let mut ids = BTreeSet::new();
        for role in &self.roles {
            if !valid_role_name(&role.name) {
                return Err(RolesError::Name);
            }
            if role.id.0 >= self.next_role {
                return Err(RolesError::RoleIdOutOfRange);
            }
            if !ids.insert(role.id) {
                return Err(RolesError::DuplicateRole);
            }
        }
        if self.members.len() > MAX_ROLE_MEMBERS {
            return Err(RolesError::TooManyMembers);
        }
        if !self
            .members
            .windows(2)
            .all(|pair| pair[0].account < pair[1].account)
        {
            return Err(RolesError::MembersUnsorted);
        }
        for member in &self.members {
            if member.roles.is_empty() || !member.roles.windows(2).all(|pair| pair[0] < pair[1]) {
                return Err(RolesError::MemberRolesMalformed);
            }
            if !member.roles.iter().all(|id| ids.contains(id)) {
                return Err(RolesError::UnknownRole);
            }
        }
        Ok(())
    }

    /// The role `id`, if it exists.
    pub fn role(&self, id: RoleId) -> Option<&Role> {
        self.roles.iter().find(|r| r.id == id)
    }

    /// The ids of the roles `account` holds (sorted by id; empty for none).
    pub fn roles_of(&self, account: &IdentityId) -> &[RoleId] {
        match self.members.binary_search_by(|m| m.account.cmp(account)) {
            Ok(i) => &self.members[i].roles,
            Err(_) => &[],
        }
    }

    /// The roles `account` holds, highest rank first.
    pub fn ranked_roles_of(&self, account: &IdentityId) -> Vec<&Role> {
        let held = self.roles_of(account);
        self.roles.iter().filter(|r| held.contains(&r.id)).collect()
    }

    /// Whether `account` owns the space.
    pub fn is_owner(&self, account: &IdentityId) -> bool {
        self.owner.as_ref() == Some(account)
    }

    /// What `account` may do (already [`Permissions::effective`]).
    pub fn permissions_of(&self, account: &IdentityId) -> Permissions {
        if self.owner.is_none() || self.is_owner(account) {
            return Permissions::ALL;
        }
        let held = self.roles_of(account);
        self.roles
            .iter()
            .filter(|r| held.contains(&r.id))
            .fold(self.everyone, |acc, r| acc.union(r.permissions))
            .effective()
    }

    /// Whether `account` holds every permission in `needed`.
    pub fn allows(&self, account: &IdentityId, needed: Permissions) -> bool {
        self.permissions_of(account).contains(needed)
    }

    /// `account`'s RANK: how many roles outrank or equal their highest one, so a
    /// SMALLER number is a HIGHER rank. The owner (and anyone in an ownerless
    /// table) is 0; a member whose highest role is the top role is 1; a member
    /// with no role is `roles.len() + 1`.
    ///
    /// A member may act on a role at index `i` only when `rank <= i`, i.e. the role
    /// is strictly below their highest one.
    pub fn rank_of(&self, account: &IdentityId) -> usize {
        if self.owner.is_none() || self.is_owner(account) {
            return 0;
        }
        let held = self.roles_of(account);
        self.roles
            .iter()
            .position(|r| held.contains(&r.id))
            .map_or(self.roles.len() + 1, |i| i + 1)
    }

    /// Whether a commit by `actor` may remove a leaf of `target` from the space:
    /// one's own account's devices always; anyone else's needs
    /// [`Permissions::KICK_MEMBERS`] and a strictly higher rank (so never the
    /// owner's). In an ownerless table everyone may do everything.
    pub fn may_remove(&self, actor: &IdentityId, target: &IdentityId) -> bool {
        self.owner.is_none()
            || actor == target
            || (self
                .permissions_of(actor)
                .contains(Permissions::KICK_MEMBERS)
                && self.outranks(actor, target))
    }

    /// Whether `actor` may BAN `target`: never oneself; otherwise
    /// [`Permissions::BAN_MEMBERS`] and a strictly higher rank (so never the
    /// owner). In an ownerless table anyone may ban anyone else.
    pub fn may_ban(&self, actor: &IdentityId, target: &IdentityId) -> bool {
        actor != target
            && (self.owner.is_none()
                || (self
                    .permissions_of(actor)
                    .contains(Permissions::BAN_MEMBERS)
                    && self.outranks(actor, target)))
    }

    /// Whether `actor` may remove a post written by `author` for everyone (a
    /// [`crate::Content::Moderate`]): never one's own (that is a delete);
    /// otherwise [`Permissions::MANAGE_MESSAGES`] and a strictly higher rank, so a
    /// moderator cannot erase the owner's or a higher role's posts. In an ownerless
    /// table anyone may remove anyone else's.
    pub fn may_moderate(&self, actor: &IdentityId, author: &IdentityId) -> bool {
        actor != author
            && (self.owner.is_none()
                || (self
                    .permissions_of(actor)
                    .contains(Permissions::MANAGE_MESSAGES)
                    && self.outranks(actor, author)))
    }

    /// Whether `actor` outranks `target` (strictly).
    pub fn outranks(&self, actor: &IdentityId, target: &IdentityId) -> bool {
        !self.is_owner(target) && self.rank_of(actor) < self.rank_of(target)
    }

    /// The colour to show `account` in: that of their highest coloured role.
    pub fn color_of(&self, account: &IdentityId) -> Option<[u8; 3]> {
        self.ranked_roles_of(account)
            .into_iter()
            .find_map(|r| r.color)
    }

    /// This table with `edit` applied. Structural only (it validates the result);
    /// whether a given member MAY make the change is [`Self::authorize_change`].
    pub fn apply(&self, edit: &RolesEdit) -> Result<RoleTable, RolesError> {
        let mut next = self.clone();
        match edit {
            RolesEdit::CreateRole {
                name,
                color,
                permissions,
            } => {
                let id = RoleId(next.next_role);
                next.next_role = next
                    .next_role
                    .checked_add(1)
                    .ok_or(RolesError::IdsExhausted)?;
                next.roles.push(Role {
                    id,
                    name: name.clone(),
                    color: *color,
                    permissions: *permissions,
                });
            }
            RolesEdit::UpdateRole {
                id,
                name,
                color,
                permissions,
            } => {
                let role = next
                    .roles
                    .iter_mut()
                    .find(|r| r.id == *id)
                    .ok_or(RolesError::NoSuchRole)?;
                role.name = name.clone();
                role.color = *color;
                role.permissions = *permissions;
            }
            RolesEdit::DeleteRole { id } => {
                let before = next.roles.len();
                next.roles.retain(|r| r.id != *id);
                if next.roles.len() == before {
                    return Err(RolesError::NoSuchRole);
                }
                for member in &mut next.members {
                    member.roles.retain(|r| r != id);
                }
                next.members.retain(|m| !m.roles.is_empty());
            }
            RolesEdit::MoveRole { id, before } => {
                let from = next
                    .roles
                    .iter()
                    .position(|r| r.id == *id)
                    .ok_or(RolesError::NoSuchRole)?;
                if *before == Some(*id) {
                    return Ok(next);
                }
                let role = next.roles.remove(from);
                let to = match before {
                    Some(before) => next
                        .roles
                        .iter()
                        .position(|r| r.id == *before)
                        .ok_or(RolesError::NoSuchRole)?,
                    None => next.roles.len(),
                };
                next.roles.insert(to, role);
            }
            RolesEdit::Grant { account, role } => {
                if next.role(*role).is_none() {
                    return Err(RolesError::NoSuchRole);
                }
                match next.members.binary_search_by(|m| m.account.cmp(account)) {
                    Ok(i) => {
                        if let Err(at) = next.members[i].roles.binary_search(role) {
                            next.members[i].roles.insert(at, *role);
                        }
                    }
                    Err(i) => next.members.insert(
                        i,
                        MemberRoles {
                            account: account.clone(),
                            roles: vec![*role],
                        },
                    ),
                }
            }
            RolesEdit::Revoke { account, role } => {
                if let Ok(i) = next.members.binary_search_by(|m| m.account.cmp(account)) {
                    next.members[i].roles.retain(|r| r != role);
                    if next.members[i].roles.is_empty() {
                        next.members.remove(i);
                    }
                }
            }
            RolesEdit::SetEveryone { permissions } => next.everyone = *permissions,
            RolesEdit::TransferOwnership { to } => next.owner = Some(to.clone()),
        }
        next.validate()?;
        Ok(next)
    }

    /// This table without any role held by `account` (a member who left).
    pub fn without_member(&self, account: &IdentityId) -> RoleTable {
        let mut next = self.clone();
        next.members.retain(|m| m.account != *account);
        next
    }

    /// Whether `actor` may change this table into `new`.
    ///
    /// Judged on the two STATES (not on an edit), because that is what every
    /// member sees when a commit carries a new table. Deterministic.
    pub fn authorize_change(
        &self,
        new: &RoleTable,
        actor: &IdentityId,
    ) -> Result<(), RolesRefusal> {
        new.validate()?;
        if new == self {
            return Ok(());
        }
        // Ids are never reused, whoever makes the change: the counter only grows
        // and a role that is new here takes an id the old counter had not reached.
        if new.next_role < self.next_role {
            return Err(RolesRefusal::IdReuse);
        }
        if new
            .roles
            .iter()
            .any(|r| r.id.0 < self.next_role && self.role(r.id).is_none())
        {
            return Err(RolesRefusal::IdReuse);
        }
        if self.owner.is_some() && new.owner.is_none() {
            return Err(RolesRefusal::OwnerRemoved);
        }
        // The owner (or anyone, in a table without one) may make any valid change.
        if self.owner.is_none() || self.is_owner(actor) {
            return Ok(());
        }
        if new.owner != self.owner {
            return Err(RolesRefusal::Owner);
        }
        let mine = self.permissions_of(actor);
        if !mine.contains(Permissions::MANAGE_ROLES) {
            return Err(RolesRefusal::NotAllowed);
        }
        // Everything at or above the actor's own rank is frozen: the same roles,
        // unchanged, in the same order, with nothing inserted among or above them.
        let rank = self.rank_of(actor).min(self.roles.len());
        if new.roles.len() < rank || new.roles[..rank] != self.roles[..rank] {
            return Err(RolesRefusal::Rank);
        }
        let frozen: BTreeSet<RoleId> = self.roles[..rank].iter().map(|r| r.id).collect();
        // Below that, anything goes except handing out a permission the actor lacks.
        for role in &new.roles[rank..] {
            let had = self
                .role(role.id)
                .map_or(Permissions::NONE, |r| r.permissions);
            if !mine.contains(role.permissions.without(had)) {
                return Err(RolesRefusal::Escalation);
            }
        }
        if !mine.contains(new.everyone.without(self.everyone)) {
            return Err(RolesRefusal::Escalation);
        }
        // Grants and revocations may only touch roles below the actor's rank.
        let accounts: BTreeSet<&IdentityId> = self
            .members
            .iter()
            .chain(new.members.iter())
            .map(|m| &m.account)
            .collect();
        for account in accounts {
            let before = self.roles_of(account);
            let after = new.roles_of(account);
            let touched = before
                .iter()
                .filter(|id| !after.contains(id))
                .chain(after.iter().filter(|id| !before.contains(id)));
            for id in touched {
                if frozen.contains(id) {
                    return Err(RolesRefusal::Rank);
                }
            }
            // Granting a role hands out its permissions: a role below the actor
            // may carry ones the actor lacks (the owner or an administrator set
            // them), and granting it must not escalate past `mine`.
            for id in after.iter().filter(|id| !before.contains(id)) {
                let granted = new.role(*id).map_or(Permissions::NONE, |r| r.permissions);
                if !mine.contains(granted) {
                    return Err(RolesRefusal::Escalation);
                }
            }
        }
        Ok(())
    }
}

/// What a member must hold to SEND `content`. The engine checks it before sending
/// and again on every received op, against the role table of the epoch the op was
/// sent in, and never stores an op that fails; so an op in the log was allowed.
///
/// Taking something back needs nothing: removing one's own reaction or emoji,
/// deleting one's own message, leaving a call or the space. (That an edit or
/// delete names the author's OWN message is a separate rule.)
pub fn permission_for(content: &Content) -> Permissions {
    match content {
        Content::Post(post) if post.attachments.is_empty() => Permissions::SEND_MESSAGES,
        Content::Post(_) => Permissions::SEND_MESSAGES.union(Permissions::ATTACH_FILES),
        Content::Edit { .. } => Permissions::SEND_MESSAGES,
        Content::Reaction(reaction) => match reaction.op {
            ReactionOp::Add => Permissions::ADD_REACTIONS,
            ReactionOp::Remove => Permissions::NONE,
        },
        Content::Emoji(change) => match change.op {
            ReactionOp::Add => Permissions::ADD_EMOJI,
            ReactionOp::Remove => Permissions::NONE,
        },
        Content::Call(event) if event.is_join() => Permissions::JOIN_CALLS,
        Content::Channel(_) => Permissions::MANAGE_CHANNELS,
        Content::Moderate { .. } => Permissions::MANAGE_MESSAGES,
        // Pins are shared channel state, so pinning and unpinning are moderation.
        Content::Pin(_) => Permissions::MANAGE_MESSAGES,
        // A vote is a light response like a reaction; withdrawing it (no
        // choices) takes something back.
        Content::Vote(vote) if vote.choices.is_empty() => Permissions::NONE,
        Content::Vote(_) => Permissions::ADD_REACTIONS,
        // Space-wide policy (what newcomers are shown) is a space setting.
        Content::Policy(_) => Permissions::MANAGE_SPACE,
        // A person's own entry, in their own note to self (the engine refuses it
        // anywhere else): nothing to grant.
        Content::Personal(_) => Permissions::NONE,
        // Logging a request to join is open to any member (whoever the joiner
        // reached relays it); declining one is an admission decision.
        Content::Admission(crate::AdmissionOp::Request { .. }) => Permissions::NONE,
        Content::Admission(crate::AdmissionOp::Decline { .. }) => Permissions::ADMIT_MEMBERS,
        Content::Delete { .. } | Content::Call(_) | Content::Leave | Content::Unknown { .. } => {
            Permissions::NONE
        }
    }
}
