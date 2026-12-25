//! Roles and permissions: who may send what.
//!
//! A space's [`RoleTable`] lives in its agreed context, so it changes only by
//! commit and every member holds the same table in the same epoch. An application
//! message decrypts only in the epoch it was sent in (no past-epoch secrets are
//! kept), so judging a received op against the CURRENT table judges it against the
//! table of its send epoch, identically on every member.
//!
//! - [`Engine::send_op`] refuses an op we may not send ([`EngineError::NotPermitted`]).
//! - A queued send is checked again when it is finally encrypted (the roles may have
//!   changed while it waited).
//! - The receive path never stores an op its author was not permitted to send.
//!
//! So an op in the log was permitted, and the folds in `harmony-model` need no
//! knowledge of roles.

use super::*;
use harmony_core_types::{permission_for, Permissions, RoleTable};

impl<S: EngineStore> Engine<S> {
    /// `space`'s role table in the current epoch. A space without one (we are not a
    /// member, or its context carries no roles) has the empty table, in which every
    /// member holds every permission.
    pub fn role_table(&self, space: &SpaceId) -> RoleTable {
        self.role_table_of(space).unwrap_or_default()
    }

    /// What `account` may do in `space` in the current epoch.
    pub fn permissions(&self, space: &SpaceId, account: &IdentityId) -> Permissions {
        self.role_table(space).permissions_of(account)
    }

    /// Whether `author` may send `content` to `space` in the current epoch.
    pub(super) fn permitted(
        &self,
        space: &SpaceId,
        author: &IdentityId,
        content: &Content,
    ) -> bool {
        // A deleted space takes no op from anyone (DEFERRED.md #119).
        if self.deleted.contains_key(space) {
            return false;
        }
        // A person's own entry lives only in their OWN note to self: the agreed
        // context names exactly the author's account (R12, docs/sync-model.md).
        if matches!(content, Content::Personal(_)) {
            return self
                .space_context(space)
                .and_then(|c| c.direct)
                .is_some_and(|d| d.accounts.as_slice() == std::slice::from_ref(author));
        }
        // A direct conversation carries messages only (no channels, roles, ...).
        if self.is_direct(space) && !super::direct::allowed_in_direct(content) {
            return false;
        }
        let table = self.role_table(space);
        // A moderator's removal also needs a higher rank than the post's author.
        if let Content::Moderate {
            author: target_author,
            ..
        } = content
        {
            return table.may_moderate(author, target_author);
        }
        let needed = permission_for(content);
        needed.is_empty() || table.allows(author, needed)
    }

    /// [`Self::permitted`] for our own send, as a typed error.
    pub(super) fn check_permitted(
        &self,
        space: &SpaceId,
        content: &Content,
    ) -> Result<(), EngineError> {
        if self.deleted.contains_key(space) {
            return Err(EngineError::SpaceDeleted(space.clone()));
        }
        if self.permitted(space, &self.me, content) {
            Ok(())
        } else {
            Err(EngineError::NotPermitted {
                needed: permission_for(content),
            })
        }
    }

    /// `space`'s role table: decoded from the roles slot of its agreed context. An
    /// EMPTY slot is the empty table; a slot this build cannot read is
    /// [`RoleTable::sealed`] (never guess permissions). `None` if we are not a
    /// member or the space has no readable context.
    fn role_table_of(&self, space: &SpaceId) -> Option<RoleTable> {
        if let Some(table) = self.role_overrides.get(space) {
            return Some(table.clone());
        }
        let context = self.space_context(space)?;
        Some(decode_roles(&context.roles).unwrap_or_else(|_| RoleTable::sealed()))
    }

    /// Test-only: make this engine believe `table` instead of `space`'s agreed role
    /// table, to play a MODIFIED client whose own checks are gone. `#[doc(hidden)]`;
    /// production never calls it.
    #[doc(hidden)]
    pub fn override_role_table_for_test(&mut self, space: &SpaceId, table: RoleTable) {
        self.role_overrides.insert(space.clone(), table);
    }
}

/// The version byte in front of an encoded [`RoleTable`].
pub const ROLES_VERSION: u8 = 1;

/// Encode a role table for the roles slot of a space context:
/// `[ROLES_VERSION] ‖ postcard(RoleTable)`.
pub fn encode_roles(table: &RoleTable) -> Result<Vec<u8>, EngineError> {
    let mut out = vec![ROLES_VERSION];
    out.extend(
        postcard::to_allocvec(table).map_err(|e| EngineError::Serialization(e.to_string()))?,
    );
    Ok(out)
}

/// Decode a roles slot. An EMPTY slot is the empty table (a context without roles).
/// Anything else must be exactly what [`encode_roles`] writes for the table it
/// decodes to (canonical), so two different byte strings never mean one table.
pub fn decode_roles(bytes: &[u8]) -> Result<RoleTable, EngineError> {
    let bad = |why: &str| EngineError::Serialization(format!("role table: {why}"));
    match bytes.split_first() {
        None => Ok(RoleTable::default()),
        Some((&ROLES_VERSION, body)) => {
            let table: RoleTable = postcard::from_bytes(body).map_err(|e| bad(&e.to_string()))?;
            if encode_roles(&table)? != bytes {
                return Err(bad("not in canonical form"));
            }
            Ok(table)
        }
        Some((version, _)) => Err(bad(&format!("version {version} is not {ROLES_VERSION}"))),
    }
}
