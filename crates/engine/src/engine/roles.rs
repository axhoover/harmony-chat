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
        let needed = permission_for(content);
        needed.is_empty() || self.role_table(space).allows(author, needed)
    }

    /// [`Self::permitted`] for our own send, as a typed error.
    pub(super) fn check_permitted(
        &self,
        space: &SpaceId,
        content: &Content,
    ) -> Result<(), EngineError> {
        if self.permitted(space, &self.me, content) {
            Ok(())
        } else {
            Err(EngineError::NotPermitted {
                needed: permission_for(content),
            })
        }
    }

    /// `space`'s role table, if it has one.
    fn role_table_of(&self, space: &SpaceId) -> Option<RoleTable> {
        self.role_tables.get(space).cloned()
    }

    /// Test-only, INTERIM: set `space`'s role table directly. Replaced by a commit
    /// to the space context once that lands.
    #[doc(hidden)]
    pub fn set_role_table_for_test(&mut self, space: &SpaceId, table: RoleTable) {
        self.role_tables.insert(space.clone(), table);
    }
}
