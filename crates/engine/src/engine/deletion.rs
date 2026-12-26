//! Deletion notices: telling a member who was away too long that the owner
//! deleted a space (logic review L10).
//!
//! The deleting commit carries the owner's signed [`DeletionNotice`] in the space
//! context ([`SpaceContext::deletion_notice`], checked by every member in
//! [`super::space_context::authorize_context_change`]). Once a member applies the
//! deletion it keeps a TOMBSTONE ([`MembershipSlot::Tombstone`]): the notice plus
//! a QUERY KEY derived from the space's topic key. The tombstone outlives the
//! space, so after the host forgets the space (the relay retention, see the
//! runner's `pump_deleted_spaces`) the member can still answer a returning
//! member who asks about it.
//!
//! A question proves its asker holds the topic key (every member does, a
//! stranger who only knows the space id from an invite link does not), bound
//! to the asker's transport endpoint, which the QUIC connection authenticates:
//! `proof = keyed_hash(query_key, endpoint)`. So only members learn that a space
//! was deleted, and a proof seen once cannot be replayed from another endpoint.
//!
//! A returning member applies a notice only if it verifies, names this space,
//! and was signed by a still-valid device of the account that OWNS the space as
//! this member knows it. It then deletes the space exactly as the deleting
//! commit would have. Residual: if ownership moved while the member was away,
//! the new owner's notice does not verify against the old table, and the member
//! keeps the space until it leaves by hand.

use super::*;
use harmony_account::DeletionNotice;
use harmony_core_types::{ContextEdit, SpaceDeletion};
use harmony_store::MembershipSlot;
use serde::{Deserialize, Serialize};

/// BLAKE3 `derive_key` context of a space's deletion query key.
const QUERY_KEY_CONTEXT: &str = "harmony-chat 2026-12-25 space deletion query key v1";

/// What a member keeps of a deleted space, for good.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Tombstone {
    /// The encoded [`DeletionNotice`].
    notice: Vec<u8>,
    /// The key a member's question must be proven with.
    query_key: [u8; 32],
}

/// The deletion query key of `space` under its topic key.
fn query_key(topic_key: &[u8; 32], space: &SpaceId) -> [u8; 32] {
    let mut material = Vec::with_capacity(64);
    material.extend_from_slice(topic_key);
    material.extend_from_slice(&space.0);
    blake3::derive_key(QUERY_KEY_CONTEXT, &material)
}

/// The proof an asker at `endpoint` presents for a space with `query_key`.
fn query_proof(query_key: &[u8; 32], endpoint: &[u8; 32]) -> [u8; 32] {
    *blake3::keyed_hash(query_key, endpoint).as_bytes()
}

impl<S: EngineStore> Engine<S> {
    /// The context edit that deletes `space`, with this device's signed notice.
    pub fn deletion_edit(&self, space: &SpaceId, now_ms: u64) -> Result<ContextEdit, EngineError> {
        let notice = self
            .keystore
            .sign_deletion_notice(space.clone(), now_ms)
            .map_err(|e| EngineError::DeletionNotice(format!("could not sign: {e}")))?;
        let notice = notice
            .to_bytes()
            .map_err(|e| EngineError::DeletionNotice(format!("could not encode: {e}")))?;
        Ok(ContextEdit::Delete {
            deletion: SpaceDeletion {
                by: self.me.clone(),
                at_ms: now_ms,
            },
            notice,
        })
    }

    /// Keep the tombstone of the deleted `space` whose context carries `notice`.
    /// Needs the space's topic key, so call it before the space is forgotten.
    /// A notice that names another space is not kept (an honest owner never
    /// makes one); nor is one when the topic key is gone.
    pub(super) fn keep_tombstone(
        &mut self,
        space: &SpaceId,
        notice: &[u8],
    ) -> Result<(), EngineError> {
        let decoded = DeletionNotice::from_bytes(notice)
            .map_err(|e| EngineError::DeletionNotice(format!("unreadable: {e}")))?;
        if decoded.space != *space {
            return Err(EngineError::DeletionNotice(
                "the notice names another space".into(),
            ));
        }
        let Some(topic_key) = self.store.load_topic_key(space)? else {
            return Err(EngineError::DeletionNotice(
                "no topic key to keep the tombstone under".into(),
            ));
        };
        let tombstone = Tombstone {
            notice: notice.to_vec(),
            query_key: query_key(&topic_key, space),
        };
        let blob = postcard::to_allocvec(&tombstone)
            .map_err(|e| EngineError::Serialization(e.to_string()))?;
        self.store
            .save_membership(MembershipSlot::Tombstone, space, &blob)?;
        Ok(())
    }

    /// Keep the tombstone of every deleted space we still hold that has none
    /// (a deletion applied while a write failed). Best-effort, at startup.
    pub(super) fn keep_missing_tombstones(&mut self, step: &mut EngineStep) {
        let deleted: Vec<SpaceId> = self.deleted.keys().cloned().collect();
        for space in deleted {
            match self
                .store
                .load_membership(MembershipSlot::Tombstone, &space)
            {
                Ok(Some(_)) => continue,
                Ok(None) => {}
                Err(e) => {
                    step.events.push(EngineEvent::Warning(format!(
                        "could not read a tombstone: {e}"
                    )));
                    continue;
                }
            }
            let Some(notice) = self.space_context(&space).and_then(|c| c.deletion_notice) else {
                continue; // deleted by a build before notices
            };
            if let Err(e) = self.keep_tombstone(&space, &notice) {
                step.events.push(EngineEvent::Warning(format!(
                    "could not keep the tombstone of a deleted space: {e}"
                )));
            }
        }
    }

    /// The proof to ask, from our transport `endpoint`, whether `space` was
    /// deleted: `None` for a space we cannot ask about (not an active space of
    /// ours, already deleted, a direct conversation, or no topic key).
    pub fn deletion_query_proof(
        &self,
        space: &SpaceId,
        endpoint: &[u8; 32],
    ) -> Result<Option<[u8; 32]>, EngineError> {
        if !matches!(self.spaces.get(space), Some(SpaceEntry::Active(_)))
            || self.deleted.contains_key(space)
            || self.direct.contains_key(space)
        {
            return Ok(None);
        }
        Ok(self
            .store
            .load_topic_key(space)?
            .map(|topic_key| query_proof(&query_key(&topic_key, space), endpoint)))
    }

    /// Answer a member's question, from the transport endpoint `asker`, whether
    /// `space` was deleted: our tombstone's notice if we keep one and `proof`
    /// shows the asker holds the space's topic key. Nothing otherwise, so a
    /// stranger learns nothing (not even whether we know the space).
    pub fn answer_deletion_query(
        &self,
        space: &SpaceId,
        asker: &[u8; 32],
        proof: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, EngineError> {
        let Some(blob) = self
            .store
            .load_membership(MembershipSlot::Tombstone, space)?
        else {
            return Ok(None);
        };
        let tombstone: Tombstone = postcard::from_bytes(&blob)
            .map_err(|e| EngineError::Serialization(format!("tombstone: {e}")))?;
        // Constant-time comparison (blake3::Hash's PartialEq).
        let expected = blake3::Hash::from(query_proof(&tombstone.query_key, asker));
        if expected != blake3::Hash::from(*proof) {
            return Ok(None);
        }
        Ok(Some(tombstone.notice))
    }

    /// Apply a deletion notice a former member handed us for `space`: if the
    /// OWNER of `space` as we know it signed it with a device that is still
    /// valid, delete the space as its deleting commit would have (erase its
    /// history, refuse every op, emit [`EngineEvent::SpaceDeleted`]) and keep
    /// the tombstone in turn. A notice for a space we do not hold, or hold as
    /// deleted already, changes nothing.
    pub fn apply_deletion_notice(
        &mut self,
        space: &SpaceId,
        notice: &[u8],
    ) -> Result<EngineStep, EngineError> {
        let mut step = EngineStep::default();
        if self.deleted.contains_key(space) || self.direct.contains_key(space) {
            return Ok(step);
        }
        let Some(context) = self.space_context(space) else {
            return Ok(step);
        };
        if context.direct.is_some() {
            return Ok(step);
        }
        let decoded = DeletionNotice::from_bytes(notice)
            .map_err(|e| EngineError::DeletionNotice(format!("unreadable: {e}")))?;
        if decoded.space != *space {
            return Err(EngineError::DeletionNotice(
                "the notice names another space".into(),
            ));
        }
        let device = decoded
            .verify()
            .map_err(|e| EngineError::DeletionNotice(format!("does not verify: {e}")))?;
        let table = super::roles::decode_roles(&context.roles)
            .unwrap_or_else(|_| harmony_core_types::RoleTable::sealed());
        if !(table.is_owner(&decoded.by) || table.owner.is_none()) {
            return Err(EngineError::DeletionNotice(
                "not signed by the space's owner".into(),
            ));
        }
        if !self.device_is_valid(&decoded.by, &device.device_key) {
            return Err(EngineError::DeletionNotice(
                "signed by a device its account no longer vouches for".into(),
            ));
        }
        let deletion = SpaceDeletion {
            by: decoded.by,
            at_ms: decoded.at_ms,
        };
        self.store.clear_space(space)?;
        self.store.delete_op_links(space)?;
        self.store.delete_fork_points(space)?;
        self.pending_sends.remove(space);
        self.deleted.insert(space.clone(), deletion.clone());
        if let Err(e) = self.keep_tombstone(space, notice) {
            step.events.push(EngineEvent::Warning(format!(
                "could not keep the tombstone of a deleted space: {e}"
            )));
        }
        step.events.push(EngineEvent::SpaceDeleted {
            space: space.clone(),
            deletion,
        });
        Ok(step)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_proof_is_bound_to_the_topic_key_the_space_and_the_endpoint() {
        let space = SpaceId([1; 32]);
        let key = query_key(&[7; 32], &space);
        let proof = query_proof(&key, &[9; 32]);
        assert_eq!(proof, query_proof(&query_key(&[7; 32], &space), &[9; 32]));
        assert_ne!(proof, query_proof(&key, &[8; 32]), "another endpoint");
        assert_ne!(
            proof,
            query_proof(&query_key(&[6; 32], &space), &[9; 32]),
            "another topic key"
        );
        assert_ne!(
            proof,
            query_proof(&query_key(&[7; 32], &SpaceId([2; 32])), &[9; 32]),
            "another space"
        );
    }
}
