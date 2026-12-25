//! Private channels follow their parent's membership (logic review L9; Alex,
//! 2026-12-25: "let's remove them from private channels as well").
//!
//! A private channel is a space of its own whose agreed context names its parent
//! ([`SpaceContext::parent`](harmony_core_types::SpaceContext::parent)). Only that
//! field ties the two: never a folded `ChannelChange::Private` link, which a
//! newcomer's history bundle can feed.
//!
//! Level-triggered (docs/sync-model.md): every [`FOLLOW_INTERVAL_MS`] each private
//! channel we are in is compared with its parent, and the gap is closed:
//! - **We are no longer in the parent** (we left, were removed or banned, or it
//!   was deleted and forgotten): leave the private channel too. If we own it and
//!   others are still in it, hand it over first ([`successor`]) and leave once
//!   the handover has landed.
//! - **Someone in the private channel is no longer in the parent**: one member
//!   who may remove them there (the [`designee`], the lowest device id among
//!   them) removes them, with a ban there too when the parent banned them. A
//!   ban in the parent acts at once (it is agreed state); any other absence
//!   waits [`ABSENCE_GRACE_MS`] in case our view of the parent is behind.
//!
//! The removal is a normal kick or ban of the private channel, so every member
//! of it checks it under the private channel's own roles. Nothing about the
//! parent is shared that its members could not see already. What it cannot do:
//! remove someone nobody in the private channel outranks (its owner, when the
//! owner's own client does not follow these rules). Then each member is told
//! once ([`EngineEvent::Warning`]).

use super::*;
use harmony_core_types::{BanEntry, ContextEdit, RoleTable, RolesEdit};

/// How often the private channels are compared with their parents.
pub(crate) const FOLLOW_INTERVAL_MS: u64 = 15_000;

/// How long someone must be missing from our view of the parent before we act
/// on it (a ban acts at once): long enough for a lagging view to catch up.
pub(crate) const ABSENCE_GRACE_MS: u64 = 10 * 60_000;

/// How long to wait for a handover we asked for before asking again.
pub(crate) const TRANSFER_RETRY_MS: u64 = 5 * 60_000;

/// What this service remembers between runs (in memory: a restart only makes
/// it wait one more grace period).
#[derive(Debug, Default)]
pub(crate) struct FollowState {
    pub(crate) last_run_ms: u64,
    /// When each `(private channel, account)` was first seen missing from the
    /// parent.
    pub(crate) absent_since: HashMap<(SpaceId, IdentityId), u64>,
    /// When we last asked to hand each private channel over.
    pub(crate) transfer_asked: HashMap<SpaceId, u64>,
    /// Accounts we already warned about (nobody here may remove them).
    pub(crate) warned: HashSet<(SpaceId, IdentityId)>,
}

/// One private channel and its parent, as this device sees them.
#[derive(Clone, Debug)]
pub(crate) struct ChildView<'a> {
    pub(crate) parent_joined: bool,
    pub(crate) parent_members: &'a [IdentityId],
    pub(crate) parent_banned: &'a [IdentityId],
    pub(crate) members: &'a [IdentityId],
    /// Every device in the private channel, ours included.
    pub(crate) devices: &'a [(DeviceId, IdentityId)],
    pub(crate) table: &'a RoleTable,
    /// A commit is in flight or we are behind in either space: wait.
    pub(crate) busy: bool,
}

/// What to do about one private channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum FollowAction {
    Remove {
        account: IdentityId,
        ban: bool,
    },
    Transfer {
        to: IdentityId,
    },
    Leave,
    /// Nobody in the private channel may remove `account`.
    Stuck {
        account: IdentityId,
    },
}

/// Who takes over a private channel its owner `me` leaves: the highest-ranked
/// other member still in the parent (any other member if none is), ties by the
/// smallest account id. PURE.
pub(crate) fn successor(
    me: &IdentityId,
    members: &[IdentityId],
    parent_members: &[IdentityId],
    table: &RoleTable,
) -> Option<IdentityId> {
    let others = members.iter().filter(|m| *m != me);
    let pick = |candidates: Vec<&IdentityId>| {
        candidates
            .into_iter()
            .min_by(|a, b| (table.rank_of(a), *a).cmp(&(table.rank_of(b), *b)))
            .cloned()
    };
    pick(
        others
            .clone()
            .filter(|m| parent_members.contains(m))
            .collect(),
    )
    .or_else(|| pick(others.collect()))
}

/// The device that removes `target` from the private channel: the lowest device
/// id among the members who may remove it there (never `target`'s own). PURE.
pub(crate) fn designee(
    devices: &[(DeviceId, IdentityId)],
    table: &RoleTable,
    target: &IdentityId,
) -> Option<DeviceId> {
    devices
        .iter()
        .filter(|(_, owner)| owner != target && table.may_remove(owner, target))
        .map(|(device, _)| *device)
        .min()
}

/// The plan for one private channel. `absent_since` is updated: entries for
/// accounts back in the parent are dropped, new absences start now. PURE.
pub(crate) fn plan_child(
    me: &IdentityId,
    my_device: DeviceId,
    child: &SpaceId,
    view: &ChildView<'_>,
    absent_since: &mut HashMap<(SpaceId, IdentityId), u64>,
    now_ms: u64,
) -> Vec<FollowAction> {
    if !view.parent_joined {
        absent_since.retain(|(space, _), _| space != child);
        let others = view.members.iter().any(|m| m != me);
        if view.table.is_owner(me) && others {
            return successor(me, view.members, view.parent_members, view.table)
                .map(|to| vec![FollowAction::Transfer { to }])
                .unwrap_or_default();
        }
        return vec![FollowAction::Leave];
    }
    absent_since
        .retain(|(space, account), _| space != child || !view.parent_members.contains(account));
    if view.busy {
        return Vec::new();
    }
    let mut actions = Vec::new();
    for account in view.members.iter().filter(|m| *m != me) {
        if view.parent_members.contains(account) {
            continue;
        }
        let banned = view.parent_banned.contains(account);
        let since = *absent_since
            .entry((child.clone(), account.clone()))
            .or_insert(now_ms);
        if !banned && now_ms.saturating_sub(since) < ABSENCE_GRACE_MS {
            continue;
        }
        match designee(view.devices, view.table, account) {
            Some(device) if device == my_device => actions.push(FollowAction::Remove {
                account: account.clone(),
                ban: banned && view.table.may_ban(me, account),
            }),
            Some(_) => {}
            None => actions.push(FollowAction::Stuck {
                account: account.clone(),
            }),
        }
    }
    actions
}

impl LoopState {
    /// Run [`plan_child`] over every private channel we are in and carry it out.
    pub(crate) async fn pump_private_follow<S: RunnerStore>(&mut self, engine: &mut Engine<S>) {
        let now = now_ms();
        if now.saturating_sub(self.follow.last_run_ms) < FOLLOW_INTERVAL_MS {
            return;
        }
        self.follow.last_run_ms = now;
        let me = engine.identity().clone();
        let my_device = engine.device_id();
        let active = engine.active_spaces();
        let mut work: Vec<(SpaceId, Vec<FollowAction>)> = Vec::new();
        for child in &active {
            let Some(parent) = engine.space_context(child).and_then(|c| c.parent) else {
                continue;
            };
            let parent_joined = active.contains(&parent);
            let parent_members = if parent_joined {
                engine.members(&parent)
            } else {
                Vec::new()
            };
            let parent_banned: Vec<IdentityId> = engine
                .space_context(&parent)
                .map(|c| c.banned.into_iter().map(|b| b.account).collect())
                .unwrap_or_default();
            let members = engine.members(child);
            let mut devices = engine.peer_devices(child);
            devices.push((my_device, me.clone()));
            let table = engine.role_table(child);
            let busy = engine.has_pending_commit(child)
                || engine.is_syncing(child)
                || (parent_joined && engine.is_syncing(&parent));
            let view = ChildView {
                parent_joined,
                parent_members: &parent_members,
                parent_banned: &parent_banned,
                members: &members,
                devices: &devices,
                table: &table,
                busy,
            };
            let actions = plan_child(
                &me,
                my_device,
                child,
                &view,
                &mut self.follow.absent_since,
                now,
            );
            if !actions.is_empty() {
                work.push((child.clone(), actions));
            }
        }
        for (child, actions) in work {
            for action in actions {
                self.follow_action(engine, &me, &child, action, now).await;
            }
        }
    }

    async fn follow_action<S: RunnerStore>(
        &mut self,
        engine: &mut Engine<S>,
        me: &IdentityId,
        child: &SpaceId,
        action: FollowAction,
        now: u64,
    ) {
        match action {
            FollowAction::Leave => {
                self.follow.transfer_asked.remove(child);
                if let Err(e) = self.do_leave(engine, child.clone(), true).await {
                    tracing::warn!(error = %e, ?child, "could not leave a private channel of a space we left");
                }
            }
            FollowAction::Transfer { to } => {
                let asked = self.follow.transfer_asked.get(child).copied();
                if asked.is_some_and(|at| now.saturating_sub(at) < TRANSFER_RETRY_MS) {
                    return;
                }
                self.follow.transfer_asked.insert(child.clone(), now);
                let edit = ContextEdit::Roles(RolesEdit::TransferOwnership { to });
                if let Err(e) = self.queue_context_edit(engine, child.clone(), edit).await {
                    tracing::warn!(error = %e, ?child, "could not hand over a private channel");
                }
            }
            FollowAction::Remove { account, ban } => {
                let result = if ban {
                    let edit = ContextEdit::Ban(BanEntry {
                        account: account.clone(),
                        by: me.clone(),
                        at_ms: now,
                    });
                    self.queue_context_edit(engine, child.clone(), edit).await
                } else {
                    match engine.remove_member(child, &account, now) {
                        Ok(step) => {
                            self.drain(step).await;
                            Ok(())
                        }
                        Err(e) => Err(RunnerError::Engine(e)),
                    }
                };
                if let Err(e) = result {
                    tracing::warn!(error = %e, ?child, "could not remove someone who left the parent space");
                }
            }
            FollowAction::Stuck { account } => {
                if self.follow.warned.insert((child.clone(), account.clone())) {
                    self.drain_events(vec![EngineEvent::Warning(format!(
                        "{account:?} is no longer in the space this private channel belongs \
                         to, but nobody in the private channel may remove them"
                    ))]);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use harmony_core_types::{MemberRoles, Permissions, Role, RoleId};

    fn who(n: u8) -> IdentityId {
        IdentityId([n; 32])
    }

    fn dev(n: u8) -> DeviceId {
        DeviceId([n; 16])
    }

    /// Owner 1; account 2 holds a "mod" role that may kick and ban.
    fn table() -> RoleTable {
        let mut t = RoleTable::founded_by(who(1));
        t.roles.push(Role {
            id: RoleId(0),
            name: "mod".into(),
            color: None,
            permissions: Permissions::KICK_MEMBERS | Permissions::BAN_MEMBERS,
        });
        t.next_role = 1;
        t.members.push(MemberRoles {
            account: who(2),
            roles: vec![RoleId(0)],
        });
        t
    }

    struct Fixture {
        parent_members: Vec<IdentityId>,
        parent_banned: Vec<IdentityId>,
        members: Vec<IdentityId>,
        devices: Vec<(DeviceId, IdentityId)>,
        table: RoleTable,
    }

    impl Fixture {
        fn new() -> Self {
            Fixture {
                parent_members: vec![who(1), who(2), who(3), who(4)],
                parent_banned: vec![],
                members: vec![who(1), who(2), who(3), who(4)],
                devices: (1..=4).map(|n| (dev(10 + n), who(n))).collect(),
                table: table(),
            }
        }

        fn view(&self, parent_joined: bool) -> ChildView<'_> {
            ChildView {
                parent_joined,
                parent_members: &self.parent_members,
                parent_banned: &self.parent_banned,
                members: &self.members,
                devices: &self.devices,
                table: &self.table,
                busy: false,
            }
        }
    }

    fn child() -> SpaceId {
        SpaceId([9; 32])
    }

    #[test]
    fn a_member_banned_from_the_parent_is_banned_here_at_once_by_one_designee() {
        let mut f = Fixture::new();
        f.parent_members.retain(|m| *m != who(3));
        f.parent_banned.push(who(3));
        let mut absent = HashMap::new();
        // The owner's device (11) is the lowest that may remove 3.
        let plan = plan_child(&who(1), dev(11), &child(), &f.view(true), &mut absent, 0);
        assert_eq!(
            plan,
            vec![FollowAction::Remove {
                account: who(3),
                ban: true
            }]
        );
        // Everyone else leaves it to the owner's device.
        for n in 2..=4u8 {
            let plan = plan_child(
                &who(n),
                dev(10 + n),
                &child(),
                &f.view(true),
                &mut absent,
                0,
            );
            assert!(plan.is_empty(), "{n} acted too");
        }
    }

    #[test]
    fn someone_merely_missing_from_the_parent_waits_out_the_grace_first() {
        let mut f = Fixture::new();
        f.parent_members.retain(|m| *m != who(4));
        let mut absent = HashMap::new();
        let early = plan_child(
            &who(1),
            dev(11),
            &child(),
            &f.view(true),
            &mut absent,
            1_000,
        );
        assert!(early.is_empty(), "our view of the parent may be behind");
        let due = plan_child(
            &who(1),
            dev(11),
            &child(),
            &f.view(true),
            &mut absent,
            1_000 + ABSENCE_GRACE_MS,
        );
        assert_eq!(
            due,
            vec![FollowAction::Remove {
                account: who(4),
                ban: false
            }]
        );
        // Back in the parent before the grace ran out: forgotten.
        let mut absent = HashMap::new();
        plan_child(
            &who(1),
            dev(11),
            &child(),
            &f.view(true),
            &mut absent,
            1_000,
        );
        f.parent_members.push(who(4));
        let back = plan_child(
            &who(1),
            dev(11),
            &child(),
            &f.view(true),
            &mut absent,
            1_000 + ABSENCE_GRACE_MS,
        );
        assert!(back.is_empty());
        assert!(absent.is_empty());
    }

    #[test]
    fn leaving_the_parent_hands_an_owned_private_channel_over_then_leaves() {
        let f = Fixture::new();
        let mut absent = HashMap::new();
        // The owner left the parent: the mod (highest rank left) takes over.
        let plan = plan_child(&who(1), dev(11), &child(), &f.view(false), &mut absent, 0);
        assert_eq!(plan, vec![FollowAction::Transfer { to: who(2) }]);
        // Once someone else owns it, the former owner just leaves.
        let mut handed = Fixture::new();
        handed.table.owner = Some(who(2));
        let plan = plan_child(
            &who(1),
            dev(11),
            &child(),
            &handed.view(false),
            &mut absent,
            0,
        );
        assert_eq!(plan, vec![FollowAction::Leave]);
        // Alone: nothing to hand over.
        let mut alone = Fixture::new();
        alone.members = vec![who(1)];
        let plan = plan_child(
            &who(1),
            dev(11),
            &child(),
            &alone.view(false),
            &mut absent,
            0,
        );
        assert_eq!(plan, vec![FollowAction::Leave]);
    }

    #[test]
    fn an_owner_who_stays_after_leaving_the_parent_is_reported_not_removed() {
        let mut f = Fixture::new();
        f.parent_members.retain(|m| *m != who(1));
        f.parent_banned.push(who(1));
        let mut absent = HashMap::new();
        let plan = plan_child(&who(2), dev(12), &child(), &f.view(true), &mut absent, 0);
        assert_eq!(plan, vec![FollowAction::Stuck { account: who(1) }]);
    }

    #[test]
    fn the_successor_prefers_parent_members_then_rank_then_id() {
        let t = table();
        let members = [who(1), who(2), who(3)];
        assert_eq!(
            successor(&who(1), &members, &[who(1), who(2), who(3)], &t),
            Some(who(2))
        );
        // The mod left the parent: the next one still in it.
        assert_eq!(
            successor(&who(1), &members, &[who(1), who(3)], &t),
            Some(who(3))
        );
        assert_eq!(successor(&who(1), &[who(1)], &[], &t), None);
    }
}
