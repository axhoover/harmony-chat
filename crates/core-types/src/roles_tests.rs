//! Tests for the role table's rules.

use crate::{IdentityId, Permissions, RoleId, RoleTable, RolesEdit, RolesError, RolesRefusal};

fn id(n: u8) -> IdentityId {
    IdentityId([n; 32])
}

fn create(name: &str, permissions: Permissions) -> RolesEdit {
    RolesEdit::CreateRole {
        name: name.into(),
        color: None,
        permissions,
    }
}

fn grant(account: u8, role: u32) -> RolesEdit {
    RolesEdit::Grant {
        account: id(account),
        role: RoleId(role),
    }
}

/// owner = 1; roles admin(0) > mod(1) > helper(2); 2 is admin, 3 is mod, 4 is helper.
fn table() -> RoleTable {
    let mut t = RoleTable::founded_by(id(1));
    for edit in [
        create("admin", Permissions::ADMINISTRATOR),
        create(
            "mod",
            Permissions::MANAGE_ROLES | Permissions::MANAGE_MESSAGES,
        ),
        create("helper", Permissions::ADMIT_MEMBERS),
        grant(2, 0),
        grant(3, 1),
        grant(4, 2),
    ] {
        t = t.apply(&edit).unwrap();
    }
    t
}

fn attempt(t: &RoleTable, actor: u8, edit: RolesEdit) -> Result<RoleTable, RolesRefusal> {
    let next = t.apply(&edit)?;
    t.authorize_change(&next, &id(actor))?;
    Ok(next)
}

#[test]
fn permissions_and_ranks() {
    let t = table();
    assert_eq!(t.permissions_of(&id(1)), Permissions::ALL);
    assert_eq!(t.permissions_of(&id(2)), Permissions::ALL);
    assert!(t.allows(&id(3), Permissions::MANAGE_MESSAGES));
    assert!(t.allows(&id(3), Permissions::SEND_MESSAGES));
    assert!(!t.allows(&id(3), Permissions::MANAGE_SPACE));
    assert_eq!(t.permissions_of(&id(9)), Permissions::DEFAULT_EVERYONE);
    assert_eq!([1, 2, 3, 4, 9].map(|n| t.rank_of(&id(n))), [0, 1, 2, 3, 4]);
    assert!(t.outranks(&id(2), &id(3)));
    assert!(!t.outranks(&id(3), &id(3)));
    assert!(!t.outranks(&id(2), &id(1)));
}

#[test]
fn an_ownerless_table_gives_everyone_everything() {
    let t = RoleTable::default();
    assert_eq!(t.permissions_of(&id(7)), Permissions::ALL);
    let claimed = attempt(&t, 7, RolesEdit::TransferOwnership { to: id(7) }).unwrap();
    assert_eq!(
        claimed.permissions_of(&id(8)),
        Permissions::DEFAULT_EVERYONE
    );
    // Once owned, the owner cannot be removed again.
    let mut ownerless = claimed.clone();
    ownerless.owner = None;
    assert_eq!(
        claimed.authorize_change(&ownerless, &id(7)),
        Err(RolesRefusal::OwnerRemoved)
    );
}

#[test]
fn the_owner_may_do_anything_valid() {
    let t = table();
    assert!(attempt(&t, 1, RolesEdit::DeleteRole { id: RoleId(0) }).is_ok());
    assert!(attempt(&t, 1, RolesEdit::TransferOwnership { to: id(4) }).is_ok());
    assert!(attempt(
        &t,
        1,
        RolesEdit::MoveRole {
            id: RoleId(2),
            before: Some(RoleId(0))
        }
    )
    .is_ok());
}

#[test]
fn without_manage_roles_nothing_changes() {
    let t = table();
    assert_eq!(
        attempt(&t, 4, create("x", Permissions::NONE)),
        Err(RolesRefusal::NotAllowed)
    );
    assert_eq!(attempt(&t, 9, grant(9, 2)), Err(RolesRefusal::NotAllowed));
}

#[test]
fn only_the_owner_transfers_ownership() {
    let t = table();
    assert_eq!(
        attempt(&t, 2, RolesEdit::TransferOwnership { to: id(2) }),
        Err(RolesRefusal::Owner)
    );
}

#[test]
fn a_manager_acts_only_below_their_rank() {
    let t = table();
    // The mod (rank 2) may revoke, edit and delete the helper role...
    // (granting it is an escalation while it carries ADMIT_MEMBERS, which the mod
    // lacks: see `granting_a_role_never_hands_out_a_permission_you_lack`)
    assert!(attempt(
        &t,
        3,
        RolesEdit::Revoke {
            account: id(4),
            role: RoleId(2)
        }
    )
    .is_ok());
    assert!(attempt(&t, 3, RolesEdit::DeleteRole { id: RoleId(2) }).is_ok());
    // ...but not their own role or the one above.
    for role in [0, 1] {
        assert_eq!(attempt(&t, 3, grant(9, role)), Err(RolesRefusal::Rank));
        assert_eq!(
            attempt(&t, 3, RolesEdit::DeleteRole { id: RoleId(role) }),
            Err(RolesRefusal::Rank)
        );
        assert_eq!(
            attempt(
                &t,
                3,
                RolesEdit::UpdateRole {
                    id: RoleId(role),
                    name: "renamed".into(),
                    color: None,
                    permissions: Permissions::NONE
                }
            ),
            Err(RolesRefusal::Rank)
        );
    }
    assert_eq!(
        attempt(
            &t,
            3,
            RolesEdit::Revoke {
                account: id(2),
                role: RoleId(0)
            }
        ),
        Err(RolesRefusal::Rank)
    );
    // Nor may they lift a lower role to or above their own.
    for before in [0, 1] {
        assert_eq!(
            attempt(
                &t,
                3,
                RolesEdit::MoveRole {
                    id: RoleId(2),
                    before: Some(RoleId(before))
                }
            ),
            Err(RolesRefusal::Rank)
        );
    }
    // The admin (rank 1) may reorder the two below.
    assert!(attempt(
        &t,
        2,
        RolesEdit::MoveRole {
            id: RoleId(2),
            before: Some(RoleId(1))
        }
    )
    .is_ok());
    assert_eq!(attempt(&t, 2, grant(9, 0)), Err(RolesRefusal::Rank));
}

#[test]
fn nobody_grants_a_permission_they_lack() {
    let t = table();
    assert_eq!(
        attempt(&t, 3, create("spy", Permissions::MANAGE_SPACE)),
        Err(RolesRefusal::Escalation)
    );
    assert_eq!(
        attempt(
            &t,
            3,
            RolesEdit::UpdateRole {
                id: RoleId(2),
                name: "helper".into(),
                color: None,
                permissions: Permissions::ADMINISTRATOR
            }
        ),
        Err(RolesRefusal::Escalation)
    );
    assert_eq!(
        attempt(
            &t,
            3,
            RolesEdit::SetEveryone {
                permissions: Permissions::DEFAULT_EVERYONE | Permissions::MANAGE_SPACE
            }
        ),
        Err(RolesRefusal::Escalation)
    );
    // A permission the role already had may stay, and one the mod holds may be added.
    assert!(attempt(
        &t,
        3,
        RolesEdit::UpdateRole {
            id: RoleId(2),
            name: "helper".into(),
            color: Some([1, 2, 3]),
            permissions: Permissions::ADMIT_MEMBERS | Permissions::MANAGE_MESSAGES
        }
    )
    .is_ok());
    assert!(attempt(
        &t,
        3,
        RolesEdit::SetEveryone {
            permissions: Permissions::SEND_MESSAGES
        }
    )
    .is_ok());
    assert!(attempt(&t, 2, create("any", Permissions::ALL)).is_ok());
}

#[test]
fn role_ids_are_never_reused() {
    let t = table();
    let deleted = t.apply(&RolesEdit::DeleteRole { id: RoleId(2) }).unwrap();
    let mut reused = deleted.clone();
    reused.roles.push(crate::Role {
        id: RoleId(2),
        name: "again".into(),
        color: None,
        permissions: Permissions::NONE,
    });
    assert_eq!(
        deleted.authorize_change(&reused, &id(1)),
        Err(RolesRefusal::IdReuse)
    );
    let mut rewound = t.clone();
    rewound.roles.pop();
    rewound.members.retain(|m| m.account != id(4));
    rewound.next_role = 2;
    assert_eq!(
        t.authorize_change(&rewound, &id(1)),
        Err(RolesRefusal::IdReuse)
    );
    let next = deleted.apply(&create("new", Permissions::NONE)).unwrap();
    assert_eq!(next.roles.last().map(|r| r.id), Some(RoleId(3)));
}

#[test]
fn validation_catches_malformed_tables() {
    let t = table();
    assert_eq!(
        t.apply(&create(" padded", Permissions::NONE)),
        Err(RolesError::Name)
    );
    assert_eq!(
        t.apply(&create("", Permissions::NONE)),
        Err(RolesError::Name)
    );
    assert_eq!(t.apply(&grant(9, 77)), Err(RolesError::NoSuchRole));
    let mut bad = t.clone();
    bad.members.swap(0, 1);
    assert_eq!(bad.validate(), Err(RolesError::MembersUnsorted));
    let mut bad = t.clone();
    bad.members[0].roles = vec![RoleId(40)];
    assert_eq!(bad.validate(), Err(RolesError::UnknownRole));
    let mut bad = t.clone();
    bad.roles[1].id = RoleId(0);
    assert_eq!(bad.validate(), Err(RolesError::DuplicateRole));
    let mut many = RoleTable::founded_by(id(1));
    for i in 0..crate::MAX_ROLES {
        many = many
            .apply(&create(&format!("r{i}"), Permissions::NONE))
            .unwrap();
    }
    assert_eq!(
        many.apply(&create("one more", Permissions::NONE)),
        Err(RolesError::TooManyRoles)
    );
}

#[test]
fn edits_are_idempotent_and_clean_up() {
    let t = table();
    assert_eq!(t.apply(&grant(4, 2)).unwrap(), t);
    let gone = t.apply(&RolesEdit::DeleteRole { id: RoleId(2) }).unwrap();
    assert!(gone.roles_of(&id(4)).is_empty());
    assert!(gone.members.iter().all(|m| m.account != id(4)));
    assert_eq!(t.without_member(&id(3)).rank_of(&id(3)), 4);
    assert_eq!(
        t.apply(&RolesEdit::Revoke {
            account: id(9),
            role: RoleId(2)
        })
        .unwrap(),
        t
    );
}

#[test]
fn colour_comes_from_the_highest_coloured_role() {
    let mut t = table();
    t.roles[2].color = Some([9, 9, 9]);
    t = t.apply(&grant(3, 2)).unwrap();
    assert_eq!(t.color_of(&id(3)), Some([9, 9, 9]));
    t.roles[1].color = Some([1, 1, 1]);
    assert_eq!(t.color_of(&id(3)), Some([1, 1, 1]));
    assert_eq!(t.color_of(&id(9)), None);
}

#[test]
fn the_table_round_trips_through_postcard() {
    let t = table();
    let bytes = postcard::to_allocvec(&t).unwrap();
    assert_eq!(postcard::from_bytes::<RoleTable>(&bytes).unwrap(), t);
}

#[test]
fn granting_a_role_never_hands_out_a_permission_you_lack() {
    let t = table();
    // helper carries ADMIT_MEMBERS, which the mod (3) does not hold: granting it
    // to anyone, themselves included, would hand that permission out.
    assert_eq!(attempt(&t, 3, grant(9, 2)), Err(RolesRefusal::Escalation));
    assert_eq!(attempt(&t, 3, grant(3, 2)), Err(RolesRefusal::Escalation));
    // Once the helper role carries only what the mod holds, granting it is fine.
    let t = t
        .apply(&RolesEdit::UpdateRole {
            id: RoleId(2),
            name: "helper".into(),
            color: None,
            permissions: Permissions::MANAGE_MESSAGES,
        })
        .unwrap();
    assert!(attempt(&t, 3, grant(9, 2)).is_ok());
    // A role nobody gains (revoking it) is never an escalation.
    assert!(attempt(
        &t,
        3,
        RolesEdit::Revoke {
            account: id(4),
            role: RoleId(2)
        }
    )
    .is_ok());
    // The administrator holds everything, so may grant any role below them.
    assert!(attempt(&t, 2, grant(9, 1)).is_ok());
}

#[test]
fn pins_votes_and_policy_have_their_own_rows() {
    use crate::{permission_for, Content, MessageId, PinChange, PinOp, PolicyChange, Vote};
    let target = MessageId([7; 32]);
    for op in [PinOp::Add, PinOp::Remove] {
        let pin = Content::Pin(PinChange {
            target: target.clone(),
            op,
        });
        assert_eq!(permission_for(&pin), Permissions::MANAGE_MESSAGES);
    }
    let vote = |choices: Vec<u8>| {
        Content::Vote(Vote {
            poll: target.clone(),
            choices,
        })
    };
    assert_eq!(permission_for(&vote(vec![1])), Permissions::ADD_REACTIONS);
    // Withdrawing a vote takes something back, which needs nothing.
    assert_eq!(permission_for(&vote(vec![])), Permissions::NONE);
    assert_eq!(
        permission_for(&Content::Policy(PolicyChange::ShareHistory(false))),
        Permissions::MANAGE_SPACE
    );
}

#[test]
fn banning_needs_ban_members_and_a_higher_rank() {
    let mut t = table();
    // The owner bans anyone else, never themselves.
    assert!(t.may_ban(&id(1), &id(2)) && t.may_ban(&id(1), &id(9)));
    assert!(!t.may_ban(&id(1), &id(1)));
    // An administrator (every permission) bans below their rank, not the owner.
    assert!(t.may_ban(&id(2), &id(3)));
    assert!(!t.may_ban(&id(2), &id(1)));
    // The mod lacks Ban members.
    assert!(!t.may_ban(&id(3), &id(4)));
    // With it, still only strictly below their own rank.
    t = t
        .apply(&RolesEdit::UpdateRole {
            id: RoleId(1),
            name: "mod".into(),
            color: None,
            permissions: Permissions::BAN_MEMBERS,
        })
        .unwrap();
    assert!(t.may_ban(&id(3), &id(4)) && t.may_ban(&id(3), &id(9)));
    assert!(!t.may_ban(&id(3), &id(2)));
    assert!(!t.may_ban(&id(3), &id(3)));
    // Ownerless: anyone bans anyone else.
    let ownerless = RoleTable::default();
    assert!(ownerless.may_ban(&id(5), &id(6)) && !ownerless.may_ban(&id(5), &id(5)));
    // Banning is a named, enforced permission, off for `everyone` by default.
    assert!(Permissions::NAMED
        .iter()
        .any(|(p, name)| *p == Permissions::BAN_MEMBERS && *name == "ban_members"));
    assert!(!Permissions::DEFAULT_EVERYONE.contains(Permissions::BAN_MEMBERS));
}
