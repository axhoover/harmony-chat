//! Deterministic tests: fixed seeds, no network, no clock.

use ed25519_dalek::SigningKey;

use crate::*;

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn pk(n: u8) -> [u8; 32] {
    key(n).verifying_key().to_bytes()
}

/// Account with root R0 = key(1), recovery R1 = key(2).
fn account() -> AccountLog {
    AccountLog::create(&key(1), RootKey::from_ed25519(&key(2)).commitment()).unwrap()
}

fn cred(log: &AccountLog, root: &SigningKey, dev: u8) -> DeviceCredential {
    DeviceCredential {
        log: log.clone(),
        cert: DeviceCert::issue(log, root, pk(dev), 2_000, "laptop").unwrap(),
    }
}

#[test]
fn identity_is_stable_and_not_the_root_key() {
    let a = account();
    assert_eq!(a.verify().unwrap(), a.identity());
    assert_eq!(a.identity(), account().identity());
    assert_ne!(a.identity().0, pk(1));
    // A different recovery commitment is a different account.
    let b = AccountLog::create(&key(1), RootKey::from_ed25519(&key(3)).commitment()).unwrap();
    assert_ne!(a.identity(), b.identity());
}

#[test]
fn rotation_requires_the_committed_key_and_keeps_identity() {
    let a = account();
    // The CURRENT root cannot rotate (a thief with a device can't take over).
    assert_eq!(
        a.rotate(&key(1), [9; 32]),
        Err(AccountError::NextKeyMismatch)
    );
    assert_eq!(
        a.rotate(&key(7), [9; 32]),
        Err(AccountError::NextKeyMismatch)
    );
    let r = a
        .rotate(&key(2), RootKey::from_ed25519(&key(3)).commitment())
        .unwrap();
    assert_eq!(r.verify().unwrap(), a.identity());
    assert_eq!(r.seq(), 1);
    assert_eq!(r.current_root(), &RootKey::from_ed25519(&key(2)));
    // And again, with the second recovery key.
    let r2 = r.rotate(&key(3), [0; 32]).unwrap();
    assert_eq!(r2.verify().unwrap(), a.identity());
    assert_eq!(r2.seq(), 2);
}

#[test]
fn tampered_log_fails_verification() {
    let a = account();
    let mut bytes = postcard::to_allocvec(&a).unwrap();
    // Layout ends `.. sig_len, sig[64], rotations_len(=0)`: flip a signature byte.
    let at = bytes.len() - 2;
    bytes[at] ^= 1;
    let t: AccountLog = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(t.verify(), Err(AccountError::BadSignature));
}

#[test]
fn credential_verifies_only_for_its_own_device_key() {
    let a = account();
    let c = cred(&a, &key(1), 10);
    let d = c.verify(&pk(10)).unwrap();
    assert_eq!(d.identity, a.identity());
    assert_eq!(d.device_id, device_id(&pk(10)));
    assert_eq!(c.verify(&pk(11)), Err(AccountError::DeviceKeyMismatch));
    let rt = DeviceCredential::from_bytes(&c.to_bytes().unwrap()).unwrap();
    assert_eq!(rt, c);
    // Trailing bytes are refused.
    let mut b = c.to_bytes().unwrap();
    b.push(0);
    assert_eq!(
        DeviceCredential::from_bytes(&b),
        Err(AccountError::Encoding)
    );
}

#[test]
fn only_the_current_root_can_issue() {
    let a = account();
    assert_eq!(
        DeviceCert::issue(&a, &key(2), pk(10), 0, "x"),
        Err(AccountError::NotCurrentRoot)
    );
    assert_eq!(
        DeviceCert::issue(&a, &key(1), pk(10), 0, "bad\nlabel"),
        Err(AccountError::BadLabel)
    );
}

#[test]
fn cert_from_another_account_is_rejected() {
    let a = account();
    let b = AccountLog::create(&key(5), [0; 32]).unwrap();
    let foreign = DeviceCert::issue(&b, &key(5), pk(10), 0, "x").unwrap();
    let c = DeviceCredential {
        log: a,
        cert: foreign,
    };
    assert_eq!(c.verify(&pk(10)), Err(AccountError::WrongIdentity));
}

#[test]
fn revocation_dominates_in_any_order() {
    let a = account();
    let cert = DeviceCert::issue(&a, &key(1), pk(10), 0, "x").unwrap();
    let rev = DeviceRevocation::issue(&a, &key(1), pk(10), 5).unwrap();

    let mut s1 = AccountState::new(a.clone()).unwrap();
    s1.apply_cert(&cert).unwrap();
    s1.apply_revocation(&rev).unwrap();

    let mut s2 = AccountState::new(a.clone()).unwrap();
    s2.apply_revocation(&rev).unwrap();
    assert_eq!(s2.apply_cert(&cert).unwrap(), None);

    assert_eq!(s1, s2);
    assert_eq!(s1.status(&pk(10)), DeviceStatus::Revoked);
    assert_eq!(
        s1.admit(&cred(&a, &key(1), 10), &pk(10)).unwrap_err(),
        AccountError::Revoked
    );
}

#[test]
fn merge_is_order_independent() {
    let a = account();
    let c1 = DeviceCert::issue(&a, &key(1), pk(10), 0, "a").unwrap();
    let c2 = DeviceCert::issue(&a, &key(1), pk(11), 0, "b").unwrap();
    let r1 = DeviceRevocation::issue(&a, &key(1), pk(10), 0).unwrap();
    let rec_x = AccountRecord {
        log: a.clone(),
        devices: vec![c1.clone()],
        revocations: vec![],
    };
    let rec_y = AccountRecord {
        log: a.clone(),
        devices: vec![c2.clone()],
        revocations: vec![r1],
    };
    let mut s1 = AccountState::new(a.clone()).unwrap();
    s1.merge(&rec_x).unwrap();
    s1.merge(&rec_y).unwrap();
    let mut s2 = AccountState::new(a).unwrap();
    s2.merge(&rec_y).unwrap();
    s2.merge(&rec_x).unwrap();
    assert_eq!(s1, s2);
    assert_eq!(s1.live_devices().len(), 1);
    assert_eq!(s1.live_devices()[0].device_key, pk(11));
    // Record round-trip.
    let rec = s1.to_record();
    assert_eq!(
        AccountRecord::from_bytes(&rec.to_bytes().unwrap()).unwrap(),
        rec
    );
    assert_eq!(AccountState::from_record(&rec).unwrap(), s1);
}

#[test]
fn recovery_retires_old_devices_and_old_root_cannot_revoke_new_ones() {
    let a = account();
    let old = cred(&a, &key(1), 10);
    let (mut state, _) = AccountState::admit_new(&old, &pk(10)).unwrap();

    // Owner recovers with the phrase key R1 = key(2) and certifies a new device.
    let r = a
        .rotate(&key(2), RootKey::from_ed25519(&key(3)).commitment())
        .unwrap();
    let new = cred(&r, &key(2), 20);
    let (_, out) = state.admit(&new, &pk(20)).unwrap();
    assert!(out.rotated);
    assert_eq!(out.removed, vec![pk(10)]);

    // The stolen device's credential is now retired.
    assert_eq!(
        state.admit(&old, &pk(10)).unwrap_err(),
        AccountError::RetiredRoot
    );
    // The thief's old root can neither certify nor revoke under the new log.
    assert_eq!(
        DeviceRevocation::issue(&r, &key(1), pk(20), 0).unwrap_err(),
        AccountError::NotCurrentRoot
    );
    let stale_rev = DeviceRevocation::issue(&a, &key(1), pk(20), 0).unwrap();
    assert_eq!(state.apply_revocation(&stale_rev).unwrap(), None);
    assert_eq!(state.status(&pk(20)), DeviceStatus::Valid);
    // Seeing the old log again does not roll back.
    assert!(!state.merge_log(&a).unwrap().changed());
    assert_eq!(state.log().seq(), 1);
}

#[test]
fn fork_choice_is_deterministic_and_flagged() {
    let a = account();
    // Two different rotations at seq 1 (the phrase leaked).
    let x = a.rotate(&key(2), [1; 32]).unwrap();
    let y = a.rotate(&key(2), [2; 32]).unwrap();
    let wx = AccountLog::choose(&x, &y).unwrap();
    let wy = AccountLog::choose(&y, &x).unwrap();
    assert!(matches!(wx, ForkChoice::Diverged(_)));
    assert_eq!(wx.log(), wy.log());

    let mut s1 = AccountState::new(x.clone()).unwrap();
    let out = s1.merge_log(&y).unwrap();
    assert!(out.forked);
    let mut s2 = AccountState::new(y).unwrap();
    s2.merge_log(&x).unwrap();
    assert_eq!(s1.log(), s2.log());
}

#[test]
fn live_device_cap_is_enforced() {
    let a = account();
    let mut s = AccountState::new(a.clone()).unwrap();
    for i in 0..MAX_LIVE_DEVICES {
        let c = DeviceCert::issue(&a, &key(1), pk(100 + i as u8), 0, "d").unwrap();
        s.apply_cert(&c).unwrap();
    }
    let extra = DeviceCert::issue(&a, &key(1), pk(200), 0, "d").unwrap();
    assert_eq!(s.apply_cert(&extra), Err(AccountError::TooManyDevices));
}

#[test]
fn signature_domains_are_disjoint() {
    // A cert signature must not verify as a revocation of the same key.
    let a = account();
    let cert = DeviceCert::issue(&a, &key(1), pk(10), 0, "").unwrap();
    let forged = DeviceRevocation {
        body: RevocationBody {
            identity: a.identity(),
            root_seq: 0,
            device_key: pk(10),
            revoked_ms: 0,
        },
        sig: cert.sig,
    };
    assert_eq!(forged.verify(&a), Err(AccountError::BadSignature));
}

#[test]
fn recovery_seed_rebuilds_the_log_offline() {
    let seed = RecoverySeed::from_entropy([42; 32]);
    let l0 = seed.log_at(0).unwrap();
    let l2 = seed.log_at(2).unwrap();
    assert_eq!(l0.identity(), seed.identity().unwrap());
    assert_eq!(l2.verify().unwrap(), l0.identity());
    // Deterministic: rebuilding gives byte-identical events (no fork).
    assert_eq!(seed.log_at(2).unwrap(), l2);
    assert!(matches!(
        AccountLog::choose(&seed.log_at(1).unwrap(), &l2).unwrap(),
        ForkChoice::Linear(l) if l == &l2
    ));
    // A device holding only R_1 cannot produce the seq-2 rotation.
    let l1 = seed.log_at(1).unwrap();
    assert_eq!(
        l1.rotate(&seed.root(1), [0; 32]),
        Err(AccountError::NextKeyMismatch)
    );
    assert_eq!(l1.rotate(&seed.root(2), [0; 32]).unwrap().seq(), 2);
    // Different seeds, different accounts.
    assert_ne!(
        RecoverySeed::from_entropy([43; 32]).identity().unwrap(),
        l0.identity()
    );
}

#[test]
fn admit_reuses_its_checks_without_changing_any_outcome() {
    let a = account();
    let c = cred(&a, &key(1), 10);
    // The reference: every statement checked on its own.
    let expected = c.cert.verify(&a).unwrap();

    let (mut state, device) = AccountState::admit_new(&c, &pk(10)).unwrap();
    assert_eq!(device, expected);
    assert_eq!(state.status(&pk(10)), DeviceStatus::Valid);
    let (again, out) = state.admit(&c, &pk(10)).unwrap();
    assert_eq!(again, expected);
    assert!(!out.changed(), "a repeat admit teaches nothing");

    // A second device of the same log is learned through the fast path.
    let (other, out) = state.admit(&cred(&a, &key(1), 11), &pk(11)).unwrap();
    assert_eq!(other.device_key, pk(11));
    assert_eq!(out.added, vec![pk(11)]);

    // The shortcut never skips the checks themselves: a forged cert signature,
    // a mismatched presented key and a cert from another account still fail.
    let mut forged = cred(&a, &key(1), 12);
    forged.cert.sig[0] ^= 1;
    assert!(state.admit(&forged, &pk(12)).is_err());
    assert!(AccountState::admit_new(&forged, &pk(12)).is_err());
    assert_eq!(state.status(&pk(12)), DeviceStatus::Unknown);
    assert_eq!(
        state.admit(&c, &pk(11)).unwrap_err(),
        AccountError::DeviceKeyMismatch
    );
    let b = AccountLog::create(&key(5), RootKey::from_ed25519(&key(6)).commitment()).unwrap();
    assert_eq!(
        state.admit(&cred(&b, &key(5), 13), &pk(13)).unwrap_err(),
        AccountError::WrongIdentity
    );
}
