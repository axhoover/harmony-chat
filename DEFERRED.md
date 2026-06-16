# Revisit-before-real-use list
These are the deferred items, roughly in order of how much they'd bite. None block a prototype; all matter before anyone relies on it.

## Security / correctness

1. Unaudited crypto, top to bottom. OpenMLS itself is reference-quality, but your envelope encryption, the identity↔MLS binding, the conflict resolver, and the relay framing are all bespoke and unreviewed. Nothing here has had an adversarial eye. This is the headline caveat.
2. Plaintext MLS handshakes leak membership metadata. You chose PURE_PLAINTEXT_WIRE_FORMAT_POLICY so commit epochs are visible (it's what makes conflict detection clean). The cost: any relaying peer sees who joined/left which channel and when, even though it can't read messages. The TODO to encrypt handshakes once ordering carries epoch metadata is the fix.
3. The lurker catch-up gap. A peer that joins, never sends, and goes offline can't catch up beyond the 3-day TTL — implicit-ack GC prunes a sole originator's buffer immediately. Decide whether "lurkers miss history" is acceptable product behavior; if not, this needs explicit acks or a different GC rule.
4. Suppression and malicious reordering are explicitly out of the threat model. A buffering peer that silently withholds frames costs only liveness today, but there's no detection. Fine for trusted-ish groups, not for adversarial ones.
5. The "exactly one inviter" routing assumption. KeyExchange routing leans on single-concurrent-commit-per-channel. It's consistent with the rest of the design, but it's load-bearing and undocumented as a system-wide invariant — worth writing down before someone builds a feature that violates it.

## Robustness / scale

6. Multi-commit partition healing is unsolved (the documented boundary). Two subgroups that each build several commits during a real network partition won't reconcile — only single concurrent commits converge. A long partition is the trigger.

7. Gossip's ~4 KiB frame cap, no chunking. Large messages and any file/image feature need iroh-blobs or framing you haven't built.

8. No key-package directory. Joining requires the inviter to be online at invite time; there's no offline "leave a key package for later" store.

9. Runner is network-tested only. Its correctness rests on 4 loopback integration tests, not a deterministic suite (correct for an I/O shell, but thinner coverage than the core).
Operational

10. Keystore unlock is password-only in practice — the platform-passkey path (PlatformPrfEvaluator) is still stubbed. Fine for a prototype, but "passkey login" isn't real yet.

11. No key rotation / device management / account recovery story. Lose the keystore, lose the identity.
