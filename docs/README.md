# harmony-chat system documentation

Engineering documents for understanding how harmony-chat is built and what it trusts.
Every statement here was derived from the code at the commit these files were added in;
file references (`crate/src/file.rs`) point at the code that backs each claim. Diagrams are
[Mermaid](https://mermaid.js.org/) and render directly on GitHub.

| Document | What it answers |
|---|---|
| [System overview](system-overview.md) | What the components are, how they depend on each other, what runs where, and what is stored on disk. |
| [Protocol flows](protocol-flows.md) | Step-by-step sequence diagrams for create, invite/join, send, catch-up, commit conflicts, profiles, files, and calls, plus the wire formats. |
| [Keys and identity](keys-and-identity.md) | Every key in the system: how it is generated, where it lives, what protects it, and what it signs or encrypts. |
| [Post-quantum status](post-quantum.md) | Which primitives resist a future quantum computer, which do not yet, and why. |
| [Identity v2](identity.md) | Accounts with per-device keys, device linking and revocation, recovery phrase and pre-rotation; hybrid Ed25519 + ML-DSA-44 keys. |
| [Trust model](trust-model.md) | Actors, trust boundaries, assumptions, what each party can and cannot do, and the open security findings. |
| [Releases and in-app updates](releasing.md) | How a version is built, signed and published, how an installed app verifies and installs it, and what that trusts. |
| [Sync model](sync-model.md) | What must converge across devices, by which carriers, under which rules and conditions; the TLA+ model that checks the tricky rules. Update it with every change that touches syncing. |
| [Direct messages](direct-messages.md) | How a conversation between two people who share a space (or a note to self) rides that space's peers, what a request is, and what carriers learn. |
| [Core architecture (proposed)](core-architecture.md) | The target design for the core (op log, signal lane, read-model crate, runner services, spaces) and the PR-by-PR migration plan. |

These complement, and do not replace, the existing top-level documents:

- [ARCHITECTURE.md](../ARCHITECTURE.md): per-crate design records and invariants.
- [CLAUDE.md](../CLAUDE.md): house rules for changing the code.
- [DEFERRED.md](../DEFERRED.md): the numbered list of known, deliberately unbuilt work.
  This documentation cites those items as `DEFERRED #n`.

## Notation

Used consistently across all four documents.

| Symbol | Meaning |
|---|---|
| `a ‖ b` | Byte concatenation. |
| `H(x)` | BLAKE3-256 of `x`. |
| `Sig_k(m)` | Hybrid signature over `m` under private key `k`: Ed25519 ([RFC 8032](https://www.rfc-editor.org/rfc/rfc8032)) ‖ ML-DSA-44 ([FIPS 204](https://doi.org/10.6028/NIST.FIPS.204)), both must verify (`harmony-sig`, [post-quantum.md](post-quantum.md) §3). 2 484 bytes; public keys are 1 344 bytes. |
| `AEAD_k(m; aad)` | Authenticated encryption of `m` under key `k` with associated data `aad`. |
| `sk_X`, `pk_X` | Private and public halves of key `X`. |
| `IdentityId` | A 32-byte account id: the BLAKE3 hash of the account log's inception event ([identity.md](identity.md)). |
| `DeviceId` | A 16-byte id of one device of an account: a hash of its device key. |
| `EndpointId` | The 32-byte Ed25519 public key `pk_ep` of an iroh transport endpoint. |
| `E` | An MLS epoch number. |
| `ChannelId` | A channel's name (a UTF-8 string). It is also the MLS `GroupId`. |
