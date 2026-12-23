# Whole-app security audit, December 2026

Scope: `main` at `c852588` (protocol 22, store schema 12). Earlier reviews looked at one PR
each (for example `reviews/pr42-security-review.md` in the project files); this one follows
how the parts work together: MLS and the commit guard, identity v2, roles, the space context
and invites, the newcomer history bundle, the signal lane, linking, the relay folder (depot)
and self-update. The threat model is [trust-model.md](trust-model.md).

Notation. A space $S$ is one MLS group; $E$ is its epoch; a leaf $\ell$ carries a device
credential $\mathsf{cred}(\ell) = (\mathsf{log}, \mathsf{cert})$ naming the account
$\mathsf{acct}(\ell) = \mathrm{BLAKE3}(\mathsf{log.inception})$. $\mathsf{ctx}_E$ is the space
context in the group context at epoch $E$, and $\mathsf{Guard}(\mathsf{ctx}_E,
\mathsf{ctx}_{E+1}, c, A, R)$ is `authorize_commit` for committer $c$, added leaves $A$ and
removed accounts $R$. An op's Lamport time is $t$.

## Summary

| ID | Severity | Status | Finding |
|---|---|---|---|
| A1 | Medium | Fixed, test | A commit's update path could move the committer's leaf to another account, past the guard |
| A2 | Medium (availability) | Fixed, test | A forged "commit" in the relay folder made relay-only readers discard the real commit |
| A3 | Low | Fixed, test | Lamport clock saturation (F8): one op at $t \approx 2^{64}$ pinned every member's clock |
| A4 | Low | Fixed, test | The Nextcloud account-URL refusal could be bypassed with a percent-escape or `/remote/` |
| B1 | Low | Open (design) | A backdated `Emoji` add takes over an existing custom emoji name |
| B2 | Low | Open (design) | A revoked device can still COMMIT until its leaf is removed |
| B3 | Low | Open (design) | The relay URL may point at loopback or LAN hosts (blind request forgery by a Manage-space member) |
| B4 | Low | Sent to the moderation thread | `Moderate` has no rank check; the guard counts a departing account as a member |

"Fixed, test" means a test that fails on `c852588` and passes after the fix.

What held up (checked, no finding): the leaf binding on add, commit and Welcome; the guard
running before the conflict tie-break and in the passive settle path; the role-change rule
(`RoleTable::authorize_change`: frozen prefix, no escalation, no id reuse); the engine gate on
send, flush and receipt; honest admission refusing revoked and retired devices
(`add_member_with_context` checks `device_is_valid`); invite proofs (domain-separated, bound
to $S$ and $\mathrm{BLAKE3}(\mathsf{KeyPackage})$); the signal and bundle seals (exporter key
per epoch, signature bound to group id, epoch and leaf); call ops kept out of bundles; the link
handshake (endpoint id pinned in the code, keyed-BLAKE3 MACs in both directions, constant-time
compare, root sent only after confirmation); the updater (HTTPS to GitHub hosts only,
redirects re-checked, URLs never taken from a response, size and SHA-256 checked twice, batch
quoting); markdown links (scheme allowlist, no webview navigation).

## A1. A leaf could change account through a commit's update path (Medium, fixed)

**What.** RFC 9420 §5.3.1 leaves it to the application to check, when a commit replaces a
member's credential, that "the set of presented identifiers in the new credential is valid as
a successor to the set of presented identifiers in the old credential". OpenMLS 0.9.2 does not
interpret credentials, and harmony checked only that each new leaf's credential certifies its
signature key (`verify_staged_commit_bindings`). A member $c$ could therefore commit a
self-update with a new signer and the credential of another account $c'$ it controls:

$$\mathsf{acct}(\ell_c^{E}) = c,\qquad \mathsf{acct}(\ell_c^{E+1}) = c' \ne c.$$

The guard saw $A = R = \emptyset$ and an unchanged context, so it passed. $c'$ was now a member
without an invite use, an approval or Admit members, and a kicked or (once bans exist) banned
account could come back through any member it controls.

**Fix.** `SpaceGroup::verify_commit_shape` (crates/crypto/src/group.rs), called on every
foreign commit before the guard and the tie-break, refuses a commit whose update-path leaf has
$\mathsf{acct} \ne c$, any proposal other than Add, Remove and GroupContextExtensions (harmony
sends no others; a ReInit alone would end the group for everyone), and a GroupContextExtensions
change to any extension other than the space context.

**Test.** `crypto::tests::a_commit_cannot_move_a_leaf_to_another_account`.

Background on insider attacks against MLS: J. Alwen, D. Jost, M. Mularczyk, *On the Insider
Security of MLS*, CRYPTO 2022, [eprint 2020/1327](https://eprint.iacr.org/2020/1327).

## A2. A forged commit in the relay folder discarded the real one (Medium, availability; fixed)

**What.** `Engine::apply_depot_frames` opens a window of `DEPOT_COMMIT_WINDOW_MS` from the
first stored commit of epoch $E$ (judged from the cleartext framing), tries the candidates
stored in that window in hash order, and then marked every commit of $E$ settled. If none of
them applied, a real commit stored after the window was settled too and never applied. Anyone
who can write to the folder and seal for it can store a frame whose framing says "commit at
$E$": every member, and every former member, since the seal key comes from the topic key,
which never rotates (DEFERRED #120). In `DepotOnly` mode the readers then stay at $E$.

**Fix.** When no candidate of the window applies, only the tried candidates are settled; a
later commit keeps its own window (crates/engine/src/engine/depot.rs).

**Test.** `tests/depot.rs::a_forged_commit_cannot_make_a_reader_discard_the_real_one`.

## A3. Lamport clock saturation (Low, fixed; trust-model F8)

**What.** `LamportClock::observe` sets $t \gets \min(\max(t, t') + 1, 2^{64}-1)$. One op from a
member with $t' = 2^{64}-2$, live or in a history bundle, pinned every receiver's clock; every
later op then had the same $t$ and ordered by `MessageId` alone, and the forged op won every
"newest wins" fold (renames, topics, pins) for good.

**Fix.** `MAX_LOGICAL` $= 2^{48}$: an op with $t > 2^{48}$ is dropped on receipt (live, catch-up
and relay all go through `process_live`) and skipped in a bundle, before the clock observes it.
An honest clock moves by one per op seen or sent and never comes near $2^{48}$.

**Test.** `tests/engine.rs::an_op_from_the_far_future_is_dropped_and_does_not_pin_the_clock`.

## A4. Nextcloud account-URL refusal bypass (Low, fixed)

**What.** `DepotConfig::validate` refused a path segment equal to `remote.php`, on the raw
string. nginx and Apache decode percent-escapes before routing, so `/remote%2Ephp/dav/files/…`
reaches the account endpoint, and Nextcloud's own rewrite sends `/remote/…` to `remote.php`.
The rule exists so that nobody hands every member their whole Nextcloud by mistake (Alex,
2026-12-11).

**Fix.** The path is percent-decoded (repeatedly) before the check, and a `remote` segment is
refused too. This runs inside `authorize_context_change`, so it is a consensus rule: builds with
and without it disagree only on a commit that sets such a URL.

**Test.** `core-types` `depot::tests::a_nextcloud_account_endpoint_is_refused` (new cases).

## B1. A backdated emoji add takes a name (Low, open)

`fold_custom_emoji` keeps the FIRST `Add` of a name in `OrderKey` $= (t, \mathsf{id})$ order
(crates/model/src/emoji.rs). $t$ is chosen by the sender, so a modified client with Add emoji
can send `Add { name: "party", image: X }` with $t = 1$ and replace an existing `:party:` for
every member; only the new "owner" can remove it. A3 bounds $t$ from above only, and no lower
bound is possible (late ops legitimately carry old times). A fix needs an order the sender does
not choose, for example the MLS epoch the op was sent in as the first key, or keeping the name
with its current owner unless that owner removes it.

## B2. A revoked device can still commit until it is removed (Low, open)

The receive path drops APPLICATION frames from a device that is not `Valid` under the known
account record (`device_is_valid`), but a COMMIT from it is judged by the guard alone, which by
design uses no local knowledge (a revocation not every member holds would split the group). Until
the designated member removes its leaf (DEFERRED #111), a stolen and revoked device can still
make any commit its account may make: rename, change roles, create invites, and, for an owner,
transfer ownership or delete the space. Before recovery the thief holds the root anyway (F18);
the gap is the window after a revocation or recovery. Options: have the designee remove revoked
leaves before anything else (already the case when online), and let the app warn on a commit
from a device the local record calls revoked; a real fix needs the revocation itself in the
group (for example, the account's record hash in the context).

## B3. The relay URL may name loopback or LAN hosts (Low, open)

`DepotConfig::validate` accepts `https://` to any host and `http://` to loopback. A member with
Manage space can point every member's client at `http://127.0.0.1:<port>/…` or a LAN address;
each client then sends `PROPFIND` and `GET` there (blind request forgery). Writes need
`check_root` to see a WebDAV listing holding only Harmony's entries, so a non-WebDAV service gets
no `PUT` or `DELETE`. Suggest refusing loopback, link-local and private addresses in a config
that arrives in the space context, keeping loopback only for a locally typed test config.

## B4. Passed to the moderation thread

- `Content::Moderate` needs Manage messages but has no rank rule, so a moderator can erase the
  owner's posts.
- `authorize_commit` treats an account whose leaves are all departing as `already_member`, so a
  member may add a new device of an account that left without an invite (honest admission
  refuses this; the guard does not).
