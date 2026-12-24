# Direct messages

Direct messages (DMs) between two people who share at least one space, and a
note to self. Rules from Alex (2026-12-24):

- Only between people who share a space.
- Carried, end-to-end encrypted, by the peers (and relay buffers) of the
  space(s) they share, so a message can be sent while the other person is offline.
- When two people stop sharing any space, the conversation PAUSES: history stays,
  new messages wait on the sender's device until they share a space again.
- Notes to self (one account, all its devices) are on the list.

Code: `crates/engine/src/engine/direct.rs` (the protocol), `crates/crypto/src/direct.rs`
(the request seal and the carried-body AEAD), `crates/crypto/src/signal.rs` (the per-epoch
carrier key), `crates/relay` (the direct lane), `crates/runner/src/loop_state/direct.rs`
(routing). Tests: `crates/engine/tests/direct.rs`, `crates/runner/tests/runner.rs`
(`a_direct_conversation_rides_the_shared_space`), `crates/runner/tests/relay.rs`
(`a_direct_conversation_uses_the_shared_relay_while_nobody_is_online`). Design record:
https://claude.ai/artifact/19eJ2SRpSN3Ld9hmEqiJ7m.

## 1. A conversation is a space

A conversation is an ordinary engine space (its own MLS group) whose `SpaceContext.direct`
is `Some(DirectParties { accounts })`: one account (note to self) or two, sorted. Its group
holds every device of those accounts. Everything that works in a space works in it (posts,
edits, deletes, reactions, pins, polls; `allowed_in_direct`), read through the same history
calls; its messages live in `ChannelId::GENERAL`.

The context is fixed for life:

- `SpaceContext::validate`: a direct context has empty `meta`, no invites, approvals, roles,
  relay, bans or deletion (`SpaceContextError::Direct`).
- `authorize_context_change` refuses ANY change to or from a direct context, so a space never
  becomes a conversation and a conversation never gains a party.
- `authorize_commit` (every member, on every foreign commit): the committer, every added leaf
  and every removed account must be a party. Nobody else can enter.
- `admission` refuses every join (`InviteRefusal::DirectConversation`).

The conversation id (a `SpaceId`) and its carrier key K (32 bytes) are random, chosen by the
requester's runner (`RunnerHandle::start_direct`; the engine has no RNG). K is stored as the
space's topic key, but no gossip topic is ever subscribed for a conversation.

## 2. Envelopes on shared spaces

Every frame of a conversation (MLS application messages, signals, commits, its Welcome, a
device's join ask) rides an ENVELOPE on up to `MAX_DIRECT_ROUTES` (3) ROUTE spaces: active,
not deleted, not themselves conversations, holding a leaf of the peer (for a note to self:
another device of ours). Spaces with a relay folder sort first, then by id.

```text
frame     = TAG_DIRECT (0x03) ‖ envelope
envelope  = [1] ‖ postcard(Envelope { epoch, proof, lane })
proof     = BLAKE3-keyed(carrier_E, "harmony-direct-proof:v1" ‖ route ‖ epoch ‖ postcard(lane))
carrier_E = MLS-Exporter("harmony direct carrier v1", "", 32) of the ROUTE space at epoch E
lane      = Request(direct seal) | Conversation { tag: [u8; 16], body }
tag       = BLAKE3-keyed(derive_key("harmony-chat 2026-12-24 direct conversation tag v1", K),
                         route ‖ day_be)[..16]                    day = UTC day number
body      = nonce(24) ‖ XChaCha20-Poly1305(derive_key("…body v1", K), nonce,
                         inner, aad = "harmony-direct-body:v1" ‖ route ‖ tag)
inner     = [1] ‖ postcard(DirectInner::{Frame | Welcome { welcome, bundle } | JoinAsk { key_package }})
            ‖ zero padding to a multiple of 256 bytes
```

- **Carriers.** A member of the route space checks the proof (current or previous epoch:
  only members hold `carrier_E`, so outsiders cannot fill the buffers), then keeps the
  envelope in the relay's DIRECT LANE (`FrameKind::Direct`): memory only, `DIRECT_TTL_MS`
  = 14 days, `MAX_BUFFERED_DIRECT_BYTES_PER_SPACE` = 8 MiB per space (oldest first), apart
  from the space's own buffer, never pruned by acks. Catch-up serves them like any buffered
  frame; the receiver gets them in `AppliedBatch.direct`. The proof does not say WHICH member
  sent an envelope.
- **Recipients.** A device looks the tag up in a table of its conversations' tags for that
  route over the last 16 days and the next one (`TAG_DAYS`), opens the body under K, and feeds
  the inner frame to its conversation group. The tag changes every UTC day and per route, so a
  carrier cannot link one conversation's envelopes across days or spaces. Seen envelopes are
  remembered (LRU 8192) so the same envelope arriving on three routes is processed once.
- **Pausing.** With no route, the inner frame goes to the conversation's durable OUTBOX (up to
  256) and the send reports `EngineEvent::DirectWaiting`. `Engine::tick` flushes the outbox
  once a route exists again. A group frame is dropped (not queued) when we are alone in the
  group (a note to self on one device): a device that joins later gets history in its
  Welcome's bundle.

## 3. First contact: a request

`Engine::start_direct(conversation, K, peer)` needs a route where WE hold
`SEND_DIRECT_MESSAGES` (permission bit 17, in `everyone` by default). It publishes a
KeyPackage for the conversation and sends a REQUEST on every such route:

```text
Request lane = SpaceGroup::seal_direct(route group, recipient account, DirectSealed::Request {
                   to, conversation, carrier_key: K, key_package, items })
```

`seal_direct` is HPKE (the suite's X-Wing KEM) to the leaf encryption keys of every device of
the recipient in the route space, signed by the sender's device (hybrid signature), bound to
the route and epoch. `items` are up to `MAX_REQUEST_ITEMS` (5) posts sent before acceptance,
≤ `MAX_REQUEST_ITEM_BYTES` (16 KiB). An unanswered request is re-sent every 6 hours and
stops after 30 days (`DirectStatus::RequestSent { expired: true }`).

The recipient drops it unseen if the sender is blocked (`DirectPolicy.blocked`), the route is
closed to requests (`DirectPolicy.closed_spaces`), or the sender does not hold
`SEND_DIRECT_MESSAGES` there. Otherwise it shows as `DirectStatus::RequestReceived { via,
preview }`, and expires after 30 days. A newer copy of the same request merges its items.

**Accept** (`accept_direct`) creates the group, ingests the items (authored by the requester,
ids recomputed from the wire bytes), and adds the requester's KeyPackage. The Welcome (with a
state bundle) is released once the add finalizes and travels on the conversation lane. The
requester joins, applies the bundle, and re-sends its items through MLS; the receiver already
holds them by id. **Delete** (`remove_direct`) forgets the request or conversation locally;
nobody is told.

**Crossing requests.** If both people ask at once, the conversation with the smaller id wins:
the side whose own request has the larger id accepts the other one and moves its pending items
into it.

## 4. Linked devices and notes to self

A device that starts or accepts a conversation tells its other devices with a SIBLING notice
(`DirectSealed::Sibling { conversation, carrier_key, peer }`, sealed the same way to its own
account's leaves on a route space, every 6 hours per device until it joins). The sibling
records the conversation as `Joining` and publishes a KeyPackage on the conversation lane
(`DirectInner::JoinAsk`, repeated hourly); only a device of the SAME account adds it.

A note to self (`start_direct` with our own account) is created at once and joined by our other
devices the same way. It is carried only through spaces where another device of ours is a
member.

## 5. Through a relay folder

Two people who are never online at the same time, with no third member of a shared space
online either, still reach each other when a shared space has a relay folder (docs/relay.md):

- **Envelopes** sent on a route that has a relay are also uploaded to that route's folder,
  whole (`TAG_DIRECT ‖ envelope`, under the route's own seal; an MLS frame starts `0x00 0x01`,
  so the two never collide). Every member's reader hands them to `process_direct_envelope`
  (`Engine::apply_depot_frames`). This carries requests and Welcomes, which exist before the
  conversation has a folder of its own. Envelopes go up under the link's ANONYMOUS writer: its
  own random run and a random writer tag, never the sender's device tag or its run for the
  space's own frames, so the folder does not say which member's device uploaded one.
- **The conversation's own folder.** Once a conversation is active it BORROWS the relay of
  its first route that has one (`Engine::direct_relay`): the runner opens a relay link for the
  conversation's space id on that WebDAV folder, under keys derived from the conversation key
  K (`DepotKeys::derive(K)`), so it gets its own directory, its own writer runs (every relay
  link mints a fresh random run, so no run appears in two folders), acks from the
  conversation's devices only, and its own FILE BUFFER (docs/relay.md §9). Its MLS frames go
  there as in any space with a relay (the upload confirms a send), and every file sent in the
  conversation is buffered there, so files reach an offline peer, or one's own other device for
  a note to self. Route members who hold the share link see one more sealed directory they
  cannot open (and could delete: availability, as for any relay).
- **Old envelopes.** An envelope read from a folder or a catch-up batch may be from an epoch of
  the route whose carrier key we no longer hold. Its proof then cannot be checked, so we do not
  carry it on, but we still read it if it is ours: the body authenticates under K and a request
  under its signature.

## 6. The runner and the app

The runner parks every effect naming a conversation (`Effect::Broadcast`, a Welcome or
KeyPackage) in `drain`, and after each loop handler hands them to `Engine::route_direct`,
which returns the envelopes to broadcast on route spaces. A send's outcome is reported for the
conversation (`Outbound.conversation`). Conversations get no overlay, no member-state beats and
no catch-up of their own, and `RunnerHandle::spaces` leaves them out.

App-facing calls (`RunnerHandle`): `start_direct(peer) -> SpaceId`, `accept_direct`,
`remove_direct`, `direct_conversations() -> Vec<DirectSummary>`, `set_direct_policy`, plus the
ordinary `send_op` / `history_page` on the conversation id. Events: `DirectChanged(DirectSummary)`,
`DirectRemoved { conversation }`, `DirectWaiting { conversation, message }`. The policy is not
persisted by the engine: the app keeps it and sets it at every start.

## 7. What carriers and others learn

- A carrier (member of a route space) sees that SOME member sent an envelope of some size at
  some time on that space, and, within one UTC day, which envelopes share a tag. It cannot read
  a body or a request, and does not learn the conversation id from the envelope.
- What it can still learn: a gossip NEIGHBOUR sees which endpoint first handed it an envelope,
  and so can guess the sender (as for any frame); someone who watches the relay folder sees the
  times and sizes of envelope uploads and of the conversation's own folder, and can link the two
  by timing. The folder names no device for an envelope (§5) and no run is shared between the
  space's folder and the conversation's.
- A device removed from the conversation keeps K, so it can keep computing the tags and the
  folder's names and watch sizes and timing (DEFERRED.md #123).
- The recipient of a request learns the sender's account (the request is signed) and which
  space carried it.
- An outsider of every route space sees nothing: envelopes ride the space's gossip like any
  MLS frame, under the transport's PQ TLS.
- Revoking a device or leaving a space has the usual MLS meaning inside the conversation's own
  group; leaving the last shared space pauses the conversation.

Open items are listed in DEFERRED.md #123.
