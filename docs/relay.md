# Space relay (an always-on folder)

A space can name ONE always-on folder on a WebDAV server, for example a folder shared by
link from a Nextcloud. Every member's client writes the space's encrypted frames there and
reads everyone else's, so two members who are never online at the same time still exchange
messages. The folder is a dumb mailbox: it is not a member, holds no key, and decides nothing.

In the code it is the **depot** (crate `harmony-depot`, runner service
`loop_state/depot.rs`, engine `Engine::apply_depot_frames`); the app calls it **Relay**
(Space settings → Relay). "Relay" in the code still means the `harmony-relay`
store-and-forward crate, and "iroh relay" a network relay; neither is this.

## 1. What it is configured with

`SpaceContext.depot: Option<DepotConfig>` (`core-types/src/depot.rs`) rides the MLS group
context, so every member agrees on it per epoch and a newcomer learns it from the Welcome.
Changing it needs **Manage space** (`ContextEdit::SetDepot`, checked by every member in
`authorize_context_change`). `DepotConfig { url, username, password, mode, retention_days }`:

- `mode`: `DepotAndPeers` (default: relay AND the usual peer-to-peer gossip, so either can
  fail) or `DepotOnly` (chat frames go only through the relay; presence and typing signals
  and joins still go peer to peer).
- `retention_days` (1 to 365, default 30): files older than this are deleted even if a
  member never read them.
- The URL must be `https://` (plain `http://` only to loopback, for tests). Its `Debug`
  output never shows the password.

### Credentials: the safety rules

Everyone in the space receives the config, INCLUDING its login. So the login must be
able to reach that one folder and nothing else:

1. **Nextcloud: a public folder share link only.** The app turns
   `https://host/s/<token>` into the share's WebDAV endpoint
   `https://host/public.php/dav/files/<token>` with user `anonymous` and the share's
   optional link password (Nextcloud 29+). A share link reaches only the shared folder.
2. **A Nextcloud ACCOUNT address is refused** (`DepotConfigError::AccountUrl`: any path
   segment `remote.php`, case-insensitive). An account URL with an app password would give
   every member the owner's whole account (their FreeTube sync, documents, contacts...).
3. **The folder must be dedicated.** Before anything is saved, "Test and save" runs
   `DepotClient::probe`: the folder may hold only Harmony's entries (the note file and
   32-hex-digit space folders); anything else is `DepotError::NotDedicated` and nothing is
   saved. Every member's client runs the SAME check (`check_root`) before its first write, so
   a folder that later gains foreign files is never written to. Harmony writes a plain
   `harmony-relay.txt` note into the folder saying what it is.
4. **A generic WebDAV login** is behind "Use another WebDAV server" with a warning that
   every member receives it.
5. The HTTP client never follows a redirect (credentials must not travel to another URL),
   size-caps every response (listing 16 MiB, file 4 MiB), and sends Nextcloud's
   `X-Requested-With` header so public-share writes are accepted.

Setting up with Nextcloud: make a NEW, EMPTY folder (e.g. `harmony-relay`), share it by
link with **Allow upload and editing**, optionally set a link password, paste the link
into Space settings → Relay, press **Test and save**. Never share a folder that holds
other files or a parent of other synced folders.

## 2. What the server sees

Every file is sealed with XChaCha20-Poly1305 under a key derived from the space's TOPIC
KEY (BLAKE3 `derive_key`, context `"harmony-chat 2026-12-11 depot v1 seal key"`), which
only members hold (it reaches a joiner beside the Welcome). The AAD is the file's path,
so a file cannot be moved to another name. Inside the seal are the same MLS ciphertexts
the gossip overlay carries, so there are two layers: the folder owner cannot read the
topic-key seal, and a topic-key holder who left still cannot read later MLS epochs.

The server sees: the number of spaces (one folder each, named by a keyed tag, not the
space id), how many runs and devices write (folder and file names are random or keyed
tags), file sizes, and when files are written and read. It does NOT see content, names,
member identities, or which tag belongs to whom. See DEFERRED.md #119 for the metadata
that remains.

## 3. Layout

```
<root>/harmony-relay.txt                     plain note (what this folder is)
<root>/<space tag>/w/<run>/<seq:016x>.hd     sealed FrameFile { writer, frames }
<root>/<space tag>/a/<device tag>.hd         sealed AckFile { device, cursors, updated_ms }
```

- A **run** is one start of a runner (random 128-bit id). A run only ever appends files
  with increasing `seq` to its own folder, so two writers never touch the same file and no
  WebDAV locking is needed.
- A writer batches the frames it has to send into one file (≤ 1 MiB).
- A reader keeps a cursor per run (`Reader`) and advances it only over files that SETTLED
  (applied, or permanently unreadable). It skips its own run and anything written by its own
  device in an earlier run. It lists with PROPFIND depth 1 and reuses a run's listing while
  the folder's ETag and modtime are unchanged, with a full relist every 15 polls.
- Each device writes its cursors to its ack file at most every 30 s.

## 4. Ordering: commits through a dumb store

MLS needs one agreed commit order and the folder is not an orderer. `apply_depot_frames`:

1. Sorts what it read by epoch and applies the current epoch's application frames before
   any commit (they were sent in that epoch and would be undecryptable after it).
2. Holds frames of a future epoch until a commit brings us there (bounded: 32 MiB held).
3. Applies a commit only once `DEPOT_COMMIT_WINDOW_MS` (15 s) has passed since the FIRST
   commit for that epoch was stored, measured by the SERVER's clock (the HTTP `Date` and
   file times, so members' clocks do not matter). Among the commits stored inside the
   window, the one with the smallest hash wins (the same rule as `relay::winner`); if MLS
   refuses it, the next smallest is tried.
4. Frames read from the relay are `FrameSource::Depot`: never buffered for passive
   store-and-forward, and our OWN staged commit read back is not taken as confirmation.

Residual: a competing commit stored AFTER the window (a member offline for a long time
whose commit was staged on an old epoch) is stale and dropped; its author re-originates
on the new epoch. This is the same boundary as CLAUDE.md "Deferred boundary" (#6).

## 5. Runner behaviour

- Every `TAG_LIVE` frame is queued for upload. With a relay, a successful upload is what
  confirms a send (`MessageSent`), so a lone member's message is "sent" once it is in the
  folder. In `DepotOnly` the frame is not gossiped, and catch-up requests (`TAG_RELAY`)
  are not made.
- While the relay is healthy (an OK in the last 120 s) or in `DepotOnly`, the runner skips
  the periodic gossip catch-up: the relay covers it.
- Polling: every 5 s in `DepotOnly`, every 20 s with peers; failures back off to 5 min.
  `EngineEvent::DepotStatusChanged { space, status }` (flip-only) drives the app's line.
- If the relay is down in `DepotAndPeers`, nothing changes for members online together.
  Frames that could not be uploaded stay queued in memory and are retried.

## 6. Pruning

Every 6 h (first 2 min after start) a client plans a prune (`plan_prune`, pure):

- a frame file is deleted once every CURRENT roster device's ack covers it, or once it is
  older than the retention (server clock);
- an empty run folder is deleted after a 1-day grace (never our own run);
- the ack file of a device that is no longer in the roster is deleted after the retention.

Deletions race harmlessly: a missing file is treated as settled by readers.

## 7. Trust

The relay is never trusted for authority or integrity beyond what MLS gives: a frame from
it is processed exactly like one from gossip (MLS decrypt, sender binding, roles gate).
A malicious or broken server can withhold, delay, replay or delete files (liveness only),
and can see the metadata in §2. Anyone holding the share link can fill or wipe the folder;
that too is liveness only. A member who leaves keeps the link and the old topic key until
a member with Manage space replaces the relay (DEFERRED.md #119).
