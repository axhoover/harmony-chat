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
  fail) or `DepotOnly` (chat frames go only through the relay while it works; presence and
  typing signals and joins still go peer to peer, and while the relay FAILS everything falls
  back to peers, see §5).
- `retention_days` (1 to 365, default 30): files older than this are deleted even if a
  member never read them, EXCEPT files holding a commit (§6).
- `max_mb` (16 to 65 536, default 512): the size cap for MESSAGES (§6).
- `media_mb` (0 to 65 536, default 1024): the FILE BUFFER's budget, apart from the message
  cap (§9). `0` keeps files peer to peer only.
- `media_file_mb` (1 to 300, default 100, at most `media_mb`): the largest file that goes
  through the relay; bigger files travel only peer to peer.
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
member identities, or which tag belongs to whom. See DEFERRED.md #120 for the metadata
that remains.

## 3. Layout

```
<root>/harmony-relay.txt                     plain note (what this folder is)
<root>/<space tag>/w/<run>/<seq:016x>.hd     sealed FrameFile { writer, frames }
<root>/<space tag>/a/<device tag>.hd         sealed AckFile { device, cursors, media, updated_ms }
<root>/<space tag>/m/<file tag>.hd           sealed MediaManifest { hash, size } (§9)
<root>/<space tag>/m/<file tag>-<idx>.hd     sealed chunk idx of a buffered file (§9)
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
   store-and-forward. A reader never fetches its own files.
5. **The folder is the sequencer while it works** (docs/sync-model.md D2). The runner tells
   the engine whenever the relay is healthy (`Engine::set_commit_sequencer`); then commits
   from gossip and catch-up are ignored, so every member applies the folder's winner. Our
   own uploaded commits are handed back to the engine with their stored time and compete
   like anyone's: when the folder picks ours it is final (the settle timer never finalizes
   it), and when it picks another we adopt that one even if ours has the lower hash
   (`relay::adopt_sequenced`). While the relay fails, commits follow the gossip rule again.

Residual: a competing commit stored AFTER the window (a member offline for a long time
whose commit was staged on an old epoch) is stale and dropped; its author re-originates
on the new epoch. This is the same boundary as CLAUDE.md "Deferred boundary" (#6).

## 5. Runner behaviour

- Every `TAG_LIVE` frame is queued for upload. With a relay, a successful upload is what
  confirms a send (`MessageSent`), so a lone member's message is "sent" once it is in the
  folder. The job reports the upload the moment it lands (`Internal::DepotUploaded`),
  before it goes on to list, fetch, ack and prune, which can take a while on a slow server.
  While the space's relay works, the app labels an unsent message "Sending to the relay…"
  rather than "Waiting for a peer" (`status::send_path`). In `DepotOnly` the frame is not gossiped, and catch-up requests (`TAG_RELAY`)
  are not made.
- While the relay is healthy (an OK in the last 120 s) or in `DepotOnly`, the runner skips
  the periodic gossip catch-up: the relay covers it.
- Polling: every 5 s in `DepotOnly`, every 20 s with peers; failures back off to 5 min.
  `EngineEvent::DepotStatusChanged { space, status }` (flip-only) drives the app's line.
- If the relay is down in `DepotAndPeers`, nothing changes for members online together.
  Frames that could not be uploaded stay queued in memory and are retried.
- While the relay FAILS (down, refused, full, or its link was deleted), `DepotOnly` behaves
  like `DepotAndPeers`: chat frames are gossiped too and peer-to-peer catch-up runs. That
  is how a member who was offline while the link was replaced learns the new one: it
  catches up from any member online at the same time, applies the commit that changed
  the context, and moves to the new link.

## 6. Pruning and the size cap

Every 6 h (first 2 min after start), and at once when an upload was refused at the cap,
a client plans a prune (`plan_prune`, pure) and carries it out (`DepotClient::prune_folder`):

- a frame file is deleted once every CURRENT roster device's ack covers it;
- a file older than the retention (server clock) is deleted too, UNLESS it holds a
  commit. A device that was away longer than the retention still needs every commit to
  follow the group from its old epoch to the current one: without them it could never
  decrypt anything again. So the pruner OPENS each expired, unread file (at most 64 per
  prune, remembering the answer) and keeps the ones that hold a commit
  (`depot_frame_is_commit`, from the MLS framing) until every roster device has read
  them. The returning device then misses the old MESSAGES (their files are gone) but
  rejoins the conversation. A device that never returns keeps commit files pinned until
  it is removed from the space (or the cap needs the room);
- over the size cap (`max_mb`), the oldest files go first, commit files last, until the
  folder fits. The cap wins over the pins: a full relay helps nobody;
- a file larger than any client writes (4 MiB) and anything in a run folder that is not a
  frame file are deleted at once (readers skip them);
- an empty run folder is deleted after a 1-day grace (never our own run);
- the ack file of a device that is no longer in the roster is deleted after the retention.

A writer refuses an upload that would take the folder past the cap (the last listing's
size plus the file): it prunes in the same exchange and tries once more. If the folder is
still full, the send shows "the relay folder is full" and stays queued, and the space falls
back to peers (§5). The cap holds honest and buggy clients to a size; it cannot stop
someone who holds the link and writes with another tool. For that, give the share's
owner account a Nextcloud quota (or use a dedicated Nextcloud user for relays).

Deletions race harmlessly: a missing file is treated as settled by readers.

## 7. Trust and threat model

The relay is never trusted for authority or integrity beyond what MLS gives: a frame from
it is processed exactly like one from gossip (MLS decrypt, sender binding, roles gate).

**The server operator** (whoever runs the Nextcloud) can withhold, delay, replay or delete
files (liveness only) and sees the metadata in §2. It cannot read or forge messages.

**Anyone holding the share link** (every member, and anyone a member passes it to) can list,
download, add, change and delete files in that one folder. What they get depends on what
else they hold:

| | A stranger with only the link | A member who LEFT or was REMOVED (link + old topic key) |
|---|---|---|
| Read messages sent after they left | no | **no**: those are MLS-encrypted to epochs they are not in |
| Read messages from before they left | no | only what they could already read as a member |
| Open the outer seal (see frame boundaries, which file is an ack) | no | yes (the topic key does not change on removal today) |
| See folder names, file sizes and timing | yes | yes |
| Forge a message or a membership change | no | no (MLS signatures and the roles gate) |
| Delete or overwrite files, fill the folder | **yes** | **yes** |
| Reach anything outside that folder | no | no |

So removing someone from a space protects the CONTENT of everything after, as it always
did, but NOT the relay's AVAILABILITY: a removed member keeps a working link and can
disrupt the relay (delete pending files so members who were offline miss them, or fill
the folder until uploads stop) and keep watching its traffic pattern. Members online
together still reach each other peer to peer, and a relay that fails makes even Relay only
fall back to peers (§5), so the worst case is losing the "nobody needs to be online at the
same time" convenience, not messages between members who meet.

To close it by hand today: in Nextcloud, make a NEW share link for the SAME folder (its
files stay), delete the old link, and paste the new link in Space settings → Relay. A
member who can manage the space gets a feed line saying so whenever someone leaves or is
removed from a space with a relay. Members who were offline during the change cannot use
the old link any more; they learn the new one from the first member they meet online (§5).

Rotating automatically is future work (DEFERRED.md #120): it needs either the Nextcloud
sharing API with an account credential (which this design refuses to put in a space) or
an owner's device acting on removal, and a per-epoch key for the outer seal so a removed
member also loses the frame boundaries.

## 8. Joining through the relay

Without a relay, a newcomer needs one listed member online at the same time to be
admitted (DEFERRED.md #8). With one, the join request and the Welcome wait in the folder.

**The invite.** An invite link (version 3) may carry the space's relay link
(`DepotAccess`: URL and login, never the space's settings). The invite dialog includes it
by default when the space has a relay, with a switch to leave it out (Alex, 2026-12-23).
The joiner checks it like a space's relay (`DepotAccess::validate`: https, never a
Nextcloud account URL) and drops it if it fails.

**The join folder.** Each invite has its own folder at the relay root,
`<join tag>/{r,c,s,w}/<request>.hd`, where every name and the seal key derive from the space
id AND the invite's key id (`harmony_depot::join::JoinKeys`). The joiner has both from its
link; members have both from the space context. A join tag looks like a space folder, so
the folder stays "dedicated", and the joiner runs the same dedicated-folder check before
its first write.

1. The joiner writes its request (`r/`): its KeyPackage, the invite proof over it, and the
   name and note an approving member sees. The request id is a keyed hash of the
   KeyPackage, so the joiner's re-sends (the same persisted KeyPackage) keep one name. It
   keeps asking its direct contacts too; whichever path admits it first wins.
2. Every member whose relay works scans the folders of the space's live invites (every
   30 s in Relay only mode, every minute with peers) and runs a request through the SAME
   checks as a direct one: `Engine::admission` now and again when the add is issued, then
   the add commit, which every member authorizes (`authorize_commit`). Waiting for approval
   logs the request in the space once (the first member to leave a `Pending` status) and a
   refusal leaves a `Refused` status.
3. To admit, a member writes a CLAIM (`c/`) with a fresh nonce, waits 5 s, and goes on only
   if its claim is still the one there, so two members polling at once do not both add the
   joiner (the single-concurrent-commit invariant, CLAUDE.md). A claim younger than 10 min
   holds off everyone else; an older one is deleted.
4. Once its add commit finalizes, the member writes the Welcome (`w/`) from its durable
   Welcome mailbox, and rewrites it for the mailbox's 7 days whenever a scan finds the
   request still unanswered.
5. The joiner reads its Welcome, joins (`Engine::join_from_sealed_welcome`), applies the
   state bundle, starts the space's relay link at once (so its first post goes there), and
   deletes everything about its request. Requests and Welcomes older than 7 days, and junk
   that does not open, are deleted by any member.

**What is sealed, and from whom.** Join files are sealed under the invite-derived key, so
the folder's operator and anyone with only the share link learn nothing but sizes and
timing. Everyone who holds the INVITE can open them, so nothing in them may be secret from
an invite holder:

- the request shows the joiner's account and device and its name and note: what the member
  it reaches sees anyway;
- the Welcome is MLS-encrypted to the joiner's KeyPackage;
- the topic key never goes there in the clear: the admitter's engine seals it under an MLS
  exporter of the Welcome's epoch (`"harmony newcomer secret v1"`, `crypto/src/newcomer.rs`),
  which only members of that epoch can derive. The joiner opens it from the joined group
  before anything is persisted and saves it before the group state;
- the state bundle is sealed to the Welcome's epoch, as always;
- a status or a claim carries no authority. A joiner shows a status but never ends its join
  on one; a forged claim only delays the join until it goes stale.

**A Welcome into the wrong group.** A KeyPackage can be welcomed into ANY MLS group, and the
joiner's KeyPackage sits in the join folder, so an invite holder could write a Welcome into
a group of its own that claims to be the space, and the joiner would then post there. The
same holds on the direct path for any contact the joiner asks (checking the Welcome's group
id would not help: a fake group can pick the space id as its group id). So EVERY invite
link carries `topic_check` = BLAKE3 derive-key (`"harmony-chat 2026-12-23 invite topic check
v1"`, topic key ‖ space id) (`harmony_depot::topic_check`, `RunnerHandle::invite_check`,
`JoinTicket::topic_check`), and the joiner accepts a Welcome, from the relay or a direct
one, only if its topic key matches (the runner's `on_welcome` for direct Welcomes;
`Engine::join_from_sealed_welcome`'s check, `EngineError::NotTheInvitedSpace`, for relay
ones); a refused Welcome leaves the join pending. The check reveals nothing about the topic
key, and only someone who knows the key (a member, or a removed member: residual,
DEFERRED.md #120) can build a fake group that passes it. Joins with no invite link (a
private channel's approved invitee, a linked device) carry no check.

**What a leaked invite allows.** Before relay joins, a leaked invite let its holder ask to
join (and be admitted, unless the invite needs approval) and see the space's card. With the
relay link in it, the holder can also do what a removed member can (§7): reach the folder,
delete or fill it, and watch sizes and timing. It still cannot read anything: every file is
sealed under the topic key (which reaches only admitted members) or the invite key (which
protects only join requests), and a Welcome into a group of its own fails the invite's
topic check (above). Revoking the invite stops members from reading its join
folder, but does NOT take back the relay link: if an invite with the relay link leaked,
replace the share link (§7). For a link you post publicly (the Discover list, a domain's
records), turn the switch off.

Residuals are in DEFERRED.md #120.

## 9. Files through the relay

A post carries only a file's `FileRef` (hash, size, name, type); the bytes come from the
sender on demand, peer to peer. With only that, a member who was offline when a file was
sent sees the post but cannot open the file until the sender is online at the same time.
So the relay folder also holds a bounded FILE BUFFER (`harmony_depot::media`, runner
`loop_state/depot_media.rs`).

**Putting a file in.** After a post with a file (or a custom emoji's image) is sent, the
sender's client queues the file if the space's relay takes it (`media_mb > 0` and the file
is at most `media_file_mb`, `DepotConfig::carries_file`). A media job, separate from the
message job so a large upload never holds up messages, cuts it into 3 MiB chunks, seals each
under the space's seal key with its own path as AAD (a chunk cannot move to another file or
position), uploads them, and writes the manifest LAST. The file's tag is a keyed hash of its
content hash, so the server cannot match a buffered file to a known one. A file without a
manifest is an upload in progress; one abandoned for a day is deleted.

**The budget, and what goes first.** Files have their own budget (`media_mb`), apart from
the message cap, so a file can never push out messages or membership changes. When a new
file does not fit, the sender's client deletes the OLDEST buffered files until it does
(`make_room`): recent files are the ones people are about to open, and older ones have had
longer to reach everyone. A file bigger than the budget, or than `media_file_mb`, stays peer
to peer only, so one large video cannot empty the buffer.

**Getting a file out.** Every member's client polls the buffer (every 60 s with peers, 20 s
in Relay only, and at once when a post with a file arrives through the relay) and downloads,
one per job, the buffered files that a LIVE message of the space references and that it does
not hold yet; a file someone clicks goes first. The bytes stream chunk by chunk into the blob
store (`IrohTransport::import_blob_stream`), never whole in memory, with progress shown as for
a peer download.

**Deleting.** Each device's ack file lists the buffered files it holds (`AckFile::media`). A
file goes once every device in the roster lists it, after the retention, or over the budget
(oldest first), whichever comes first (`plan_media`, pure, every hour). After that, the file
still comes from the sender (or any member's direct copy) when they are online.

**Trust.** Anyone with the share link can delete or fill the buffer (availability, §7), and
a former member still holds the seal key, so nothing read from the buffer is trusted: a
client downloads only a hash a live message (or the space's agreed context, for its icon)
references, reads at most the largest file
anyone may send, and keeps the bytes only if their BLAKE3 hash is that reference. A file that
fails the check is deleted from the buffer and left alone for an hour; the post is not
affected. Residuals are in DEFERRED.md #120.
