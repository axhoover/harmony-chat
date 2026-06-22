DISPATCH — In-app update CHECK v0 (#94): "a newer version is available" banner

== AUTOMATION NOTE (read first) ==
Fresh headless instance run by an orchestrator. Implement, run `cargo xtask ci` to GREEN, then
STOP — no commit/push/git. File-edit + cargo tools only (no web). This is APP-SIDE (`crates/app`)
and the network/banner can't be verified headlessly, so: make the version-COMPARE a PURE,
deterministically-tested helper; keep the network fetch a thin best-effort runtime task; keep it
compiling + clippy-clean (`-D warnings`) + cargo-deny clean; and write a crisp "what a human MUST
verify live" note. If a design point is ambiguous, choose conservatively, implement, note it.

== Scope (v0 — CHECK ONLY, no self-replace) ==
The repo `axhoover/harmony-chat` is now PUBLIC. Add a non-blocking, dismissible "a newer version is
available" banner that appears when the latest GitHub Release tag is newer than the running build.
NO download, NO self-replace, NO packaging/signing (that is the full #94, still deferred — say so in
DEFERRED.md). Read DEFERRED.md #94 (+ #93's PeerVersionAhead banner, whose UI you will mirror).

== Context / seams ==
- `crates/app` is the Dioxus GUI. It already shows a non-blocking, dismissible banner for a
  newer-PEER protocol version (the #93 Compat-M3 `PeerVersionAhead` "a peer is on a newer version —
  update" banner). STUDY that banner (its rsx, its dismiss signal, its CSS class) and MIRROR it for
  this update banner — same look/dismiss behavior, different copy + an external link.
- The app already runs startup async work (`use_future` / `spawn` + `document::eval`); add the
  version check the same way.
- `reqwest` + `rustls` are ALREADY in the lockfile (transitive via iroh). Add `reqwest` as a DIRECT
  dep of `crates/app` with `default-features = false` + features `["rustls-tls", "json"]` (match the
  existing rustls stack — NO native-tls). Because the version is already resolved, this should add
  NO new crates; CONFIRM `cargo deny check advisories bans sources licenses` stays green (if a
  feature pulls something new, adjust features to avoid it).

== Work items ==
1) PURE version-compare helper (the testable core), e.g. in `crates/app/src/helpers.rs`:
   `fn remote_is_newer(local: &str, remote_tag: &str) -> bool`. Parse the dotted numeric core of
   each (tolerate a leading `v`/`V` and ignore any `-prerelease`/`+build` suffix by comparing only
   the leading `major.minor.patch` integers; missing components = 0). Return true only when remote >
   local numerically. Malformed/empty remote → false (never nag on garbage). `local` is
   `env!("CARGO_PKG_VERSION")` at the call site.
2) Best-effort fetch task (app startup): GET
   `https://api.github.com/repos/axhoover/harmony-chat/releases/latest` with headers
   `User-Agent: harmony-chat` (GitHub REQUIRES a UA or 403s) and `Accept: application/vnd.github+json`,
   a short timeout (~10 s). Parse `tag_name` (String) + `html_url` (String) from the JSON. If the
   request fails / times out / 404s (no releases yet) / rate-limits / won't parse → do NOTHING (log
   at debug); NEVER block startup, never surface an error. On success, if `remote_is_newer(...)`,
   store `Some((tag_name, html_url))` in a new app signal (e.g. `Ui.update_available`).
3) Banner UI: when `update_available` is `Some` AND not dismissed, render a non-blocking dismissible
   banner mirroring the PeerVersionAhead one: copy like "harmony {tag} is available — update", a
   link/button opening `html_url` in the user's browser (use the app's existing open-URL path, or a
   small `document::eval('window.open(...)')` / the OS opener already used elsewhere — match how
   existing external links open), and a dismiss "✕" that hides it for the session. If both this and
   the peer-version banner can show, stack/condition them sensibly (don't overlap).
4) Run the check ONCE on app startup (after the session is up). A periodic re-check + a manual
   "check now" button are explicitly out of scope for v0 (note in DEFERRED.md).

== Tests (pure, REQUIRED) ==
`remote_is_newer`: remote newer (0.1.0 vs 0.2.0 → true; 1.2.3 vs 1.2.4 → true), equal → false,
remote older → false, `v` prefix tolerated (`v0.2.0`), differing component counts (`0.2` vs
`0.2.0`), a pre-release suffix on the remote core (`0.2.0-rc1`), and malformed/empty remote → false.
The network fetch is best-effort runtime only — NOT unit-tested (note it).

== Docs ==
DEFERRED.md #94: mark the v0 CHECK shipped (startup GitHub-Releases version check → dismissible
"update available" banner with a link; repo is public). Keep DEFERRED the full self-update (download
+ signature-verify + per-OS packaging/signing self-replace) and the periodic/manual re-check.

== Standards ==
App-side only (`crates/app`) — no engine/runner/wire/protocol change. No unwrap/expect/panic in
non-test code (typed errors / `?` / `if let`); the fetch must be infallible-from-the-user's-view
(swallow errors to a debug log). `cargo deny` MUST stay green (confirm the reqwest direct-dep adds
no new crates). Run `cargo xtask ci` until GREEN, then STOP — leave everything UNCOMMITTED (no git).
NOTE: `cargo xtask ci` now runs tests with `--test-threads=1`; that is intentional (integration-test
serialization) — do not change it.

== Final summary to print ==
Files changed; new symbols (`remote_is_newer`, the fetch task, `Ui.update_available`, the banner);
the reqwest dep line + confirmation `cargo deny` stayed green (no new crates); test names + the
`cargo xtask ci` result; and a CRISP live-check note (the banner appears when a newer GitHub Release
exists — verify by cutting a test release tag higher than the built `CARGO_PKG_VERSION`, or note it
will light up once a real newer release is published; a network failure / no-releases shows nothing).
Plus any conservative choice to double-check (esp. how the external link opens + the deny result).
