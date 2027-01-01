# Harmony on iPhone (trial)

This is phase 1 of the iPhone plan: the desktop app, unchanged in protocol and storage,
built for iOS and installed from a Mac with a free Apple account. The phone joins as a new
DEVICE of your account through the normal linking flow (docs/identity.md), so it gets your
spaces and their history from your Mac. Nothing here needs the paid Apple Developer
Program.

## What the trial build does and does not do

- Does: link to your account, show your spaces with the narrow-window layout (space rail
  and channel list in drawers), read and send messages, react, edit, catch up on opening
  (through the space's relay folder, or from any member who is online), stay signed in.
- Direct messages work as on the desktop, in the same drawer: the speech-bubble button at
  the top of the space rail lists your conversations, requests and Note to self. A red
  count on the ☰ button and on the Inbox says when a direct message or a request is
  waiting; the Inbox lists requests first. Tap a conversation's name for the person
  (spaces you share, Block, Delete).
- Voice calls: tap a voice channel to join its call (the first time, iOS asks for the
  microphone). The call plays on the loudspeaker, or on headphones or AirPods when they
  are connected, never on the earpiece. A green strip under the top bar shows the call
  with Mute and Leave, wherever you are in the app. The call keeps going when the screen
  locks or you switch apps (the app stays online until you leave the call).
- Swipes: swipe LEFT on a message to reply to it; swipe RIGHT to go back to the drawer
  (or to close the person panel); swipe left on the open drawer to close it.
- Does not, yet:
  - attach or save files (the buttons do nothing: `rfd` has no iOS backend);
  - show alerts while the app is closed, or OS notifications at all;
  - watch or share a screen (planned, see the iPhone calls study);
  - find peers on the local network by mDNS (raw multicast needs an entitlement Apple
    must grant); internet discovery and the relays still connect you;
  - update itself: rebuild from the Mac instead.
- A free account's install stops opening after 7 days. Rebuilding (step 6 below) renews
  it; the app's data stays, as long as the bundle identifier stays the same.

## One-time setup on the Mac

1. Install **Xcode** from the App Store, open it once, and let it install the iOS
   platform (Xcode → Settings → Components → iOS if it does not offer).
2. Add your Apple account: Xcode → Settings → Accounts → **+** → Apple Account. It shows
   up as "(Personal Team)".
3. In a terminal, from the repository:

   ```sh
   rustup target add aarch64-apple-ios aarch64-apple-ios-sim
   rustup component add llvm-tools        # dx strips with rust-objcopy, which needs its libLLVM
   brew install cmake                     # the vendored libopus (voice codec) builds with cmake
   cargo install dioxus-cli --version 0.7.10 --locked   # must match the dioxus version in crates/app
   ```

   Every build command below also needs these two in the environment. If `xcode-select -p`
   prints `/Library/Developer/CommandLineTools`, the first is how the build finds the iPhone
   SDK without switching your Mac's default with `sudo xcode-select`. dx 0.7.10 does not pass
   `deployment_target` from `Dioxus.toml` to rustc, which then links for iOS 10 and fails on
   `___chkstk_darwin`, so set it here to the same value:

   ```sh
   export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
   export IPHONEOS_DEPLOYMENT_TARGET=17.0
   ```

4. **Make the signing profile once.** `dx` signs with a provisioning profile Xcode made for
   the same bundle identifier (`chat.harmony.app`, in `crates/app/Dioxus.toml`):
   - Plug in the iPhone and unlock it; tap **Trust** on the phone if asked.
   - Xcode → File → New → Project → iOS → App. Product Name `app`, Organization
     Identifier `chat.harmony` (so the bundle identifier reads `chat.harmony.app`), Team
     = your Personal Team. Save it anywhere (it is thrown away afterwards).
     Xcode 27 may skip those fields and make an "Untitled Project": then select the target
     (under TARGETS, not the project), and in **Build Settings** search "bundle identifier"
     and set **Product Bundle Identifier** to `chat.harmony.app`; under **Signing &
     Capabilities** pick your Personal Team.
   - Pick the iPhone as the run destination and press Run (⌘R). The test app itself does
     not have to install: what `dx` needs is the profile, which Xcode writes to
     `~/Library/Developer/Xcode/UserData/Provisioning Profiles/` and which lists the phone.
   - If Xcode says the identifier is not available, use another one that is yours, such
     as `computer.<yourname>.harmony`, in Xcode AND in `crates/app/Dioxus.toml` as
     `identifier = "…"` under `[ios]` (do not change `[bundle] identifier`: the desktop
     updater checks it).
5. **On the iPhone:** Settings → Privacy & Security → **Developer Mode** → on, then
   restart (the switch appears after Xcode has seen the phone). After the first install:
   Settings → General → VPN & Device Management → your Apple account → **Trust**.

## Build and install (and every 7 days)

6. With the phone plugged in and unlocked:

   ```sh
   cd crates/app
   dx serve --platform ios --device --release
   ```

   `--release` matters: the post-quantum crypto is slow in a debug build. The app's log
   prints in this terminal; keep it open while you test.

   **Use `dx build`, then `scripts/ios/finish-app.sh`.** `dx serve` alone gives an app with
   no icon that does not launch on iOS 27:
   - dx 0.7 puts no app icon in an iOS app, so the Home Screen shows a blank one;
   - UIKit refuses to start an app built with the iOS 27 SDK that does not use the scene
     life cycle, and the windowing library under Dioxus (tao 0.34) has none: the app stops
     at once with `SIGTRAP` in `_UIApplicationEvaluateRuntimeIssueForNoSceneLifecycleAdoption`.

   The script adds the Harmony icon (an asset catalog compiled from
   `crates/app/assets/icon-ios-1024.png`), marks the binary as built with the iOS 26 SDK
   (the check applies only to apps built with the new SDK), signs it again with the same
   identity and entitlements, and installs it:

   ```sh
   dx build --platform ios --device --release
   cd ../..
   xcrun devicectl list devices                       # the phone's identifier
   scripts/ios/finish-app.sh <identifier>
   xcrun devicectl device process launch --device <identifier> --console chat.harmony.app
   ```

   The last command shows the app's log; the phone must be unlocked. The SDK relabel is a
   stopgap for the trial: App Store uploads will need the iOS 27 SDK from April 2027, so
   scene support in tao (or a scene delegate of our own) is the real fix.

## The trial checklist

Run it with the Mac app open and signed in to the same account.

1. **First launch:** iOS asks to allow Harmony to find devices on your local network:
   Allow. Choose **Link to an existing account**; a `harmony://link/…` code shows.
2. **Link:** copy the code on the phone, paste it on the Mac (Universal Clipboard) in
   Settings → Devices, check that both show the SAME 6-digit number, confirm on both. The
   phone opens with your spaces and their history; Settings → Devices on the Mac lists it.
3. **Layout:** nothing sits under the notch, the status bar or the home bar. The ☰ button
   opens the spaces and channels; picking a channel closes the drawer. Rotate the phone:
   still nothing cut off.
4. **Typing:** at the bottom of a long channel, tap the composer. The keyboard opens, the
   composer stays visible just above it and the newest message stays visible just above
   the composer. Type "teh " and a lowercase first word: autocorrect fixes the word, the
   first letter is a capital, and the suggestion bar shows words. The Return key reads
   "send" and sends. Send a message; it shows on the Mac at once. The recovery phrase box
   (Recover with phrase) stays uncorrected and lowercase.
5. **Copy:** copy a message's text or an invite link on the phone and paste it on the Mac.
6. **Presence:** go to the Home Screen on the phone. Within a few seconds the Mac shows
   you offline; open Harmony again and you are online again.
7. **Catch up:** swipe Harmony away on the phone. Send three messages from the Mac. Open
   Harmony on the phone again: all three arrive, in order, within a few seconds (in a
   space with a relay folder, even if the Mac has quit by then).
8. **Stay signed in:** with "Stay signed in" checked at unlock, quit and reopen: no
   password asked.
9. **Direct messages:** from the Mac (or a second account in a shared space) send the
   phone's account a message request. The phone's ☰ button and Inbox show a red count;
   the Inbox lists "wants to message you"; tap it, then Accept. Reply from the phone; it
   shows on the Mac. Tap the person's name at the top: their panel slides in (Block,
   Delete). Open Note to self from the drawer and write a note: it shows on the Mac's
   Note to self too.
10. **Swipes:** in a conversation, swipe a message to the left: "Replying to …" shows
    above the keyboard. Swipe right anywhere in the feed: the drawer opens; swipe left on
    it: it closes. Scrolling up and down must never open the drawer or start a reply.
11. **Voice call:** with the Mac in a space's voice channel ("General" under the
    channels), tap that channel on the phone. iOS asks for the microphone the first time:
    Allow. The phone joins at once; both sides hear each other, the phone on its
    loudspeaker. The green strip shows the channel and "2 here"; Mute on the strip mutes
    (the Mac stops hearing you), Leave ends the call. Plug in headphones or connect
    AirPods: the call moves to them, with their microphone. Lock the phone mid-call: the
    call keeps going and the Mac still shows you online. Unlock, tap Leave, go to the
    Home Screen: the Mac shows you offline. If you said no to the microphone: the call still joins (you can listen) and a
    notice says where to allow it.
12. **After a day closed:** leave the phone app closed for a day while the space is used,
   then open it. Everything arrives and you can send.

Please note anything that looks wrong (a screenshot helps) and any `ERROR` or `WARN`
lines from the terminal.

## How the build differs from the desktop

| Desktop | iPhone build |
| --- | --- |
| `rfd` file dialogs | `file_dialog` stand-in that picks nothing (phase 2: the system picker) |
| `arboard` clipboard | The webview's clipboard |
| OS secret store / macOS file for "stay signed in" | A file in the app's own container, as on macOS (phase 2: Face ID) |
| `notify-rust` notifications | None (phase 2 and the alerts design) |
| In-app updates | Off: the update check returns at once |
| mDNS local discovery | Off |
| Online while the app runs | Offline as soon as the app leaves the screen: the page's `visibilitychange` calls `RunnerHandle::set_foreground(false)`, which says goodbye on every space and holds the heartbeats until the app is back. In a call it stays online (the `audio` background mode keeps the app running) and says goodbye when the call ends |
| Audio devices: no setup | `media-cpal`'s `ios_session.rs` puts the `AVAudioSession` in `PlayAndRecord` / `VoiceChat` with `DefaultToSpeaker` + `AllowBluetoothHFP` while a call is open (its default category cannot record: cpal then fails with "channel count must be at least 1"), and the app asks for the microphone before joining |
| Window sizes | Ignored; an edge-to-edge viewport, `data-platform="ios"` CSS for the safe area and keyboard (`assets/main.css`, end) |
| Mouse and keyboard | Also touch: `touch.rs` adds the swipes (they press the existing Reply, ☰ and drawer-scrim buttons), and rows are at least 44 pt tall |

CI's `ios` job runs clippy for `aarch64-apple-ios` on every pull request, so a change
that breaks the iPhone build is caught there. Nothing in CI links, signs or runs the app.
