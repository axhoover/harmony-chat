//! Identity v2 in the GUI: link codes, the OS keychain ("stay signed in"),
//! the Settings device list (link a new device, revoke one) and the account
//! alerts (this device was signed out; the account forked).
//!
//! Protocol stays in `harmony-runner::link` and the engine; this module only
//! renders and routes.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use dioxus::prelude::*;
use harmony_identity::{IdentityError, SecretStore};
use harmony_runner::link::{open_link, LinkRequest};
use harmony_transport::{LinkCode, NetMode};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::icons::{Icon, IconName};
use crate::state::{AccountAlert, Ui};

/// The scheme + path prefix of a device-link code.
const LINK_PREFIX: &str = "harmony://link/";

/// Encode a link code as `harmony://link/<base64url(postcard)>`.
pub(crate) fn encode_link_code(code: &LinkCode) -> Result<String, String> {
    let bytes = postcard::to_allocvec(code).map_err(|e| e.to_string())?;
    Ok(format!("{LINK_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes)))
}

/// Decode a `harmony://link/...` code (surrounding whitespace ignored).
pub(crate) fn decode_link_code(text: &str) -> Result<LinkCode, String> {
    let body = text
        .trim()
        .strip_prefix(LINK_PREFIX)
        .ok_or_else(|| "That is not a device link code.".to_string())?;
    let bytes = URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|_| "The link code is damaged.".to_string())?;
    postcard::from_bytes(&bytes).map_err(|_| "The link code is damaged.".to_string())
}

// === Stay signed in ===

/// The service name entries live under in the OS secret store.
#[cfg(not(target_os = "ios"))]
const KEYCHAIN_SERVICE: &str = "harmony-chat";

/// Where "stay signed in" keeps its secret.
///
/// - Windows and Linux: the OS secret store (Windows Credential Manager, the Linux Secret
///   Service), through [`KeyringStore`].
/// - macOS: a file in the data folder that only this user can read
///   ([`harmony_identity::FileSecretStore`], `<data dir>/signed-in/`), NOT the Keychain.
///   The Keychain lets an app that is not signed with an Apple-issued certificate in by its
///   code hash, and every update has a new one, so it asked for the keychain password after
///   every update, even after "Always Allow" (the same fix as Alex's FreeTube fork, PR 12).
///   A secret an older build put in the Keychain is moved to the file on the first unlock
///   (one last keychain prompt) and deleted from the Keychain.
/// - iOS: the same file, inside the app's own sandboxed container (the `keyring` crate's
///   iOS store needs a signed app and entitlements; Face ID unlock comes later, docs/ios.md).
///
/// Where no store is available, `get` reports nothing (the password path still works) and
/// `put` fails with a readable error.
pub(crate) struct OsSecretStore;

#[cfg(not(any(target_os = "macos", target_os = "ios")))]
impl SecretStore for OsSecretStore {
    fn put(&self, entry: &str, secret: &[u8; 32]) -> Result<(), IdentityError> {
        KeyringStore.put(entry, secret)
    }

    fn get(&self, entry: &str) -> Result<Option<Zeroizing<[u8; 32]>>, IdentityError> {
        KeyringStore.get(entry)
    }

    fn delete(&self, entry: &str) -> Result<(), IdentityError> {
        KeyringStore.delete(entry)
    }
}

/// The folder "stay signed in" secrets live in on macOS and iOS.
#[cfg(any(target_os = "macos", target_os = "ios"))]
fn signed_in_store() -> Result<harmony_identity::FileSecretStore, IdentityError> {
    crate::paths::data_dir()
        .map(|dir| harmony_identity::FileSecretStore::new(dir.join("signed-in")))
        .ok_or_else(|| IdentityError::Keychain("no data directory".into()))
}

#[cfg(target_os = "macos")]
impl SecretStore for OsSecretStore {
    fn put(&self, entry: &str, secret: &[u8; 32]) -> Result<(), IdentityError> {
        signed_in_store()?.put(entry, secret)
    }

    fn get(&self, entry: &str) -> Result<Option<Zeroizing<[u8; 32]>>, IdentityError> {
        let files = signed_in_store()?;
        if let Some(secret) = files.get(entry)? {
            return Ok(Some(secret));
        }
        // Saved by an older build: read it from the Keychain once (this asks for the
        // keychain password one last time), keep it in the file, and drop the Keychain
        // copy. If the Keychain refuses (e.g. "Deny"), fall back to the password.
        let secret = match KeyringStore.get(entry) {
            Ok(Some(secret)) => secret,
            Ok(None) => return Ok(None),
            Err(e) => {
                tracing::warn!("stay signed in: could not read the old keychain entry: {e}");
                return Ok(None);
            }
        };
        files.put(entry, &secret)?;
        if let Err(e) = KeyringStore.delete(entry) {
            tracing::warn!("stay signed in: could not remove the old keychain entry: {e}");
        }
        Ok(Some(secret))
    }

    fn delete(&self, entry: &str) -> Result<(), IdentityError> {
        signed_in_store()?.delete(entry)?;
        // An entry an older build left in the Keychain (deleting a missing one asks nothing).
        if let Err(e) = KeyringStore.delete(entry) {
            tracing::warn!("stay signed in: could not remove the old keychain entry: {e}");
        }
        Ok(())
    }
}

#[cfg(target_os = "ios")]
impl SecretStore for OsSecretStore {
    fn put(&self, entry: &str, secret: &[u8; 32]) -> Result<(), IdentityError> {
        signed_in_store()?.put(entry, secret)
    }

    fn get(&self, entry: &str) -> Result<Option<Zeroizing<[u8; 32]>>, IdentityError> {
        signed_in_store()?.get(entry)
    }

    fn delete(&self, entry: &str) -> Result<(), IdentityError> {
        signed_in_store()?.delete(entry)
    }
}

/// The OS secret store through `keyring-core` (macOS Keychain, Windows Credential
/// Manager, the Linux Secret Service). On macOS only old entries are read and removed.
#[cfg(not(target_os = "ios"))]
struct KeyringStore;

#[cfg(not(target_os = "ios"))]
fn keychain_err(e: keyring_core::Error) -> IdentityError {
    IdentityError::Keychain(e.to_string())
}

#[cfg(not(target_os = "ios"))]
impl SecretStore for KeyringStore {
    fn put(&self, entry: &str, secret: &[u8; 32]) -> Result<(), IdentityError> {
        os_keyring::entry(KEYCHAIN_SERVICE, entry)
            .map_err(keychain_err)?
            .set_secret(secret)
            .map_err(keychain_err)
    }

    fn get(&self, entry: &str) -> Result<Option<Zeroizing<[u8; 32]>>, IdentityError> {
        let entry = match os_keyring::entry(KEYCHAIN_SERVICE, entry) {
            Ok(entry) => entry,
            // No secret store on this system: behave as "not signed in".
            Err(keyring_core::Error::NoDefaultStore) => return Ok(None),
            Err(e) => return Err(keychain_err(e)),
        };
        match entry.get_secret() {
            Ok(bytes) => {
                let bytes = Zeroizing::new(bytes);
                let secret: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
                    IdentityError::Keychain("stored secret has the wrong length".into())
                })?;
                Ok(Some(Zeroizing::new(secret)))
            }
            Err(keyring_core::Error::NoEntry) => Ok(None),
            Err(e) => Err(keychain_err(e)),
        }
    }

    fn delete(&self, entry: &str) -> Result<(), IdentityError> {
        let entry = match os_keyring::entry(KEYCHAIN_SERVICE, entry) {
            Ok(entry) => entry,
            Err(keyring_core::Error::NoDefaultStore) => return Ok(()),
            Err(e) => return Err(keychain_err(e)),
        };
        match entry.delete_credential() {
            Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
            Err(e) => Err(keychain_err(e)),
        }
    }
}

/// Each OS's secret store behind `keyring-core`, chosen once per process (what the
/// `keyring` 4.x facade did, with the Linux store on zbus 6).
#[cfg(not(target_os = "ios"))]
mod os_keyring {
    use std::sync::LazyLock;

    use keyring_core::{Entry, Error, Result};

    /// Whether this OS's store could be opened, set as the default the first time.
    static STORE: LazyLock<Result<()>> = LazyLock::new(set_default_store);

    fn set_default_store() -> Result<()> {
        #[cfg(target_os = "macos")]
        let store = apple_native_keyring_store::keychain::Store::new()?;
        #[cfg(target_os = "windows")]
        let store = windows_native_keyring_store::Store::new()?;
        #[cfg(all(
            unix,
            not(any(target_os = "macos", target_os = "ios", target_os = "android"))
        ))]
        let store = zbus_secret_service_keyring_store::Store::new()?;
        #[cfg(any(
            target_os = "macos",
            target_os = "windows",
            all(
                unix,
                not(any(target_os = "macos", target_os = "ios", target_os = "android"))
            )
        ))]
        {
            keyring_core::set_default_store(store);
            Ok(())
        }
        #[cfg(not(any(
            target_os = "macos",
            target_os = "windows",
            all(
                unix,
                not(any(target_os = "macos", target_os = "ios", target_os = "android"))
            )
        )))]
        Err(Error::NoDefaultStore)
    }

    /// The entry `user` of `service` in the OS store, or `NoDefaultStore` when this
    /// system has none (no Secret Service running, say).
    pub(super) fn entry(service: &str, user: &str) -> Result<Entry> {
        if STORE.is_err() {
            return Err(Error::NoDefaultStore);
        }
        Entry::new(service, user)
    }
}

// === Settings: devices ===

/// Where the "link a new device" flow on an existing device is.
#[derive(Clone, PartialEq)]
enum LinkPhase {
    Idle,
    Dialing,
    /// Waiting for the user to compare numbers.
    Confirm {
        number: String,
        label: String,
    },
    Sending,
    Done(String),
    Failed(String),
}

/// The first 4 bytes of a device's id, as hex (the id is a hash of its key).
fn short_id(id: &harmony_core_types::DeviceId) -> String {
    id.0[..4].iter().map(|b| format!("{b:02x}")).collect()
}

/// Settings → Devices & sign-in: this account's devices, link a new one, revoke one.
/// Rendered inside the section's block (no heading of its own).
#[component]
pub(crate) fn DevicesSection() -> Element {
    let ui = use_context::<Ui>();
    let Some(session) = ui.session.read().clone() else {
        return rsx! {};
    };
    // Re-read whenever the account changes (a link, a revoke, a peer's record).
    let rev = *ui.devices_rev.read();
    let devices = {
        let handle = session.handle.clone();
        use_resource(move || {
            let handle = handle.clone();
            async move {
                let _ = rev;
                handle.devices().await.ok()
            }
        })
    };
    let mut code_text = use_signal(String::new);
    let mut phase = use_signal(|| LinkPhase::Idle);
    let mut confirm_tx: Signal<Option<oneshot::Sender<bool>>> = use_signal(|| None);
    let mut revoke_target: Signal<Option<(harmony_core_types::SignatureKey, String)>> =
        use_signal(|| None);
    let mut revoke_error = use_signal(String::new);

    let start_link = {
        let handle = session.handle.clone();
        move |_| {
            let code = match decode_link_code(&code_text.peek()) {
                Ok(code) => code,
                Err(message) => {
                    phase.set(LinkPhase::Failed(message));
                    return;
                }
            };
            let handle = handle.clone();
            let settings = ui.settings.peek().clone();
            let mut devices_rev = ui.devices_rev;
            phase.set(LinkPhase::Dialing);
            spawn(async move {
                let request: LinkRequest = match open_link(NetMode::from_env(), &code).await {
                    Ok(request) => request,
                    Err(e) => {
                        phase.set(LinkPhase::Failed(format!("Could not link: {e}")));
                        return;
                    }
                };
                let (tx, rx) = oneshot::channel();
                confirm_tx.set(Some(tx));
                phase.set(LinkPhase::Confirm {
                    number: request.confirmation(),
                    label: request.label().to_string(),
                });
                if !rx.await.unwrap_or(false) {
                    request.reject().await;
                    phase.set(LinkPhase::Idle);
                    return;
                }
                phase.set(LinkPhase::Sending);
                let settings_json = serde_json::to_vec(&settings).unwrap_or_default();
                let label = request.label().to_string();
                match request.approve(&handle, settings_json).await {
                    Ok(()) => {
                        code_text.set(String::new());
                        phase.set(LinkPhase::Done(format!("Linked “{label}”.")));
                    }
                    Err(e) => phase.set(LinkPhase::Failed(format!("Linking failed: {e}"))),
                }
                *devices_rev.write() += 1;
            });
        }
    };
    let mut answer = move |ok: bool| {
        if let Some(tx) = confirm_tx.write().take() {
            let _ = tx.send(ok);
        }
    };

    let list = devices.read().clone().flatten();
    let current = phase.read().clone();
    rsx! {
        div { class: "devices-body",
            p { class: "settings-hint",
                "Every device listed here signs in as you. Linking a device gives it your account, your spaces and their history."
            }
            match list {
                None => rsx! { p { class: "settings-hint", "Loading…" } },
                Some(own) => rsx! {
                    for device in own.devices.clone() {
                        div { class: "settings-row", key: "{short_id(&device.device_id)}",
                            label {
                                if device.label.is_empty() { "Unnamed device" } else { "{device.label}" }
                                div { class: "settings-hint mono", "{short_id(&device.device_id)}" }
                            }
                            if device.device_key == own.this_device {
                                span { class: "settings-hint", "This device" }
                            } else if own.holds_root {
                                button {
                                    class: "btn-ghost",
                                    onclick: {
                                        let key = device.device_key.clone();
                                        let label = device.label.clone();
                                        move |_| {
                                            revoke_error.set(String::new());
                                            revoke_target.set(Some((key.clone(), label.clone())));
                                        }
                                    },
                                    "aria-label": "Remove {device.label}",
                                    "Remove"
                                }
                            }
                        }
                    }
                    if own.holds_root {
                        div { class: "settings-row",
                            label {
                                "Link a new device"
                                div { class: "settings-hint",
                                    "On the new device choose “Link to an existing account”, then paste its code here."
                                }
                            }
                        }
                        div { class: "connstr",
                            input {
                                r#type: "text",
                                placeholder: "harmony://link/…",
                                "aria-label": "Link code from your new device",
                                value: "{code_text}",
                                autocomplete: "off",
                                spellcheck: false,
                                oninput: move |e| code_text.set(e.value()),
                            }
                            button {
                                class: "btn-accent",
                                disabled: !matches!(current, LinkPhase::Idle | LinkPhase::Done(_) | LinkPhase::Failed(_)),
                                onclick: start_link,
                                "Link"
                            }
                        }
                    } else {
                        p { class: "settings-hint",
                            "This device cannot link or remove devices (it does not hold the account key)."
                        }
                    }
                },
            }
            match current {
                LinkPhase::Idle => rsx! {},
                LinkPhase::Dialing => rsx! { p { class: "settings-hint", "Connecting to the new device…" } },
                LinkPhase::Confirm { number, label } => rsx! {
                    div { class: "link-confirm",
                        p { "Does “{label}” show this number?" }
                        div { class: "link-number mono", "{number}" }
                        div { class: "modal-actions",
                            button { class: "btn-ghost", onclick: move |_| answer(false), "No, cancel" }
                            button { class: "btn-accent", onclick: move |_| answer(true), "Yes, link it" }
                        }
                    }
                },
                LinkPhase::Sending => rsx! { p { class: "settings-hint", "Sending your account and history…" } },
                LinkPhase::Done(message) => rsx! { p { class: "settings-hint", "{message}" } },
                LinkPhase::Failed(message) => rsx! { div { class: "gate-error", role: "alert", "{message}" } },
            }
        }
        if let Some((key, label)) = revoke_target.read().clone() {
            div { class: "modal-scrim", onclick: move |_| revoke_target.set(None),
                div {
                    class: "modal",
                    id: "revoke-dialog",
                    role: "alertdialog",
                    "aria-modal": "true",
                    "aria-labelledby": "revoke-dialog-title",
                    onclick: move |e| e.stop_propagation(),
                    onkeydown: move |e| {
                        if crate::a11y::is_escape(&e) {
                            revoke_target.set(None);
                        }
                    },
                    crate::a11y::FocusScope { id: "revoke-dialog", kind: crate::a11y::ScopeKind::Dialog }
                    h3 { id: "revoke-dialog-title", "Remove “{label}”?" }
                    p { class: "settings-hint",
                        "That device is signed out everywhere: your contacts stop accepting its messages and it is removed from your spaces. It keeps whatever it already downloaded."
                    }
                    div { class: "gate-error", role: "alert", "{revoke_error}" }
                    div { class: "modal-actions",
                        button { class: "btn-ghost", onclick: move |_| revoke_target.set(None), "Cancel" }
                        button {
                            class: "btn-danger",
                            onclick: {
                                let handle = session.handle.clone();
                                let mut devices_rev = ui.devices_rev;
                                move |_| {
                                    let handle = handle.clone();
                                    let key = key.clone();
                                    spawn(async move {
                                        match handle.revoke_device(key).await {
                                            Ok(()) => {
                                                revoke_target.set(None);
                                                *devices_rev.write() += 1;
                                            }
                                            Err(e) => revoke_error.set(format!("Could not remove: {e}")),
                                        }
                                    });
                                }
                            },
                            "Remove device"
                        }
                    }
                }
            }
        }
    }
}

// === Account alerts ===

/// The blocking "this device was signed out" modal and the dismissible
/// "account forked" banner.
#[component]
pub(crate) fn AccountAlertOverlay() -> Element {
    let ui = use_context::<Ui>();
    let Some(alert) = *ui.account_alert.read() else {
        return rsx! {};
    };
    let mut erasing = use_signal(|| false);
    let mut error = use_signal(String::new);
    match alert {
        AccountAlert::SignedOut => rsx! {
            div { class: "modal-scrim",
                div {
                    class: "modal",
                    id: "signed-out-dialog",
                    role: "alertdialog",
                    "aria-modal": "true",
                    "aria-labelledby": "signed-out-dialog-title",
                    crate::a11y::FocusScope { id: "signed-out-dialog", kind: crate::a11y::ScopeKind::Dialog }
                    h3 { id: "signed-out-dialog-title", "This device was signed out" }
                    p { class: "settings-hint",
                        "Another of your devices removed this one from your account. It can no longer send or receive messages as you. Erase it to start over, or link it again from a device you still use."
                    }
                    div { class: "gate-error", role: "alert", "{error}" }
                    div { class: "modal-actions",
                        button {
                            class: "btn-danger",
                            disabled: erasing(),
                            onclick: move |_| {
                                erasing.set(true);
                                let session = ui.session.peek().clone();
                                spawn(async move {
                                    if let Some(session) = session {
                                        session.handle.shutdown().await;
                                    }
                                    match crate::wipe_data_dir().await {
                                        Ok(()) => std::process::exit(0),
                                        Err(message) => {
                                            error.set(message);
                                            erasing.set(false);
                                        }
                                    }
                                });
                            },
                            if erasing() { "Erasing…" } else { "Erase this device and quit" }
                        }
                    }
                }
            }
        },
        AccountAlert::Forked => rsx! {
            div { class: "update-banner", role: "alert",
                span { class: "update-banner-icon", "aria-hidden": "true", Icon { name: IconName::AlertTriangle, size: 18 } }
                span { class: "update-banner-text",
                    "Your account was recovered on two devices at once. If you did not do this, recover it again with your recovery phrase."
                }
                button {
                    class: "update-banner-dismiss",
                    title: "Dismiss",
                    "aria-label": "Dismiss warning",
                    onclick: move |_| ui.account_alert.clone().set(None),
                    Icon { name: IconName::X, size: 16 }
                }
            }
        },
    }
}

/// Settings → Account: sign out of "stay signed in" on this device.
#[component]
pub(crate) fn SignOutRow() -> Element {
    let mut error = use_signal(String::new);
    rsx! {
        div { class: "settings-row",
            label {
                "Sign out"
                div { class: "settings-hint",
                    "Forget “stay signed in” on this device and quit. Your data stays; you will need your password next time."
                }
            }
            button {
                class: "btn-ghost",
                onclick: move |_| {
                    let result = crate::paths::keystore_path()
                        .ok_or_else(|| "No data directory".to_string())
                        .and_then(|path| harmony_identity::Keystore::open(path).map_err(|e| e.to_string()))
                        .and_then(|locked| locked.forget_keychain(&OsSecretStore).map_err(|e| e.to_string()));
                    match result {
                        Ok(()) => std::process::exit(0),
                        Err(message) => error.set(message),
                    }
                },
                "Sign out and quit"
            }
        }
        div { class: "gate-error", role: "alert", "{error}" }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use harmony_transport::PeerAddr;

    #[test]
    fn link_codes_round_trip_and_reject_junk() {
        let code = LinkCode {
            addr: PeerAddr {
                endpoint_pubkey: [3; 32],
                direct_addrs: vec!["127.0.0.1:4433".parse().unwrap()],
                relay_url: None,
            },
            secret: [9; 32],
        };
        let text = encode_link_code(&code).unwrap();
        assert!(text.starts_with("harmony://link/"));
        assert_eq!(decode_link_code(&format!("  {text}\n")).unwrap(), code);
        assert!(decode_link_code("harmony://join/abc").is_err());
        assert!(decode_link_code("harmony://link/!!!").is_err());
        assert!(decode_link_code("harmony://link/AAAA").is_err());
    }
}
