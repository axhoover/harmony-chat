//! Device linking, both halves (identity v2, docs/identity.md §6.2–6.3).
//!
//! The NEW device starts a [`NewDeviceLink`] (a fresh device key plus a
//! single-use link endpoint) and shows its [`LinkCode`]. The EXISTING device
//! enters the code: [`open_link`] dials it and reads the new device's offer
//! (its public key and label). Both screens show the same confirmation number.
//!
//! When the existing device's user confirms, [`LinkRequest::approve`] certifies
//! the key through the runner (which announces the updated record on every
//! channel), then sends the grant: the record, the root (decision D1), the
//! username, the channel list with this device's address as the bootstrap, the
//! caller's opaque settings blob, and the channels' history (decision D2).
//!
//! The new device's user confirms the same number before
//! [`LinkingDevice::receive`] is trusted: the number is derived from both
//! endpoint ids, so a third party that dialed with a stolen code shows a
//! different one. [`LinkedAccount::finish`] then writes the keystore; the caller
//! imports the history into the store before building the engine and joins each
//! channel through the normal KeyPackage → Welcome flow, bootstrapping from the
//! existing device.
//!
//! Avatar and file BYTES are not carried (they never propagate; the new device
//! fetches them on demand like any member).

use harmony_account::AccountRecord;
use harmony_core_types::{ChannelId, Message, SignatureKey};
use harmony_identity::{Keystore, PendingDevice, RootGrant};
use harmony_store::MessageLog;
use harmony_transport::{
    dial_link, LinkCode, LinkListener, LinkSession, NetMode, PeerAddr, LINK_CODE_TTL,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{RunnerError, RunnerHandle};

/// Target size of one history chunk on the link (well under
/// [`harmony_transport::MAX_LINK_MESSAGE_BYTES`]).
const HISTORY_CHUNK_BYTES: usize = 1024 * 1024;

/// Every message on a link, in order: `Offer` (new → existing), then `Grant`,
/// zero or more `History`, `Done` (existing → new).
#[derive(Serialize, Deserialize)]
enum LinkMessage {
    Offer {
        device_key: SignatureKey,
        label: String,
    },
    Grant {
        record: Vec<u8>,
        root: Option<(u32, [u8; 32])>,
        username: String,
        channels: Vec<ChannelId>,
        bootstrap: PeerAddr,
        settings: Vec<u8>,
    },
    History(Vec<Message>),
    Done,
    /// The existing device's user cancelled.
    Rejected,
}

fn encode(message: &LinkMessage) -> Result<Zeroizing<Vec<u8>>, RunnerError> {
    postcard::to_allocvec(message)
        .map(Zeroizing::new)
        .map_err(|e| RunnerError::Link(format!("encode: {e}")))
}

fn decode(bytes: &[u8]) -> Result<LinkMessage, RunnerError> {
    postcard::from_bytes(bytes).map_err(|e| RunnerError::Link(format!("malformed message: {e}")))
}

// === The existing device ===

/// A new device asking to be linked, waiting on this device's user.
#[derive(Debug)]
pub struct LinkRequest {
    session: LinkSession,
    device_key: SignatureKey,
    label: String,
}

/// Dial a link code and read the new device's offer.
pub async fn open_link(net: NetMode, code: &LinkCode) -> Result<LinkRequest, RunnerError> {
    let mut session = dial_link(net, code).await?;
    let first = session.recv().await?;
    match decode(&first)? {
        LinkMessage::Offer { device_key, label } => Ok(LinkRequest {
            session,
            device_key,
            label,
        }),
        _ => {
            session.close().await;
            Err(RunnerError::Link("expected the device's offer".to_string()))
        }
    }
}

impl LinkRequest {
    /// The 6-digit number to compare with the new device's screen.
    pub fn confirmation(&self) -> String {
        self.session.confirmation()
    }

    /// The name the new device gave itself.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// The new device's public key.
    pub fn device_key(&self) -> SignatureKey {
        self.device_key.clone()
    }

    /// The user confirmed the numbers match: certify the device, then send it
    /// the account, the channel list, `settings` and every channel's history.
    pub async fn approve(
        mut self,
        runner: &RunnerHandle,
        settings: Vec<u8>,
    ) -> Result<(), RunnerError> {
        let grant = runner
            .certify_device(self.device_key.clone(), self.label.clone())
            .await?;
        let channels = runner.channels().await?;
        let message = LinkMessage::Grant {
            record: grant.record,
            root: grant.root.as_ref().map(|g| (g.seq, *g.seed)),
            username: grant.username,
            channels: channels.clone(),
            bootstrap: runner.local_peer_addr(),
            settings,
        };
        self.session.send(&encode(&message)?).await?;
        drop(message);
        for channel in channels {
            let history = runner.history(channel).await?;
            for chunk in history_chunks(history)? {
                self.session
                    .send(&encode(&LinkMessage::History(chunk))?)
                    .await?;
            }
        }
        self.session.send(&encode(&LinkMessage::Done)?).await?;
        self.session.close().await;
        Ok(())
    }

    /// The user cancelled (the numbers differ, or they changed their mind).
    pub async fn reject(mut self) {
        if let Ok(bytes) = encode(&LinkMessage::Rejected) {
            let _ = self.session.send(&bytes).await;
        }
        self.session.close().await;
    }
}

/// Split `history` into chunks of about [`HISTORY_CHUNK_BYTES`], keeping order.
fn history_chunks(history: Vec<Message>) -> Result<Vec<Vec<Message>>, RunnerError> {
    let mut chunks = Vec::new();
    let mut current = Vec::new();
    let mut size = 0usize;
    for message in history {
        let len = postcard::to_allocvec(&message)
            .map_err(|e| RunnerError::Link(format!("encode: {e}")))?
            .len();
        if size + len > HISTORY_CHUNK_BYTES && !current.is_empty() {
            chunks.push(std::mem::take(&mut current));
            size = 0;
        }
        size += len;
        current.push(message);
    }
    if !current.is_empty() {
        chunks.push(current);
    }
    Ok(chunks)
}

// === The new device ===

/// The new device's half before anyone has dialed: show [`Self::code`].
#[derive(Debug)]
pub struct NewDeviceLink {
    listener: LinkListener,
    device: PendingDevice,
    label: String,
}

impl NewDeviceLink {
    /// Generate this device's key and open a single-use link endpoint.
    pub async fn start(net: NetMode, label: String) -> Result<Self, RunnerError> {
        Ok(Self {
            listener: LinkListener::bind(net).await?,
            device: PendingDevice::generate(),
            label,
        })
    }

    /// The code to show (encode it as text / a QR code).
    pub fn code(&self) -> LinkCode {
        self.listener.code()
    }

    /// Wait for the existing device to dial (up to [`LINK_CODE_TTL`]) and send
    /// it our offer.
    pub async fn connected(self) -> Result<LinkingDevice, RunnerError> {
        let mut session = self.listener.accept(LINK_CODE_TTL).await?;
        let offer = LinkMessage::Offer {
            device_key: self.device.public_key(),
            label: self.label,
        };
        session.send(&encode(&offer)?).await?;
        Ok(LinkingDevice {
            session,
            device: self.device,
        })
    }
}

/// Connected to a device that proved the code; the user compares numbers.
#[derive(Debug)]
pub struct LinkingDevice {
    session: LinkSession,
    device: PendingDevice,
}

impl LinkingDevice {
    /// The 6-digit number to compare with the existing device's screen.
    pub fn confirmation(&self) -> String {
        self.session.confirmation()
    }

    /// Wait for the grant and the history. Call only once the user confirmed
    /// the numbers match.
    pub async fn receive(mut self) -> Result<LinkedAccount, RunnerError> {
        let first = Zeroizing::new(self.session.recv().await?);
        let (record, root, username, channels, bootstrap, settings) = match decode(&first)? {
            LinkMessage::Grant {
                record,
                root,
                username,
                channels,
                bootstrap,
                settings,
            } => (record, root, username, channels, bootstrap, settings),
            LinkMessage::Rejected => {
                self.session.close().await;
                return Err(RunnerError::Link(
                    "the other device cancelled the link".to_string(),
                ));
            }
            _ => {
                self.session.close().await;
                return Err(RunnerError::Link("expected the account grant".to_string()));
            }
        };
        let root = root.map(|(seq, seed)| RootGrant {
            seq,
            seed: Zeroizing::new(seed),
        });
        let record = AccountRecord::from_bytes(&record)
            .map_err(|e| RunnerError::Link(format!("bad account record: {e}")))?;
        let mut history = Vec::new();
        loop {
            let bytes = self.session.recv().await?;
            match decode(&bytes)? {
                LinkMessage::History(chunk) => {
                    // Only channels the grant named; anything else is dropped.
                    history.extend(chunk.into_iter().filter(|m| channels.contains(&m.channel)));
                }
                LinkMessage::Done => break,
                _ => {
                    self.session.close().await;
                    return Err(RunnerError::Link("unexpected message".to_string()));
                }
            }
        }
        self.session.close().await;
        Ok(LinkedAccount {
            device: self.device,
            record,
            root,
            username,
            channels,
            bootstrap,
            settings,
            history,
        })
    }
}

/// Everything the existing device sent, not yet written anywhere.
pub struct LinkedAccount {
    device: PendingDevice,
    record: AccountRecord,
    root: Option<RootGrant>,
    username: String,
    channels: Vec<ChannelId>,
    bootstrap: PeerAddr,
    settings: Vec<u8>,
    history: Vec<Message>,
}

impl std::fmt::Debug for LinkedAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkedAccount")
            .field("username", &self.username)
            .field("channels", &self.channels)
            .field("history", &self.history.len())
            .finish_non_exhaustive()
    }
}

/// What the caller does after [`LinkedAccount::finish`]: import `history`
/// (see [`LinkedState::import_history`]), build the engine, then
/// `join_channel(channel, vec![bootstrap])` for each of `channels`.
#[derive(Debug)]
pub struct LinkedState {
    pub channels: Vec<ChannelId>,
    pub bootstrap: PeerAddr,
    pub settings: Vec<u8>,
    pub history: Vec<Message>,
}

impl LinkedState {
    /// Append the transferred history to `store` (idempotent per message).
    pub fn import_history(&self, store: &mut impl MessageLog) -> Result<(), RunnerError> {
        for message in &self.history {
            store
                .append(message.clone())
                .map_err(|e| RunnerError::Link(format!("history import: {e}")))?;
        }
        Ok(())
    }
}

impl LinkedAccount {
    /// The account's username.
    pub fn username(&self) -> &str {
        &self.username
    }

    /// Write this device's keystore at `path`, sealed with `password`. Fails if
    /// the record does not certify this device or the root is not current.
    pub fn finish(
        self,
        path: impl AsRef<std::path::Path>,
        password: &str,
    ) -> Result<(Keystore, LinkedState), RunnerError> {
        let keystore =
            self.device
                .finish(path, self.username, password, &self.record, self.root)?;
        Ok((
            keystore,
            LinkedState {
                channels: self.channels,
                bootstrap: self.bootstrap,
                settings: self.settings,
                history: self.history,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use harmony_core_types::{Content, IdentityId, MessageId, Post, SendTime};
    use harmony_transport::MAX_LINK_MESSAGE_BYTES;

    fn msg(i: u64, len: usize) -> Message {
        Message {
            id: MessageId([i as u8; 32]),
            channel: ChannelId("c".into()),
            author: IdentityId([0; 32]),
            time: SendTime {
                logical: i,
                wall_clock_ms: i,
            },
            content: Content::Post(Post::text("x".repeat(len))),
            lifetime_ms: None,
        }
    }

    #[test]
    fn history_chunks_keep_order_and_bound_size() {
        let history: Vec<_> = (0..10).map(|i| msg(i, 300_000)).collect();
        let chunks = history_chunks(history.clone()).unwrap();
        assert!(chunks.len() > 1);
        let ids = |v: &[Message]| v.iter().map(|m| m.id.clone()).collect::<Vec<_>>();
        assert_eq!(ids(&chunks.concat()), ids(&history));
        for chunk in &chunks {
            assert!(postcard::to_allocvec(chunk).unwrap().len() <= MAX_LINK_MESSAGE_BYTES);
        }
        assert!(history_chunks(Vec::new()).unwrap().is_empty());
    }
}
