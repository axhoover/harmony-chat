//! The epoch-exporter seam (B1) and the RFC 9605 §5.2 `base_key` derivation (B2).
//!
//! [`EpochExporter`] is a thin, INJECTABLE indirection over an MLS group's RFC 9420
//! §8.5 exporter, so [`derive_base_key`] can be tested deterministically against a
//! fake without standing up a real group. The production adapter [`MlsEpochExporter`]
//! wraps a `&harmony_crypto::ChannelGroup` and forwards to its `export_secret`.

use harmony_crypto::ChannelGroup;
use harmony_media_sframe::CipherSuite;
use zeroize::Zeroizing;

use crate::error::{ExportError, MediaKeysError};

/// The RFC 9605 §5.2 label for the SFrame media `base_key`. This is the ONLY
/// SFrame-specific string in the bridge; `harmony-crypto` never names it (it owns
/// only the generic MLS exporter), and `harmony-media-sframe` never names it (it
/// consumes an opaque `base_key`). The trailing word has no space — the label is
/// passed verbatim as the MLS exporter label.
pub const SFRAME_BASE_KEY_LABEL: &[u8] = b"SFrame 1.0 Base Key";

/// An injectable MLS exporter (RFC 9420 §8.5): derive `length` bytes for an
/// opaque `(label, context)` from the CURRENT epoch's exporter secret.
///
/// The trait is LOCAL to this crate so the real adapter ([`MlsEpochExporter`]) may
/// wrap a `harmony-crypto` group, while tests inject a deterministic fake — keeping
/// OpenMLS out of the unit-test path entirely.
pub trait EpochExporter {
    /// Export `length` bytes for `(label, context)` from the current epoch, wrapped
    /// in [`Zeroizing`] so the secret is wiped on drop.
    fn export(
        &self,
        label: &[u8],
        context: &[u8],
        length: usize,
    ) -> Result<Zeroizing<Vec<u8>>, ExportError>;
}

/// The production [`EpochExporter`]: a thin adapter over a live
/// [`harmony_crypto::ChannelGroup`]. Borrowing (not owning) the group keeps this
/// allocation-free and lets the caller keep using the group.
pub struct MlsEpochExporter<'a> {
    group: &'a ChannelGroup,
}

impl<'a> MlsEpochExporter<'a> {
    /// Wrap `group` so its MLS exporter drives base-key derivation.
    pub fn new(group: &'a ChannelGroup) -> Self {
        Self { group }
    }
}

impl EpochExporter for MlsEpochExporter<'_> {
    fn export(
        &self,
        label: &[u8],
        context: &[u8],
        length: usize,
    ) -> Result<Zeroizing<Vec<u8>>, ExportError> {
        // `export_secret` already returns `Zeroizing`; flatten its typed crypto
        // error to a string so no OpenMLS / CryptoError type crosses out of here.
        self.group
            .export_secret(label, context, length)
            .map_err(|e| ExportError::Mls(e.to_string()))
    }
}

/// Derive the per-epoch SFrame `base_key` (RFC 9605 §5.2):
///
/// ```text
/// base_key = MLS-Exporter("SFrame 1.0 Base Key", "", AEAD.Nk)
/// ```
///
/// The label is [`SFRAME_BASE_KEY_LABEL`], the context is EMPTY, and the length is
/// the suite's AEAD key size [`CipherSuite::nk`]. There is ONE `base_key` per epoch
/// (per §5.2); per-sender differentiation happens later, inside `media-sframe`'s
/// key schedule, keyed by the KID. The result is [`Zeroizing`], so it is never
/// copied into a long-lived plain buffer here.
pub fn derive_base_key<E: EpochExporter>(
    exporter: &E,
    suite: CipherSuite,
) -> Result<Zeroizing<Vec<u8>>, MediaKeysError> {
    let key = exporter.export(SFRAME_BASE_KEY_LABEL, b"", suite.nk())?;
    Ok(key)
}

#[cfg(test)]
pub(crate) mod test_fake {
    //! A deterministic [`EpochExporter`] fake that returns fixed bytes and RECORDS
    //! every `(label, context, length)` it was called with, so tests can assert the
    //! exact RFC 9605 §5.2 inputs without a real MLS group.

    use std::cell::RefCell;

    use zeroize::Zeroizing;

    use super::EpochExporter;
    use crate::error::ExportError;

    /// One recorded `export` invocation.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) struct ExportCall {
        pub label: Vec<u8>,
        pub context: Vec<u8>,
        pub length: usize,
    }

    pub(crate) struct FakeExporter {
        bytes: Vec<u8>,
        calls: RefCell<Vec<ExportCall>>,
    }

    impl FakeExporter {
        /// A fake that always returns exactly `bytes` (clone) regardless of the
        /// requested length. Tests size `bytes` to the suite's `nk()` so the
        /// returned key both equals the fake's bytes AND has the expected length.
        pub fn new(bytes: Vec<u8>) -> Self {
            Self {
                bytes,
                calls: RefCell::new(Vec::new()),
            }
        }

        /// The recorded calls, in order.
        pub fn calls(&self) -> Vec<ExportCall> {
            self.calls.borrow().clone()
        }
    }

    impl EpochExporter for FakeExporter {
        fn export(
            &self,
            label: &[u8],
            context: &[u8],
            length: usize,
        ) -> Result<Zeroizing<Vec<u8>>, ExportError> {
            self.calls.borrow_mut().push(ExportCall {
                label: label.to_vec(),
                context: context.to_vec(),
                length,
            });
            Ok(Zeroizing::new(self.bytes.clone()))
        }
    }
}
