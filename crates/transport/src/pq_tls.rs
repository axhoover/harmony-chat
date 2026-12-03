//! Post-quantum hybrid key exchange for every iroh QUIC connection.
//!
//! iroh secures each connection with TLS 1.3 (rustls). Built with iroh's default
//! `tls-ring` feature, rustls offers only CLASSICAL key-exchange groups (X25519,
//! P-256, P-384), so a recorded handshake could be broken retroactively by a
//! future quantum computer ("harvest now, decrypt later"). Most of what crosses
//! these connections is already MLS or SFrame ciphertext, but some of it is
//! protected ONLY by this TLS layer: file and avatar blob bytes (iroh-blobs), the
//! channel topic key sent beside a Welcome, catch-up batches, and all metadata.
//!
//! This module adds the hybrid **X25519MLKEM768** group
//! ([draft-ietf-tls-ecdhe-mlkem], IANA code point `0x11EC`, the group Chrome,
//! Firefox and Cloudflare deploy) to the ring provider and puts it FIRST:
//!
//! - client share = `ML-KEM-768 encapsulation key (1184 B) ‖ X25519 public key (32 B)`
//! - server share = `ML-KEM-768 ciphertext (1088 B) ‖ X25519 public key (32 B)`
//! - shared secret = `ML-KEM-768 shared secret (32 B) ‖ X25519 shared secret (32 B)`
//!
//! The concatenated secret feeds TLS 1.3's HKDF key schedule, so the session keys
//! stay secret as long as EITHER component is unbroken. ML-KEM-768 is RustCrypto's
//! pure-Rust FIPS 203 implementation (`ml-kem`), which validates a received
//! encapsulation key per FIPS 203 §7.2; X25519 is ring's, exactly what the default
//! provider already used.
//!
//! The classical groups stay in the list AFTER the hybrid one as a fallback for
//! servers outside harmony (the n0 relay and pkarr HTTPS endpoints share this
//! provider). Two harmony peers always negotiate the hybrid: a rustls server picks
//! the first group in the CLIENT's order that it supports, and a man-in-the-middle
//! cannot strip the hybrid offer because TLS 1.3 signs the whole transcript.
//!
//! [draft-ietf-tls-ecdhe-mlkem]: https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/

use std::sync::Arc;

use ml_kem::array::Array;
use ml_kem::{
    Ciphertext, Decapsulate, DecapsulationKey768, EncapsulationKey768, Generate, KeyExport,
    MlKem768,
};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};

/// ML-KEM-768 encapsulation key length (FIPS 203 Table 3).
const MLKEM768_ENCAP_LEN: usize = 1184;
/// ML-KEM-768 ciphertext length (FIPS 203 Table 3).
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
/// X25519 public key length (RFC 7748).
const X25519_LEN: usize = 32;

const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

/// The hybrid X25519MLKEM768 group.
pub static X25519MLKEM768: &dyn SupportedKxGroup = &HybridX25519MlKem768;

/// The rustls provider every iroh endpoint uses: ring's cipher suites, signature
/// verification and randomness, with key exchange groups
/// `[X25519MLKEM768, X25519, P-256, P-384]` (hybrid first).
pub fn crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::ring::default_provider();
    let mut groups: Vec<&'static dyn SupportedKxGroup> = vec![X25519MLKEM768];
    groups.extend(provider.kx_groups.iter().copied());
    provider.kx_groups = groups;
    Arc::new(provider)
}

/// [`crypto_provider`] with ONLY the hybrid group: no classical fallback. Used for
/// [`NetMode::Local`](crate::NetMode::Local), which talks only to harmony peers.
pub fn hybrid_only_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![X25519MLKEM768];
    Arc::new(provider)
}

/// The classical half: ring's X25519, the same implementation the default
/// provider uses (it rejects an all-zero shared secret, i.e. a small-order peer key).
fn x25519() -> &'static dyn SupportedKxGroup {
    rustls::crypto::ring::kx_group::X25519
}

#[derive(Debug)]
struct HybridX25519MlKem768;

impl SupportedKxGroup for HybridX25519MlKem768 {
    /// Client side: generate both key pairs and send `ek ‖ x25519_pub`.
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = x25519().start()?;
        let decaps_key = DecapsulationKey768::try_generate()
            .map_err(|_| Error::General("ML-KEM-768 key generation failed".into()))?;
        let encaps_key = decaps_key.encapsulation_key().to_bytes();
        let mut combined_pub_key = Vec::with_capacity(MLKEM768_ENCAP_LEN + X25519_LEN);
        combined_pub_key.extend_from_slice(encaps_key.as_slice());
        combined_pub_key.extend_from_slice(classical.pub_key());
        Ok(Box::new(ActiveHybrid {
            classical,
            decaps_key: Box::new(decaps_key),
            combined_pub_key,
        }))
    }

    /// Server side: encapsulate to the client's ML-KEM key, run X25519 against
    /// its classical share, and reply `ct ‖ x25519_pub`.
    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != MLKEM768_ENCAP_LEN + X25519_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (pq_share, classical_share) = client_share.split_at(MLKEM768_ENCAP_LEN);

        let classical = x25519().start_and_complete(classical_share)?;

        let encoded: Array<u8, _> =
            Array::try_from(pq_share).map_err(|_| INVALID_KEY_SHARE)?;
        // `new` performs the FIPS 203 §7.2 encapsulation-key (modulus) check.
        let encaps_key = EncapsulationKey768::new(&encoded).map_err(|_| INVALID_KEY_SHARE)?;
        // FIPS 203 ML-KEM.Encaps: `m` is 32 fresh bytes from the OS RNG.
        let m = <[u8; 32]>::try_generate()
            .map_err(|_| Error::General("ML-KEM-768 encapsulation randomness failed".into()))?;
        let (ciphertext, pq_secret) = encaps_key.encapsulate_deterministic(&Array::from(m));

        let mut pub_key = Vec::with_capacity(MLKEM768_CIPHERTEXT_LEN + X25519_LEN);
        pub_key.extend_from_slice(ciphertext.as_slice());
        pub_key.extend_from_slice(&classical.pub_key);

        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key,
            secret: concat_secrets(pq_secret.as_slice(), classical.secret.secret_bytes()),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn fips(&self) -> bool {
        false
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveHybrid {
    classical: Box<dyn ActiveKeyExchange>,
    decaps_key: Box<DecapsulationKey768>,
    combined_pub_key: Vec<u8>,
}

impl ActiveKeyExchange for ActiveHybrid {
    /// Client side: split the server's `ct ‖ x25519_pub`, decapsulate, and run X25519.
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if peer_pub_key.len() != MLKEM768_CIPHERTEXT_LEN + X25519_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (pq_share, classical_share) = peer_pub_key.split_at(MLKEM768_CIPHERTEXT_LEN);
        let classical = self.classical.complete(classical_share)?;
        let ciphertext: Ciphertext<MlKem768> =
            Array::try_from(pq_share).map_err(|_| INVALID_KEY_SHARE)?;
        // ML-KEM decapsulation never fails: a bad ciphertext yields the implicit-
        // rejection secret, so the handshake then fails at Finished verification.
        let pq_secret = self.decaps_key.decapsulate(&ciphertext);
        Ok(concat_secrets(
            pq_secret.as_slice(),
            classical.secret_bytes(),
        ))
    }

    /// Let rustls also offer the bare X25519 share in the same ClientHello, so a
    /// server that lacks the hybrid (a non-harmony relay) avoids a HelloRetryRequest.
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        self.classical.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

/// `pq ‖ classical`, the X25519MLKEM768 secret order (the ML-KEM part first).
fn concat_secrets(pq: &[u8], classical: &[u8]) -> SharedSecret {
    let mut secret = Vec::with_capacity(pq.len() + classical.len());
    secret.extend_from_slice(pq);
    secret.extend_from_slice(classical);
    SharedSecret::from(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Client `start` → server `start_and_complete` → client `complete` agree on
    /// one 64-byte secret, with the documented share sizes.
    #[test]
    fn hybrid_round_trip_agrees() {
        let client = X25519MLKEM768.start().expect("client start");
        assert_eq!(client.pub_key().len(), MLKEM768_ENCAP_LEN + X25519_LEN);
        assert_eq!(client.group(), NamedGroup::X25519MLKEM768);

        let server = X25519MLKEM768
            .start_and_complete(client.pub_key())
            .expect("server completes");
        assert_eq!(server.pub_key.len(), MLKEM768_CIPHERTEXT_LEN + X25519_LEN);
        assert_eq!(server.group, NamedGroup::X25519MLKEM768);

        let client_secret = client.complete(&server.pub_key).expect("client completes");
        assert_eq!(client_secret.secret_bytes().len(), 64);
        assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
    }

    /// Each half matters: a tampered ML-KEM ciphertext changes the secret (implicit
    /// rejection), and a tampered X25519 share changes it too.
    #[test]
    fn tampering_either_component_changes_the_secret() {
        for flip_at in [0, MLKEM768_CIPHERTEXT_LEN + 1] {
            let client = X25519MLKEM768.start().expect("client start");
            let server = X25519MLKEM768
                .start_and_complete(client.pub_key())
                .expect("server completes");
            let mut tampered = server.pub_key.clone();
            tampered[flip_at] ^= 0x01;
            match client.complete(&tampered) {
                Ok(secret) => {
                    assert_ne!(secret.secret_bytes(), server.secret.secret_bytes());
                }
                // ring may reject a malformed X25519 point outright; also fine.
                Err(_) => assert!(flip_at >= MLKEM768_CIPHERTEXT_LEN),
            }
        }
    }

    /// Wrong-length shares are refused on both sides, never sliced out of bounds.
    #[test]
    fn wrong_length_shares_are_rejected() {
        assert!(X25519MLKEM768.start_and_complete(&[0u8; 10]).is_err());
        assert!(X25519MLKEM768
            .start_and_complete(&vec![0u8; MLKEM768_ENCAP_LEN + X25519_LEN + 1])
            .is_err());
        let client = X25519MLKEM768.start().expect("client start");
        assert!(client.complete(&[0u8; MLKEM768_CIPHERTEXT_LEN]).is_err());
    }

    /// An encapsulation key that fails the FIPS 203 §7.2 modulus check (a
    /// coefficient encoded as 0xFFF ≥ q = 3329) is refused.
    #[test]
    fn invalid_encapsulation_key_is_rejected() {
        let client = X25519MLKEM768.start().expect("client start");
        let mut share = client.pub_key().to_vec();
        share[0] = 0xFF;
        share[1] = 0xFF;
        assert!(X25519MLKEM768.start_and_complete(&share).is_err());
    }

    /// The provider lists the hybrid first and keeps the classical fallbacks.
    #[test]
    fn provider_prefers_the_hybrid_group() {
        let provider = crypto_provider();
        let names: Vec<NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(names.first(), Some(&NamedGroup::X25519MLKEM768));
        assert!(names.contains(&NamedGroup::X25519));
    }
}
