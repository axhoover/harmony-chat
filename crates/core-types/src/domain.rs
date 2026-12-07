//! Domain-verified spaces (DEFERRED.md #117, discovery idea 14).
//!
//! A space may name a DNS domain in its metadata ([`crate::SpaceMeta::domain`]).
//! The claim counts only when the domain's owner publishes a TXT record at
//! `_harmony.<domain>` that lists the space's id, so a space cannot borrow a
//! domain it does not control. The same records may carry invite links, which
//! lets someone join by typing a domain.
//!
//! Record format, one TXT record per item (whitespace-separated `key=value`
//! tokens, starting with the version tag):
//!
//! ```text
//! _harmony.example.org. TXT "v=harmony1 space=<64 hex digits>"
//! _harmony.example.org. TXT "v=harmony1 invite=harmony://join/..."
//! ```
//!
//! Records without the `v=harmony1` tag are ignored, as are unknown keys. These
//! are pure rules; the lookup itself is in `harmony-transport::dns`.
//!
//! Trust: plain DNS is not authenticated, so a verified domain is as strong as
//! the path to the resolver (the same as a web site's DNS). It never grants any
//! power in the space; it only labels the space for people deciding to join.

use crate::SpaceId;

/// Most bytes in a domain name (RFC 1035 §2.3.4, without the trailing dot).
pub const MAX_DOMAIN_LEN: usize = 253;
/// Most bytes in one label of a domain name.
pub const MAX_DOMAIN_LABEL_LEN: usize = 63;
/// The tag every harmony TXT record starts with.
pub const HARMONY_TXT_VERSION: &str = "v=harmony1";
/// Most invite links taken from one domain's records.
pub const MAX_DOMAIN_INVITES: usize = 8;
/// Most space ids taken from one domain's records.
pub const MAX_DOMAIN_SPACES: usize = 32;

/// Normalize and check a domain name: trimmed, lowercased, without a trailing
/// dot, at least two labels of `a-z`, `0-9` and inner `-`, a top-level label
/// that is not all digits. Internationalized names must be given in their
/// `xn--` form. Returns the normalized name, or `None` when it is not valid.
pub fn normalize_domain(input: &str) -> Option<String> {
    let lower = input.trim().trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() || lower.len() > MAX_DOMAIN_LEN {
        return None;
    }
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > MAX_DOMAIN_LABEL_LEN
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return None;
        }
    }
    let tld = labels.last()?;
    if tld.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(lower)
}

/// The fully qualified name whose TXT records speak for `domain` (already
/// normalized): `_harmony.<domain>.`.
pub fn harmony_txt_name(domain: &str) -> String {
    format!("_harmony.{domain}.")
}

/// What a domain's harmony TXT records say.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DomainRecords {
    /// Spaces the domain vouches for, in record order, without repeats.
    pub spaces: Vec<SpaceId>,
    /// Invite links the domain publishes, in record order, without repeats.
    /// Opaque here: the app decodes them.
    pub invites: Vec<String>,
}

impl DomainRecords {
    /// Read the TXT record strings of `_harmony.<domain>` (each record's
    /// character strings already joined). Ignores what it does not understand
    /// and keeps at most [`MAX_DOMAIN_SPACES`] spaces and
    /// [`MAX_DOMAIN_INVITES`] invites.
    pub fn parse<S: AsRef<str>>(records: &[S]) -> Self {
        let mut out = Self::default();
        for record in records {
            let mut tokens = record.as_ref().split_whitespace();
            if tokens.next() != Some(HARMONY_TXT_VERSION) {
                continue;
            }
            for token in tokens {
                let Some((key, value)) = token.split_once('=') else {
                    continue;
                };
                match key {
                    "space" => {
                        if let Some(space) = SpaceId::from_hex(&value.to_ascii_lowercase()) {
                            if !out.spaces.contains(&space) && out.spaces.len() < MAX_DOMAIN_SPACES
                            {
                                out.spaces.push(space);
                            }
                        }
                    }
                    "invite"
                        if !value.is_empty()
                            && !out.invites.iter().any(|i| i == value)
                            && out.invites.len() < MAX_DOMAIN_INVITES =>
                    {
                        out.invites.push(value.to_string());
                    }
                    _ => {}
                }
            }
        }
        out
    }

    /// Whether these records vouch for `space`.
    pub fn vouches_for(&self, space: &SpaceId) -> bool {
        self.spaces.contains(space)
    }
}

/// The TXT record a domain owner adds so `domain` verifies `space`.
pub fn space_txt_record(space: &SpaceId) -> String {
    format!("{HARMONY_TXT_VERSION} space={}", space.to_hex())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains_are_normalized_and_checked() {
        assert_eq!(
            normalize_domain("  Example.ORG. ").as_deref(),
            Some("example.org")
        );
        assert_eq!(
            normalize_domain("chat.rust-lang.org").as_deref(),
            Some("chat.rust-lang.org")
        );
        assert_eq!(
            normalize_domain("xn--bcher-kva.example").as_deref(),
            Some("xn--bcher-kva.example")
        );
        for bad in [
            "",
            "localhost",
            "example..org",
            "-a.org",
            "a-.org",
            "a_b.org",
            "bücher.de",
            "10.0.0.1",
            "a.org/path",
            "https://a.org",
        ] {
            assert_eq!(normalize_domain(bad), None, "{bad}");
        }
        let long_label = format!("{}.org", "a".repeat(64));
        assert_eq!(normalize_domain(&long_label), None);
        let too_long = format!("{}org", "abcdefghi.".repeat(26));
        assert!(too_long.len() > MAX_DOMAIN_LEN);
        assert_eq!(normalize_domain(&too_long), None);
    }

    #[test]
    fn records_name_spaces_and_invites_and_ignore_the_rest() {
        let a = SpaceId([0xab; 32]);
        let b = SpaceId([0x01; 32]);
        let records = vec![
            space_txt_record(&a),
            format!(
                "v=harmony1 space={} invite=harmony://join/xyz",
                b.to_hex().to_uppercase()
            ),
            "v=spf1 include:_spf.example.org ~all".to_string(),
            format!("space={}", SpaceId([9; 32]).to_hex()),
            "v=harmony1 space=nothex invite= colour=blue".to_string(),
            space_txt_record(&a),
        ];
        let parsed = DomainRecords::parse(&records);
        assert_eq!(parsed.spaces, vec![a.clone(), b.clone()]);
        assert_eq!(parsed.invites, vec!["harmony://join/xyz".to_string()]);
        assert!(parsed.vouches_for(&a));
        assert!(!parsed.vouches_for(&SpaceId([9; 32])));
        assert_eq!(harmony_txt_name("example.org"), "_harmony.example.org.");
    }

    #[test]
    fn a_space_name_cannot_imitate_the_verified_mark() {
        for name in ["Rust ✓ rust-lang.org", "Rust ✔", "☑ club", "✅ official"] {
            assert!(crate::SpaceId::validate_name(name).is_err(), "{name}");
        }
        assert!(crate::SpaceId::validate_name("Rust club").is_ok());
    }

    #[test]
    fn a_space_may_claim_only_a_normalized_domain() {
        let mut meta = crate::SpaceMeta {
            name: "club".into(),
            domain: Some("example.org".into()),
            ..crate::SpaceMeta::default()
        };
        assert_eq!(meta.validate(), Ok(()));
        meta.domain = Some("Example.org".into());
        assert_eq!(meta.validate(), Err(crate::SpaceContextError::Domain));
        meta.domain = Some("not a domain".into());
        assert_eq!(meta.validate(), Err(crate::SpaceContextError::Domain));
    }
}
