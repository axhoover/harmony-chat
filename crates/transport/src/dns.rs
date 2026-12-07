//! The `_harmony.<domain>` TXT lookup behind domain-verified spaces
//! (`harmony_core_types::DomainRecords`, DEFERRED.md #117).
//!
//! Uses iroh's resolver (system configuration, no new dependency). Plain DNS is
//! unauthenticated; the record only ever LABELS a space for someone deciding to
//! join, it grants nothing.

use std::time::Duration;

use harmony_core_types::{harmony_txt_name, normalize_domain, DomainRecords};
use iroh::dns::{DnsError, DnsResolver};

use crate::TransportError;

/// How long one domain lookup may take.
pub const DOMAIN_LOOKUP_TIMEOUT: Duration = Duration::from_secs(6);

/// Look up what `domain`'s `_harmony` TXT records say. A domain with no such
/// records yields empty [`DomainRecords`], not an error; an invalid domain or a
/// resolver failure is [`TransportError::Dns`].
pub async fn lookup_domain(domain: &str) -> Result<DomainRecords, TransportError> {
    let domain =
        normalize_domain(domain).ok_or_else(|| TransportError::Dns("not a domain name".into()))?;
    let resolver = DnsResolver::new();
    let found = resolver
        .lookup_txt(harmony_txt_name(&domain), DOMAIN_LOOKUP_TIMEOUT)
        .await
        .map(|records| records.map(|r| r.to_string()).collect::<Vec<String>>());
    match found {
        Ok(texts) => Ok(DomainRecords::parse(&texts)),
        // The domain publishes nothing: not an error.
        Err(DnsError::NxDomain { .. }) => Ok(DomainRecords::default()),
        Err(e) => {
            // NOERROR with no TXT data surfaces as a generic resolve failure
            // whose message says so.
            let message = e.to_string();
            if message.to_ascii_lowercase().contains("no record") {
                Ok(DomainRecords::default())
            } else {
                Err(TransportError::Dns(message))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_invalid_domain_is_refused_before_any_lookup() {
        assert!(matches!(
            lookup_domain("not a domain").await,
            Err(TransportError::Dns(_))
        ));
    }

    /// Needs real DNS: run with `--ignored`. A domain that publishes no
    /// `_harmony` records yields nothing, not an error.
    #[tokio::test]
    #[ignore = "needs network DNS"]
    async fn a_domain_without_records_yields_nothing() {
        let got = lookup_domain("example.com").await;
        assert!(
            matches!(got, Ok(ref r) if r == &DomainRecords::default()),
            "{got:?}"
        );
    }
}
