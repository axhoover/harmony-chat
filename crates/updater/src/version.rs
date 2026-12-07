//! A release version: exactly `major.minor.patch`.

use std::fmt;

/// A release version. Ordered numerically, field by field, so `0.10.0 > 0.9.9`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl Version {
    /// Parse exactly three dot-separated decimal numbers (`1.2.3`). STRICT on purpose: no
    /// leading `v`, no pre-release or build suffix, no sign, no blanks, at most 9 digits a
    /// part, and no leading zero (so one version has one spelling, and that spelling is
    /// safe to put in a file name and a URL). The release workflow only ever publishes such
    /// versions; anything else in a manifest is refused.
    pub fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split('.');
        let major = parse_part(parts.next()?)?;
        let minor = parse_part(parts.next()?)?;
        let patch = parse_part(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
        })
    }
}

fn parse_part(part: &str) -> Option<u64> {
    if part.is_empty() || part.len() > 9 || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if part.len() > 1 && part.starts_with('0') {
        return None;
    }
    part.parse().ok()
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_three_numbers_and_prints_them_back() {
        let v = Version::parse("1.20.3");
        assert_eq!(
            v,
            Some(Version {
                major: 1,
                minor: 20,
                patch: 3
            })
        );
        assert_eq!(v.map(|v| v.to_string()).as_deref(), Some("1.20.3"));
        assert!(Version::parse("0.0.0").is_some());
    }

    #[test]
    fn refuses_every_other_spelling() {
        for bad in [
            "",
            "1",
            "1.2",
            "1.2.3.4",
            "v1.2.3",
            "1.2.3-rc1",
            "1.2.3+7",
            "1.2.x",
            " 1.2.3",
            "1.2.3 ",
            "1..3",
            "+1.2.3",
            "-1.2.3",
            "01.2.3",
            "1.02.3",
            "1.2.03",
            "1.2.1234567890",
            "1.2.3\n",
            "1.2.３",
        ] {
            assert_eq!(Version::parse(bad), None, "{bad:?} must not parse");
        }
    }

    #[test]
    fn orders_numerically() {
        let v = |s: &str| Version::parse(s);
        assert!(v("0.10.0") > v("0.9.9"));
        assert!(v("1.0.0") > v("0.99.99"));
        assert!(v("1.2.4") > v("1.2.3"));
        assert_eq!(v("1.2.3"), v("1.2.3"));
    }
}
