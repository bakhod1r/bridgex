//! Subdomain and custom-domain (CNAME) validation, random subdomain generation.

use rand::{distributions::Slice, Rng};

/// Names that can never be claimed as a tunnel subdomain.
pub const RESERVED: &[&str] = &[
    "www",
    "api",
    "admin",
    "mail",
    "ftp",
    "ns1",
    "ns2",
    "status",
    "metrics",
    "dashboard",
    "bridgex",
    "root",
    "localhost",
    "mta-sts",
    "autodiscover",
    "autoconfig",
    "wpad",
    "isatap",
    "smtp",
    "imap",
    "pop",
    "webmail",
    "login",
    "auth",
    "sso",
    "oauth",
    "console",
    "inspect",
    "smoke",
    "cdn",
    "static",
    "assets",
];

const MIN_LEN: usize = 3;
const MAX_LABEL: usize = 63;
const MAX_HOST: usize = 253;
const RANDOM_LEN: usize = 8;
const ALPHABET: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";

/// Why a subdomain or hostname was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SubdomainError {
    #[error("length {0} is out of range")]
    Length(usize),
    #[error("contains invalid character {0:?} (allowed: a-z, 0-9, '-')")]
    InvalidChar(char),
    #[error("must not start or end with '-'")]
    EdgeHyphen,
    #[error("'--' at positions 3-4 is reserved (punycode)")]
    Punycode,
    #[error("'{0}' is reserved")]
    Reserved(String),
    #[error("hostname needs at least two labels")]
    TooFewLabels,
}

/// Rules shared by subdomains and each CNAME label (everything except the length bounds).
fn check_label_shape(label: &str) -> Result<(), SubdomainError> {
    if let Some(c) = label
        .chars()
        .find(|c| !matches!(c, 'a'..='z' | '0'..='9' | '-'))
    {
        return Err(SubdomainError::InvalidChar(c));
    }
    if label.starts_with('-') || label.ends_with('-') {
        return Err(SubdomainError::EdgeHyphen);
    }
    if label.as_bytes().get(2..4) == Some(b"--") {
        return Err(SubdomainError::Punycode);
    }
    Ok(())
}

/// Validate a tunnel subdomain: `^[a-z0-9]([a-z0-9-]{1,61}[a-z0-9])?$`, 3 to 63 chars,
/// no `--` at positions 3-4, not reserved. Input must already be lowercase.
pub fn validate_subdomain(s: &str) -> Result<(), SubdomainError> {
    // Length is checked on bytes first; non-ASCII is then rejected by the shape check.
    if !(MIN_LEN..=MAX_LABEL).contains(&s.len()) {
        return Err(SubdomainError::Length(s.len()));
    }
    check_label_shape(s)?;
    if RESERVED.contains(&s) {
        return Err(SubdomainError::Reserved(s.to_owned()));
    }
    Ok(())
}

/// Validate a custom domain: at most 253 bytes, at least two dot-separated labels, each
/// 1 to 63 chars obeying the subdomain character rules. Unlike subdomains, labels may be
/// shorter than 3 chars and reserved names are allowed. No trailing dot, lowercase only.
pub fn validate_cname(s: &str) -> Result<(), SubdomainError> {
    if s.is_empty() || s.len() > MAX_HOST {
        return Err(SubdomainError::Length(s.len()));
    }
    let mut labels = 0usize;
    for label in s.split('.') {
        if label.is_empty() || label.len() > MAX_LABEL {
            return Err(SubdomainError::Length(label.len()));
        }
        check_label_shape(label)?;
        labels += 1;
    }
    if labels < 2 {
        return Err(SubdomainError::TooFewLabels);
    }
    Ok(())
}

/// Random 8-char `[a-z0-9]` subdomain from the thread-local CSPRNG.
pub fn random_subdomain() -> String {
    random_subdomain_with(&mut rand::thread_rng())
}

/// Like [`random_subdomain`] with a caller-supplied RNG (deterministic tests).
pub fn random_subdomain_with<R: Rng + ?Sized>(rng: &mut R) -> String {
    let dist = Slice::new(ALPHABET).expect("alphabet is non-empty");
    rng.sample_iter(dist)
        .take(RANDOM_LEN)
        .map(|&b| char::from(b))
        .collect()
}

#[cfg(test)]
mod tests {
    use rand::{rngs::StdRng, SeedableRng};

    use super::*;

    #[test]
    fn subdomain_table() {
        let long63 = "a".repeat(63);
        let long64 = "a".repeat(64);
        let ok = [
            "foo",
            "abc",
            "a1b",
            "my-app",
            "a-b-c",
            "123",
            "x9y8z7w6",
            long63.as_str(),
            "ab-cd",
            "a--b",
        ];
        for s in ok {
            assert_eq!(validate_subdomain(s), Ok(()), "{s}");
        }

        let bad: &[(&str, SubdomainError)] = &[
            ("", SubdomainError::Length(0)),
            ("a", SubdomainError::Length(1)),
            ("ab", SubdomainError::Length(2)),
            (long64.as_str(), SubdomainError::Length(64)),
            ("-foo", SubdomainError::EdgeHyphen),
            ("foo-", SubdomainError::EdgeHyphen),
            ("---", SubdomainError::EdgeHyphen),
            ("xn--abc", SubdomainError::Punycode),
            ("ab--cd", SubdomainError::Punycode),
            ("Foo", SubdomainError::InvalidChar('F')),
            ("fo_o", SubdomainError::InvalidChar('_')),
            ("fo.o", SubdomainError::InvalidChar('.')),
            ("fo o", SubdomainError::InvalidChar(' ')),
            ("fooé", SubdomainError::InvalidChar('é')),
            ("www", SubdomainError::Reserved("www".into())),
            ("api", SubdomainError::Reserved("api".into())),
            ("admin", SubdomainError::Reserved("admin".into())),
            ("localhost", SubdomainError::Reserved("localhost".into())),
            ("bridgex", SubdomainError::Reserved("bridgex".into())),
        ];
        for (s, want) in bad {
            assert_eq!(validate_subdomain(s).as_ref(), Err(want), "{s}");
        }
    }

    #[test]
    fn security_sensitive_names_reserved() {
        for n in "mta-sts autodiscover autoconfig wpad isatap smtp imap pop webmail login auth sso oauth console inspect smoke cdn static assets".split_whitespace() {
            assert!(RESERVED.contains(&n), "{n}");
            assert_eq!(validate_subdomain(n), Err(SubdomainError::Reserved(n.into())), "{n}");
        }
    }

    #[test]
    fn every_reserved_name_rejected() {
        for r in RESERVED {
            let res = validate_subdomain(r);
            // "ns1"/"ns2"/"www"/etc. all pass shape and length; must hit Reserved.
            assert_eq!(res, Err(SubdomainError::Reserved((*r).to_owned())), "{r}");
        }
    }

    #[test]
    fn cname_table() {
        let label63 = "a".repeat(63);
        let ok = [
            "example.com",
            "a.b",
            "my-app.example.co.uk",
            "www.example.com",
            "xn.a",
        ];
        for s in ok {
            assert_eq!(validate_cname(s), Ok(()), "{s}");
        }
        assert_eq!(validate_cname(&format!("{label63}.com")), Ok(()));
        // 253 bytes total is the maximum.
        let max = format!("{0}.{0}.{0}.{1}", label63, "a".repeat(253 - 63 * 3 - 3));
        assert_eq!(max.len(), 253);
        assert_eq!(validate_cname(&max), Ok(()));
        assert_eq!(
            validate_cname(&format!("{max}a")),
            Err(SubdomainError::Length(254))
        );

        let bad: &[(&str, SubdomainError)] = &[
            ("", SubdomainError::Length(0)),
            ("localhost", SubdomainError::TooFewLabels),
            ("example.com.", SubdomainError::Length(0)),
            (".example.com", SubdomainError::Length(0)),
            ("a..com", SubdomainError::Length(0)),
            ("Example.com", SubdomainError::InvalidChar('E')),
            ("-a.com", SubdomainError::EdgeHyphen),
            ("a-.com", SubdomainError::EdgeHyphen),
            ("xn--a.com", SubdomainError::Punycode),
            ("exa_mple.com", SubdomainError::InvalidChar('_')),
        ];
        for (s, want) in bad {
            assert_eq!(validate_cname(s).as_ref(), Err(want), "{s}");
        }
        let too_long_label = format!("{}.com", "a".repeat(64));
        assert_eq!(
            validate_cname(&too_long_label),
            Err(SubdomainError::Length(64))
        );
    }

    #[test]
    fn random_subdomain_is_valid_and_varies() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..200 {
            let s = random_subdomain();
            assert_eq!(s.len(), 8);
            assert!(s
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()));
            assert_eq!(validate_subdomain(&s), Ok(()), "{s}");
            seen.insert(s);
        }
        assert!(seen.len() > 190);
    }

    #[test]
    fn random_subdomain_with_is_deterministic() {
        let a = random_subdomain_with(&mut StdRng::seed_from_u64(7));
        let b = random_subdomain_with(&mut StdRng::seed_from_u64(7));
        assert_eq!(a, b);
    }
}
