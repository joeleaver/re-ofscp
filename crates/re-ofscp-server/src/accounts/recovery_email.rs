//! The optional `recoveryEmail` of a registration (spec §4.1.1, §4.1.3).
//!
//! Stored with the account for account recovery (`crate::recovery`, which
//! mails tokens to it); nothing here sends mail. The check is for a *plausible*
//! address, the schema's `"format": "email"` (RFC 5321's mailbox, ASCII
//! only: internationalized addresses are the separate `idn-email` format),
//! with RFC 5321's length limits. Whether the address works is learned only
//! by mailing it.
//!
//! - At most [`MAX_RECOVERY_EMAIL_LEN`] bytes in all, exactly one `@`.
//! - The local part: 1 to [`MAX_LOCAL_PART_LEN`] bytes of RFC 5322
//!   `dot-atom` (letters, digits and ``!#$%&'*+-/=?^_`{|}~``, with single
//!   dots between runs of them). Quoted local parts are refused: they are
//!   legal but almost never real, and they are where parsers disagree.
//! - The domain: a host name of at least two labels, each 1 to 63 letters,
//!   digits or hyphens, neither starting nor ending with a hyphen, at most
//!   253 bytes. Address literals (`[192.0.2.1]`) are refused.
//!
//! The address is stored exactly as sent (no trimming, no case folding):
//! a local part may be case-sensitive.

/// Longest accepted address, in bytes (RFC 5321 §4.5.3.1.3's path limit,
/// less its angle brackets).
pub const MAX_RECOVERY_EMAIL_LEN: usize = 254;

/// Longest accepted local part, in bytes (RFC 5321 §4.5.3.1.1).
pub const MAX_LOCAL_PART_LEN: usize = 64;

/// Longest accepted domain, in bytes (RFC 1035 §2.3.4, written form).
const MAX_DOMAIN_LEN: usize = 253;

/// Longest DNS label, in bytes (RFC 1035 §2.3.4).
const MAX_LABEL_LEN: usize = 63;

/// Why a `recoveryEmail` was refused: `400` (§4.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "recoveryEmail must be an email address (local@domain.example) of at most \
     {MAX_RECOVERY_EMAIL_LEN} characters"
)]
pub struct InvalidRecoveryEmail;

/// Check that `address` is a plausible email address (module docs).
pub fn check(address: &str) -> Result<(), InvalidRecoveryEmail> {
    if address.len() > MAX_RECOVERY_EMAIL_LEN {
        return Err(InvalidRecoveryEmail);
    }
    let mut parts = address.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(InvalidRecoveryEmail);
    };
    if is_dot_atom(local) && local.len() <= MAX_LOCAL_PART_LEN && is_host_name(domain) {
        Ok(())
    } else {
        Err(InvalidRecoveryEmail)
    }
}

/// RFC 5322 `atext`.
fn is_atext(c: char) -> bool {
    c.is_ascii_alphanumeric() || "!#$%&'*+-/=?^_`{|}~".contains(c)
}

/// RFC 5322 `dot-atom-text`: runs of `atext` joined by single dots.
fn is_dot_atom(s: &str) -> bool {
    !s.is_empty()
        && s.split('.')
            .all(|run| !run.is_empty() && run.chars().all(is_atext))
}

/// A host name of two or more DNS labels.
fn is_host_name(s: &str) -> bool {
    let label = |l: &str| {
        (1..=MAX_LABEL_LEN).contains(&l.len())
            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    s.len() <= MAX_DOMAIN_LEN && s.split('.').count() >= 2 && s.split('.').all(label)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plausible_addresses_pass() {
        for ok in [
            "alice@example.net",
            "Alice.Smith+ofscp@mail.example.co.uk",
            "x@a.io",
            "o'brien@xn--bcher-kva.example",
            "a!#$%&'*+-/=?^_`{|}~b@sub-domain.example",
        ] {
            assert_eq!(check(ok), Ok(()), "{ok}");
        }
    }

    #[test]
    fn implausible_addresses_fail() {
        for bad in [
            "",
            "alice",
            "@example.net",
            "alice@",
            "alice@localhost",
            "alice@@example.net",
            "a@b@example.net",
            ".alice@example.net",
            "alice.@example.net",
            "al..ice@example.net",
            "\"quoted\"@example.net",
            "alice@[192.0.2.1]",
            "alice@-example.net",
            "alice@example-.net",
            "alice@exa_mple.net",
            "alice@example..net",
            "alice@example.net.",
            " alice@example.net",
            "alice@example.net ",
            "ali ce@example.net",
            "alice\n@example.net",
            "álice@example.net",
            "alice@bücher.example",
        ] {
            assert_eq!(check(bad), Err(InvalidRecoveryEmail), "{bad:?}");
        }
    }

    #[test]
    fn lengths_are_capped() {
        let local = "a".repeat(MAX_LOCAL_PART_LEN);
        assert_eq!(check(&format!("{local}@example.net")), Ok(()));
        assert!(check(&format!("{local}a@example.net")).is_err());

        let label = "b".repeat(MAX_LABEL_LEN);
        assert_eq!(check(&format!("a@{label}.example")), Ok(()));
        assert!(check(&format!("a@{label}b.example")).is_err());

        // Four 63-byte labels and dots make a 255-byte domain: too long
        // for a domain, and the whole address for the cap.
        let long_domain = [label.as_str(); 4].join(".");
        assert!(check(&format!("a@{long_domain}")).is_err());
        // Exactly the cap: 64 + 1 + 189.
        let domain = format!("{}.{}.{}", "c".repeat(63), "d".repeat(63), "e".repeat(61));
        let at_cap = format!("{local}@{domain}");
        assert_eq!(at_cap.len(), MAX_RECOVERY_EMAIL_LEN);
        assert_eq!(check(&at_cap), Ok(()));
        let over = format!("{local}@{domain}x");
        assert!(check(&over).is_err());
    }
}
