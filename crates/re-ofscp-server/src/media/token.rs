//! Capability URLs (§5.8 *Serving attachments*): `{MEDIA_BASE_URL}/media/{token}/{name}`.
//!
//! The token is 192 bits from the operating system's secure random source,
//! well over the 128 bits §5.8 requires, and nothing else in the URL counts
//! towards them. `name` is a readable rendering of the file name, so a
//! downloaded file is named sensibly; it carries no secret, and the serve
//! route requires it to match, so a URL has exactly one spelling.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;

/// Random bytes in a token.
const TOKEN_BYTES: usize = 24;
/// Characters in a token: base64url of [`TOKEN_BYTES`], unpadded.
pub const TOKEN_LEN: usize = TOKEN_BYTES * 4 / 3;
/// Longest `name` segment.
const NAME_MAX: usize = 80;
/// The `name` of a file uploaded without a usable file name.
const FALLBACK_NAME: &str = "file";

/// The random source failed.
#[derive(Debug, thiserror::Error)]
#[error("random source: {0}")]
pub struct RandomError(String);

/// A fresh capability token.
pub fn new_token() -> Result<String, RandomError> {
    let mut bytes = [0u8; TOKEN_BYTES];
    getrandom::fill(&mut bytes).map_err(|e| RandomError(e.to_string()))?;
    Ok(B64URL.encode(bytes))
}

/// Whether `s` has the shape of a token (the serve route answers `404` to
/// anything else without a lookup).
pub fn is_token(s: &str) -> bool {
    s.len() == TOKEN_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The URL `name` segment for a file called `filename`: its characters in
/// `[A-Za-z0-9._-]` kept and runs of others replaced by `_`, without a
/// leading dot, at most [`NAME_MAX`] long and keeping the extension where
/// it can; [`FALLBACK_NAME`] when nothing usable is left.
pub fn url_name(filename: Option<&str>) -> String {
    let mut out = String::new();
    for c in filename.unwrap_or_default().chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
            out.push(c);
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    let out = out.trim_start_matches(['.', '_']);
    if out.trim_matches(['.', '_']).is_empty() {
        return FALLBACK_NAME.to_owned();
    }
    if out.len() <= NAME_MAX {
        return out.to_owned();
    }
    // Keep a short extension; the name is ASCII, so byte slicing is safe.
    match out.rfind('.').map(|i| &out[i..]) {
        Some(ext) if ext.len() <= 16 => format!("{}{ext}", &out[..NAME_MAX - ext.len()]),
        _ => out[..NAME_MAX].to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_long_random_and_url_safe() {
        let a = new_token().unwrap();
        let b = new_token().unwrap();
        assert_ne!(a, b);
        assert_eq!(a.len(), TOKEN_LEN);
        assert!(is_token(&a) && is_token(&b));
        assert!(!is_token("short"));
        assert!(!is_token(&format!("{}=", &a[1..])));
    }

    #[test]
    fn names_are_readable_and_safe() {
        assert_eq!(url_name(Some("diagram.png")), "diagram.png");
        assert_eq!(url_name(Some("my photo (1).JPG")), "my_photo_1_.JPG");
        assert_eq!(url_name(Some("../../etc/passwd")), "etc_passwd");
        assert_eq!(url_name(Some(".htaccess")), "htaccess");
        assert_eq!(url_name(Some("résumé.pdf")), "r_sum_.pdf");
        assert_eq!(url_name(Some("файл")), FALLBACK_NAME);
        assert_eq!(url_name(Some("...")), FALLBACK_NAME);
        assert_eq!(url_name(None), FALLBACK_NAME);
        let long = format!("{}.tar.gz", "a".repeat(200));
        let name = url_name(Some(&long));
        assert_eq!(name.len(), NAME_MAX);
        assert!(name.ends_with(".gz"));
    }
}
