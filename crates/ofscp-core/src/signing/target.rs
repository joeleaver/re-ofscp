//! Request targets (spec §4.4.2 *Targets*, §4.5 step 2).
//!
//! A signed request's *target* is its request-target from the path to the
//! end: the path, any query and, in a request that breaks the rules, a `#`
//! and what follows it. Its *parsed form* is the path and query, without a
//! fragment, that the URL Standard gives for `https://{authority}{target}`.
//! A target is *conforming* when it equals its parsed form byte for byte and
//! contains no `#`.
//!
//! * A **signer** must send and sign a conforming target. Build one with
//!   [`parsed_form`] (parse, then sign and send what it returns), or check
//!   one with [`is_conforming`] or [`Request::target_conforms`](super::Request::target_conforms).
//!   A path segment whose value is `.` or `..`, however spelled, cannot be
//!   sent in a conforming target: parsing resolves it, and the result names
//!   another resource.
//! * A **verifier** may refuse a non-conforming target with `400` before it
//!   checks the authority (§4.5 step 2). One that refuses every
//!   non-conforming target verifies and routes on exactly what was sent.
//!
//! The URL Standard is implemented by the `url` crate, which this module
//! relies on for parsing: it percent-encodes `^` in a path, as the current
//! standard does (older parsers leave it, which is why §4.4.2 tells signers
//! to send it as `%5E`).

use crate::Authority;

/// The parsed form of `target` sent to `authority` (§4.4.2 *Targets*): the
/// serialized path and query, without any fragment, of the URL Standard's
/// parse of `https://{authority}{target}`. An empty path counts as `/`.
///
/// `None` when `target` is not one: it does not start with `/`, `?` or `#`
/// (and is not empty), so it would change the URL's host rather than name a
/// path; or the URL does not parse.
pub fn parsed_form(authority: &Authority, target: &str) -> Option<String> {
    let target = match target.as_bytes().first() {
        None => "/",
        Some(b'/') => target,
        Some(b'?' | b'#') => return parsed_form(authority, &format!("/{target}")),
        Some(_) => return None,
    };
    let url = url::Url::parse(&format!("https://{authority}{target}")).ok()?;
    let mut form = url.path().to_owned();
    if let Some(query) = url.query() {
        form.push('?');
        form.push_str(query);
    }
    Some(form)
}

/// Whether `target` is conforming for `authority` (§4.4.2 *Targets*): it
/// contains no `#` and equals its [`parsed_form`] byte for byte. An empty
/// target is not: the request-target of an origin-form request always has a
/// path, so a signer sends `/`.
pub fn is_conforming(authority: &Authority, target: &str) -> bool {
    !target.is_empty()
        && !target.contains('#')
        && parsed_form(authority, target).is_some_and(|form| form == target)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn authority() -> Authority {
        Authority::parse_canonical("a.example").unwrap()
    }

    fn parsed(target: &str) -> Option<String> {
        parsed_form(&authority(), target)
    }

    fn conforming(target: &str) -> bool {
        is_conforming(&authority(), target)
    }

    #[test]
    fn ordinary_targets_conform() {
        for target in [
            "/",
            "/api/groups/g1/channels/c1/messages",
            "/api/groups/g1/channels/c1/messages?cursor=abc&direction=forward&limit=50",
            "/api/me/notifications?type=mention",
            // Already percent-encoded: left alone.
            "/api/users/jane%40b.example/profile",
            "/x?q=%27quoted%27",
            "/x/%5E",
            // An empty query is kept, `?` and all.
            "/x?",
            // Percent-encoded dots that are not a whole segment stay.
            "/x/a%2eb",
            // A path that looks like a network path is still a path here.
            "//b.example/x",
        ] {
            assert!(conforming(target), "{target} should conform");
            assert_eq!(parsed(target).as_deref(), Some(target));
        }
    }

    /// The changes §4.4.2 lists, each making a target non-conforming, and
    /// the parsed form a signer would send instead.
    #[test]
    fn parsing_changes_make_a_target_non_conforming() {
        for (target, form) in [
            // Dot segments, however spelled, are resolved.
            ("/a/./b", "/a/b"),
            ("/a/../b", "/b"),
            ("/a/%2e%2e/b", "/b"),
            ("/a/%2E/b", "/a/b"),
            ("/a/.%2e", "/"),
            ("/messages/m1/reactions/..", "/messages/m1/"),
            // `\` is a path separator in an https URL.
            ("/a\\b", "/a/b"),
            // Characters percent-encoded in a path.
            ("/a{b}", "/a%7Bb%7D"),
            ("/a`b", "/a%60b"),
            ("/a^b", "/a%5Eb"),
            ("/a b", "/a%20b"),
            ("/a\"b", "/a%22b"),
            // `'` is encoded in a query, but not in a path.
            ("/x?q='a'", "/x?q=%27a%27"),
            // Non-ASCII is UTF-8 percent-encoded.
            ("/caf\u{e9}", "/caf%C3%A9"),
            // An empty path is `/`.
            ("?a=1", "/?a=1"),
        ] {
            assert!(!conforming(target), "{target} should not conform");
            assert_eq!(parsed(target).as_deref(), Some(form), "{target}");
            assert!(conforming(form), "the parsed form of {target} conforms");
        }
        // `'` in a path is left alone.
        assert!(conforming("/it's"));
    }

    #[test]
    fn a_fragment_never_conforms_and_is_dropped_by_parsing() {
        assert!(!conforming("/x#f"));
        assert!(!conforming("/x?a=1#f"));
        assert!(!conforming("/x#"));
        assert_eq!(parsed("/x?a=1#f").as_deref(), Some("/x?a=1"));
        // As sent, the query would be `a=1` and the path `/x#f?`; parsed,
        // there is no query at all.
        assert_eq!(parsed("/x#f?a=1").as_deref(), Some("/x"));
        assert_eq!(parsed("#f").as_deref(), Some("/"));
    }

    #[test]
    fn something_that_is_not_a_target_has_no_parsed_form() {
        // Appended to the authority, these would change the host or port.
        for target in ["*", "x/y", ".b.example/x", ":8443/x", "@evil.example/x"] {
            assert_eq!(parsed(target), None, "{target}");
            assert!(!conforming(target), "{target}");
        }
        assert!(!conforming(""));
        assert_eq!(parsed("").as_deref(), Some("/"));
    }

    #[test]
    fn the_authority_does_not_affect_the_path() {
        let local = Authority::parse_canonical("localhost:8090").unwrap();
        assert!(is_conforming(&local, "/api/health?x=1"));
        assert!(!is_conforming(&local, "/a/../b"));
    }
}
