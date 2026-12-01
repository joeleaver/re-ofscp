//! Request paths as they may be logged. A path can carry a bearer secret:
//! `POST /api/invites/{token}/redeem` (§5.6) names a group invite's token,
//! which must never reach the logs. Query strings are never logged at all
//! (they can carry account invite tokens, §4.1.1).

use std::borrow::Cow;

use percent_encoding::percent_decode_str;

use crate::groups::invite_model::TOKEN_PREFIX;

/// The prefix of the routes whose next segment is an invite token.
const INVITE_TOKEN_ROUTES: &str = "/api/invites/";
/// What follows the token on those routes.
const INVITE_TOKEN_TAILS: [&str; 3] = ["", "/redeem", "/guest"];
/// Logged for a path that is none of our routes but may hold a token.
const MALFORMED: &str = "{malformed invite path}";
/// How many layers of percent-encoding are looked through. A path with
/// more is treated as if it held a token.
const DECODINGS: usize = 3;

/// `path` with any secret segment replaced by a placeholder. A path that
/// only resembles an invite route (a doubled slash, an encoded one, another
/// spelling) reaches no invite, but its sender may have meant a live token
/// by it, so none of it is kept.
pub fn loggable(path: &str) -> Cow<'_, str> {
    if let Some(rest) = path.strip_prefix(INVITE_TOKEN_ROUTES) {
        let (token, tail) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        // With no token (`//redeem`), what follows may be one.
        if (tail.is_empty() || !token.is_empty()) && INVITE_TOKEN_TAILS.contains(&tail) {
            return Cow::Owned(format!("{INVITE_TOKEN_ROUTES}{{token}}{tail}"));
        }
        return Cow::Borrowed(MALFORMED);
    }
    let mut decoded = path.to_owned();
    for _ in 0..DECODINGS {
        if may_hold_token(&decoded) {
            return Cow::Borrowed(MALFORMED);
        }
        let next = percent_decode_str(&decoded)
            .decode_utf8_lossy()
            .into_owned();
        if next == decoded {
            return Cow::Borrowed(path);
        }
        decoded = next;
    }
    Cow::Borrowed(MALFORMED)
}

/// Whether `path` holds something that reads as a group invite's token, or
/// anything where one would stand. Group and admin routes name invites by
/// id there.
fn may_hold_token(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    // Not inside an id, which is base64url too.
    let starts_token = |(at, _): (usize, &str)| {
        !lower[..at].ends_with(|c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    };
    if lower.match_indices(TOKEN_PREFIX).any(starts_token) {
        return true;
    }
    let segments: Vec<&str> = lower.split('/').filter(|s| !s.is_empty()).collect();
    match segments.as_slice() {
        ["api", "groups", _, "invites", ..] | ["api", "admin", "invites", ..] => false,
        [leading @ .., _] => leading.contains(&"invites"),
        [] => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invite_tokens_are_redacted_and_other_paths_kept() {
        assert_eq!(
            loggable("/api/invites/gi_secret/redeem"),
            "/api/invites/{token}/redeem"
        );
        assert_eq!(loggable("/api/invites/gi_secret"), "/api/invites/{token}");
        assert_eq!(loggable("/api/invites/"), "/api/invites/{token}");
        assert_eq!(
            loggable("/api/groups/grp_1/invites"),
            "/api/groups/grp_1/invites"
        );
        // The token's own segment may hold anything.
        assert_eq!(loggable("/api/invites/a%2Fb"), "/api/invites/{token}");
        for path in [
            "/",
            "/api/groups/grp_gi_1/invites/inv_1",
            "/api/admin/invites/inv_1",
            "/api/invites",
            "/api/users/a%40b.example/profile",
        ] {
            assert_eq!(loggable(path), path);
        }
    }

    #[test]
    fn a_malformed_invite_path_is_not_kept() {
        for path in [
            "/api/invites//gi_secret/redeem",
            "/api/invites//redeem",
            "/api/invites/x/gi_secret",
            "/api/invites/secret/redeem/",
            "/api/invites/redeem/secret",
            "/api//invites/secret/redeem",
            "//api/invites/secret/redeem",
            "/api/Invites/secret/redeem",
            "/api/%69nvites/secret/redeem",
            "/api/%2569nvites/secret/redeem",
            "/api/invites%2Fsecret%2Fredeem",
            "/invites/secret/redeem",
            "/api/invite/gi_secret",
            "/api/invite/%67i_secret",
            "/api/groups/grp_1/gi_secret",
            "/%25252541",
        ] {
            assert_eq!(loggable(path), MALFORMED, "{path}");
        }
    }
}
