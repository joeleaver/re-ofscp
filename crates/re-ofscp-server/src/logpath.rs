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
/// The prefixes, up to their `_`, of the ids that paths name.
const ID_PREFIXES: [&str; 5] = ["grp", "chn", "msg", "inv", "jrq"];
/// How long such an id is: its prefix and 22 characters of base64url
/// (`db::doc`). A token's own part is 43 (`groups::invite_model`).
const ID_LEN: usize = 26;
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

/// Whether `path` may hold a group invite's token: it names one's prefix
/// anywhere but inside an id, or mentions invites and is none of the paths
/// that name them by id.
fn may_hold_token(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let segments: Vec<&str> = lower.split('/').filter(|s| !s.is_empty()).collect();
    if segments.iter().any(|s| names_token(s)) {
        return true;
    }
    match segments.as_slice() {
        ["api", "groups", _, "invites"]
        | ["api", "groups", _, "invites", _]
        | ["api", "admin", "invites"]
        | ["api", "admin", "invites", _]
        | ["api" | "admin", "invites"] => false,
        all => all.iter().any(|s| s.contains("invite")),
    }
}

/// Whether the lower-case path segment has a token's prefix in it, anywhere.
/// An id is base64url, so one may have it by chance: a segment that begins
/// with an id's prefix and is no longer than an id is one, with no room for
/// a token.
fn names_token(segment: &str) -> bool {
    let is_id = segment.len() <= ID_LEN
        && segment
            .split_once('_')
            .is_some_and(|(prefix, _)| ID_PREFIXES.contains(&prefix));
    !is_id && segment.contains(TOKEN_PREFIX)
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
            "/api/admin/invites",
            "/api/admin/invites/inv_1",
            "/admin/invites",
            "/api/groups/grp_AAAAAAAgi_AAAAAAAAAAAA/channels",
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
            // Not the group routes, however like them.
            "/api/x/secret/invites",
            "/api/x/secret/invites/inv_1",
            "/x/groups/secret/invites",
            "/x/groups/secret/invites/inv_1",
            "/api/groups/invites/secret",
            "/api/groups/grp_1/invites/inv_1/secret",
            "/api/groups/grp_1/x/invites/secret",
            "/groups/grp_1/invites/secret",
            "/api/invite/%67i_secret",
            "/api/groups/grp_1/gi_secret",
            // The token run into what precedes it, whatever that is.
            "/api/invitesgi_secret/redeem",
            "/api/invitesgi_secret",
            "/api/invite-gi_secret/redeem",
            "/api/invites_gi_secret/redeem",
            "/api/InvitesGI_SECRET/redeem",
            "/api/invites%67i%5Fsecret/redeem",
            "/api/invites%2567i_secret/redeem",
            "/invitesgi_secret",
            "gi_secret",
            "/api/xgi_secret",
            "/api/groupsgi_secret",
            "/api/groups/grp_1gi_0123456789012345678901234567890123456789012",
            "/api/groups/grp_gi_0123456789012345678901234567890123456789012",
            "/api/groups/xgi_secret/invites/inv_1",
            "/api/groups/grp_1/invites/gi_secret",
            "/api/groups/grp_1/invites/inv_1/gi_secret",
            // The prefix left out, or put elsewhere.
            "/api/invitesecret/redeem",
            "/api/invite/secret",
            "/api/invitessecret",
            "/api/groups/invites/secret",
            "/api/groups/invites/secret/redeem",
            "/api/groups/grp_1/secret/invites",
            "/api/groups/grp_1/invites/inv_1/secret",
            "/api/groups/grp_1/x/invites/secret",
            "/api/groups/grp_1/Invites%2Finv_1%2Fsecret",
            "/api/x/grp_1/invites/secret",
            "/x/groups/grp_1/invites/secret",
            "/groups/grp_1/invites/secret",
            "/api/admin/invites/inv_1/secret",
            "/api/x/invites/secret",
            "/admin/invites/secret",
            "/x/invites",
            "/%25252541",
        ] {
            assert_eq!(loggable(path), MALFORMED, "{path}");
        }
    }
}
