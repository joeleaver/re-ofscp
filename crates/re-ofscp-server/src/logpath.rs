//! Request paths as they may be logged. A path can carry a bearer secret:
//! `POST /api/invites/{token}/redeem` (§5.6) names a group invite's token,
//! which must never reach the logs, and an attachment URL (`/media/{token}/
//! {name}`, §5.8) is a capability. Query strings are never logged at all:
//! they can carry account invite tokens (the sign-up page's
//! `/register?invite=`, §4.1.1; tests/web_pages.rs) and recovery tokens
//! (the recovery page's `/recover?token=`, §4.1.3; tests/web_recover.rs).

use std::borrow::Cow;

use percent_encoding::percent_decode_str;

use crate::groups::invite_model::TOKEN_PREFIX;

/// The prefix of the routes whose next segment is an invite token.
const INVITE_TOKEN_ROUTES: &str = "/api/invites/";
/// What follows the token on those routes.
const INVITE_TOKEN_TAILS: [&str; 3] = ["", "/redeem", "/guest"];
/// Logged for a path that is none of our routes but may hold a token.
const MALFORMED: &str = "{malformed invite path}";
/// Logged for every attachment path (under `/media/`, however encoded):
/// what follows is a capability token.
const MEDIA_PATH: &str = "/media/{token}";
/// The prefixes, up to their `_`, of the ids that paths name.
const ID_PREFIXES: [&str; 5] = ["grp", "chn", "msg", "inv", "jrq"];
/// How long such an id is: its prefix and 22 characters of base64url
/// (`db::doc`). A token's own part is 43 (`groups::invite_model`).
const ID_LEN: usize = 26;
/// The routes [`template`] knows, as the router spells them.
const TEMPLATES: [&str; 20] = [
    "/.well-known/ofscp/users/{handle}/keys",
    "/api/users/{user_ref}/groups",
    "/api/users/{user_ref}/presence",
    "/api/users/{user_ref}/profile",
    "/api/groups/{group_id}/members/{user_ref}",
    "/api/groups/{group_id}/members/{user_ref}/display-name",
    "/api/groups/{group_id}/channels/{channel_id}/messages/{message_id}/reactions/{key}",
    "/api/me/follows/{channel_ref}",
    "/api/me/contacts/{user_ref}",
    "/api/me/contacts/{user_ref}/accept",
    "/api/me/blocks/{user_ref}",
    "/api/me/groups/{group_ref}",
    "/api/auth/device-keys/{key_id}",
    "/api/admin/accounts/{handle}",
    "/api/admin/accounts/{handle}/disable",
    "/api/admin/admins/{username}",
    "/api/admin/admins/{username}/totp/reset",
    "/api/admin/federation/rules/{id}",
    "/api/admin/invites/{id}",
    "/problems/{code}",
];
/// How many layers of percent-encoding are looked through. A path with
/// more is treated as if it held a token.
const DECODINGS: usize = 3;

/// `path` with any secret segment replaced by a placeholder. A path that
/// only resembles an invite route (a doubled slash, an encoded one, another
/// spelling) reaches no invite, but its sender may have meant a live token
/// by it, so none of it is kept. A path of another of our routes that may
/// hold a token (a handle such as `magi_bot` looks as if it did) is logged
/// as that route's template, which keeps nothing the sender chose.
pub fn loggable(path: &str) -> Cow<'_, str> {
    if let Some(rest) = path.strip_prefix(INVITE_TOKEN_ROUTES) {
        let (token, tail) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        // With no token (`//redeem`), what follows may be one.
        if (tail.is_empty() || !token.is_empty()) && INVITE_TOKEN_TAILS.contains(&tail) {
            return Cow::Owned(format!("{INVITE_TOKEN_ROUTES}{{token}}{tail}"));
        }
        return Cow::Borrowed(MALFORMED);
    }
    if !path.starts_with("/api/") && mentions_media(path) {
        return Cow::Borrowed(MEDIA_PATH);
    }
    if may_hold_token_encoded(path) {
        return Cow::Borrowed(template(path).unwrap_or(MALFORMED));
    }
    Cow::Borrowed(path)
}

/// [`may_hold_token`], looked for through every layer of percent-encoding.
fn may_hold_token_encoded(path: &str) -> bool {
    let mut decoded = path.to_owned();
    for _ in 0..DECODINGS {
        if may_hold_token(&decoded) {
            return true;
        }
        let next = percent_decode_str(&decoded)
            .decode_utf8_lossy()
            .into_owned();
        if next == decoded {
            return false;
        }
        decoded = next;
    }
    true
}

/// Whether `path`, through any layer of percent-encoding and with its
/// leading slashes and case ignored, is under `/media/` (or is `/media`).
fn mentions_media(path: &str) -> bool {
    let is_media = |p: &str| {
        let p = p.trim_start_matches('/');
        p == "media" || p.starts_with("media/")
    };
    let mut decoded = path.to_ascii_lowercase();
    for _ in 0..DECODINGS {
        if is_media(&decoded) {
            return true;
        }
        let next = percent_decode_str(&decoded)
            .decode_utf8_lossy()
            .to_ascii_lowercase();
        if next == decoded {
            return false;
        }
        decoded = next;
    }
    // Still encoded after every decoding: `may_hold_token_encoded` redacts
    // such a path whole, so it is not logged either way.
    is_media(&decoded)
}

/// The route, of those whose parameters are named by people or hold random
/// characters, that `path` is exactly one of.
fn template(path: &str) -> Option<&'static str> {
    TEMPLATES.into_iter().find(|route| {
        let (mut route, mut path) = (route.split('/'), path.split('/'));
        loop {
            match (route.next(), path.next()) {
                (None, None) => return true,
                (Some(r), Some(p)) if r == p || (r.starts_with('{') && !p.is_empty()) => {}
                _ => return false,
            }
        }
    })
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
    fn attachment_paths_are_redacted() {
        for path in [
            "/media/AbCdEfGhIjKlMnOpQrStUvWxYz012345/a.png",
            "/media/",
            "/MEDIA/x",
            "//media/x",
            "/%6dedia/x",
            "/%256dedia/x",
        ] {
            assert_eq!(loggable(path), MEDIA_PATH, "{path}");
        }
        // Encoded past every decoding: redacted whole all the same.
        assert_eq!(loggable("/%2525252536dedia/x"), MALFORMED);
        assert_eq!(loggable("/api/media"), "/api/media");
        assert_ne!(loggable("/.well-known/ofscp/users/media/keys"), MEDIA_PATH);
        assert_ne!(loggable("/multimedia/x"), MEDIA_PATH);
    }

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

    /// A route whose parameters may hold anything is named, and nothing of
    /// what they hold is kept, be it a name or a token.
    #[test]
    fn other_routes_are_kept_without_what_they_name() {
        let token = format!("gi_{}", "aB3-_".repeat(9));
        for route in TEMPLATES {
            for value in [
                "magi_bot",
                "inviter",
                "gi_joe",
                "magi_bot%40b.example",
                "inviter@b.example",
                &token,
                &format!("bob{token}"),
                &token.to_uppercase(),
                &token.replace('g', "%67"),
                &token.replace('g', "%2567"),
                &token.replace('g', "%25252567"),
                &format!("x%2F{token}"),
                &format!("%2F{token}%2Fredeem"),
            ] {
                let path: Vec<&str> = route
                    .split('/')
                    .map(|s| if s.starts_with('{') { value } else { s })
                    .collect();
                let path = path.join("/");
                // Named by id, so kept as it is (an admin's invite id may
                // hold any word but not a token).
                if path.starts_with("/api/admin/invites/invite") {
                    assert_eq!(loggable(&path), path);
                    continue;
                }
                assert_eq!(loggable(&path), route, "{path}");
            }
        }
        // What names nothing like a token is kept whole.
        for path in [
            "/api/users/alice/profile",
            "/api/admin/accounts/bob/disable",
        ] {
            assert_eq!(loggable(path), path);
        }
        // Not exactly the route: nothing is kept.
        for tail in [
            "api/users/{}",
            "api/users//{}/profile",
            "api/users//profile/{}",
            "api/users/{}/",
            "api/users/{}/profile/",
            "api/users/{}/Profile",
            "api/Users/{}/profile",
            "api/%75sers/{}/profile",
            "api/users%2F{}/profile",
            "/api/users/{}/profile",
            "x/api/users/{}/profile",
            "api/users/x/{}/profile",
            "api/users/{}/x/profile",
            "api/users/bob/{}",
            "api/groups/{}/leave",
            ".well-known/ofscp/users/{}",
        ] {
            for name in ["magi_bot", "inviter", &token] {
                let path = format!("/{}", tail.replace("{}", name));
                assert_eq!(loggable(&path), MALFORMED, "{path}");
            }
        }
        assert_eq!(loggable("/api/users//inviter"), MALFORMED);
        assert_eq!(loggable("/api/groups//members/gi_x"), MALFORMED);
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
