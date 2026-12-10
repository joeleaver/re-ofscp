//! `GET /register`: the web sign-up page at the account-invite link
//! (§4.1.1, docs/decisions/0035).
//!
//! The page follows the configured registration mode. `closed` says so and
//! offers no form. `invite` asks for an invite code, which `register.js`
//! fills from `?invite=` (and then hides). `open` asks for none, since an
//! open provider ignores invite tokens. The form posts to
//! `POST /api/auth/register` from `register.js`; the server never reads the
//! query string, so the token is neither echoed nor logged.

use axum::extract::State;
use axum::response::Response;
use re_ofscp_types::auth::{MAX_PASSWORD_LEN, MIN_PASSWORD_LEN, RegistrationMode};

use super::{Page, escape};
use crate::AppState;

/// The handle grammar of §2.2.1 (`ofscp_core::actor::is_valid_handle`) as
/// an HTML `pattern`, so the browser can say what is wrong before posting.
/// The provider still checks it.
const HANDLE_PATTERN: &str = r"[a-z0-9_\-]{3,32}";

/// `GET /register`.
pub async fn page(State(state): State<AppState>) -> Response {
    let authority = state.config.domain.as_str();
    let main = match state.config.registration {
        RegistrationMode::Closed => closed(),
        RegistrationMode::Invite => form(authority, true),
        // `open`, and any mode this version does not know, which §4.1.1
        // has clients treat as open; the provider's errors still apply.
        _ => form(authority, false),
    };
    Page {
        title: "Create an account",
        authority,
        scripts: &["register.js"],
        main,
    }
    .render()
}

/// The page when registration is closed.
fn closed() -> String {
    "<h1>Sign-ups are closed</h1>\n\
     <p>This provider does not accept sign-ups. Accounts here are created by \
     its administrators. If you were sent an invite link, ask its sender to \
     check it with them.</p>\n"
        .to_owned()
}

/// The sign-up form, with an invite-code field when `invite`.
fn form(authority: &str, invite: bool) -> String {
    let authority = escape(authority);
    let mode = if invite { "invite" } else { "open" };
    let invite_field = if invite {
        "<div class=\"field\" id=\"invite-field\">\n\
         <label for=\"invite\">Invite code</label>\n\
         <input id=\"invite\" name=\"invite\" type=\"text\" required \
         autocomplete=\"off\" autocapitalize=\"none\" spellcheck=\"false\" \
         aria-describedby=\"invite-help\">\n\
         <p class=\"help\" id=\"invite-help\">This provider needs an invite to \
         sign up. Paste the code you were sent, or open the invite link.</p>\n\
         </div>\n\
         <p class=\"note\" id=\"invite-note\" hidden>Using the invite from your link.</p>\n"
    } else {
        ""
    };
    format!(
        "<section id=\"signup\" aria-labelledby=\"signup-title\">\n\
         <h1 id=\"signup-title\">Create an account on {authority}</h1>\n\
         <noscript><p class=\"error\">This page needs JavaScript. You can also \
         sign up from an OFSCP client.</p></noscript>\n\
         <form id=\"register-form\" method=\"post\" action=\"/register\" \
         data-mode=\"{mode}\" novalidate>\n\
         {invite_field}\
         <div class=\"field\">\n\
         <label for=\"handle\">Handle</label>\n\
         <input id=\"handle\" name=\"handle\" type=\"text\" required \
         minlength=\"3\" maxlength=\"32\" pattern=\"{pattern}\" \
         autocomplete=\"username\" autocapitalize=\"none\" spellcheck=\"false\" \
         aria-describedby=\"handle-help\">\n\
         <p class=\"help\" id=\"handle-help\">3 to 32 characters: lowercase \
         letters, digits, <code>_</code> and <code>-</code>. Your address will \
         be <strong id=\"address\">handle@{authority}</strong>.</p>\n\
         </div>\n\
         <div class=\"field\">\n\
         <label for=\"password\">Password</label>\n\
         <input id=\"password\" name=\"password\" type=\"password\" required \
         data-min-bytes=\"{min}\" data-max-bytes=\"{max}\" \
         autocomplete=\"new-password\" \
         aria-describedby=\"password-help\">\n\
         <p class=\"help\" id=\"password-help\">At least {min} characters. \
         Accented letters, emoji and other \
         non-English characters may count as more than one.</p>\n\
         </div>\n\
         <div class=\"field\">\n\
         <label for=\"password2\">Repeat password</label>\n\
         <input id=\"password2\" name=\"password2\" type=\"password\" required \
         autocomplete=\"new-password\">\n\
         </div>\n\
         <div class=\"field\">\n\
         <label for=\"email\">Recovery email (optional)</label>\n\
         <input id=\"email\" name=\"email\" type=\"email\" autocomplete=\"email\" \
         aria-describedby=\"email-help\">\n\
         <p class=\"help\" id=\"email-help\">Used only to reset your password, \
         where this provider supports it.</p>\n\
         </div>\n\
         <p class=\"error\" id=\"form-error\" role=\"alert\" hidden></p>\n\
         <button type=\"submit\" id=\"submit\" disabled>Create account</button>\n\
         </form>\n\
         </section>\n\
         <section id=\"done\" aria-labelledby=\"done-title\" hidden>\n\
         <h1 id=\"done-title\" tabindex=\"-1\">Your account exists</h1>\n\
         <p>Your address is <strong id=\"done-address\"></strong>.</p>\n\
         <p>To start using it, open an OFSCP client, choose to sign in, and \
         enter:</p>\n\
         <ul>\n<li>provider: <strong>{authority}</strong></li>\n\
         <li>handle: <strong id=\"done-handle\"></strong></li>\n\
         <li>the password you chose.</li>\n</ul>\n\
         <p>Your client registers its own key with the provider; this page \
         keeps nothing.</p>\n\
         </section>\n",
        pattern = escape(HANDLE_PATTERN),
        min = MIN_PASSWORD_LEN,
        max = MAX_PASSWORD_LEN,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The password's bounds are in bytes, as the provider counts them, for
    /// the script to check; minlength/maxlength would count UTF-16 units.
    #[test]
    fn the_password_bounds_are_bytes() {
        let html = form("social.example", true);
        let start = html.find("<input id=\"password\"").unwrap();
        let input = &html[start..start + html[start..].find('>').unwrap()];
        assert!(
            input.contains(&format!(
                "data-min-bytes=\"{MIN_PASSWORD_LEN}\" data-max-bytes=\"{MAX_PASSWORD_LEN}\""
            )),
            "{input}"
        );
        assert!(
            !input.contains("minlength") && !input.contains("maxlength"),
            "{input}"
        );
    }

    #[test]
    fn the_invite_field_is_only_in_invite_mode() {
        assert!(form("social.example", true).contains("id=\"invite\""));
        assert!(!form("social.example", false).contains("id=\"invite\""));
        assert!(!closed().contains("<form"));
    }

    #[test]
    fn every_input_has_a_label() {
        let html = form("social.example", true);
        for id in ["invite", "handle", "password", "password2", "email"] {
            assert!(html.contains(&format!("<input id=\"{id}\"")), "{id}");
            assert!(html.contains(&format!("<label for=\"{id}\">")), "{id}");
        }
    }

    #[test]
    fn nothing_is_inline() {
        let html = form("social.example", true);
        assert!(!html.contains(" style="));
        assert!(!html.contains("<script"));
        // No event-handler attribute (` onclick=` and the like).
        let handlers = html.match_indices(" on").filter(|(i, _)| {
            html[i + 3..]
                .chars()
                .find(|c| !c.is_ascii_lowercase())
                .is_some_and(|c| c == '=')
        });
        assert_eq!(handlers.count(), 0);
    }
}
