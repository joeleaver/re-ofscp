//! `GET /recover`: the web recovery page at the recovery link (§4.1.3,
//! docs/decisions/0035 and 0033).
//!
//! The page performs the confirm step: a recovery code, which
//! `recover.js` fills from `?token=` (and then hides), and the new password
//! typed twice, posted to `POST /api/auth/recover/confirm` from
//! `recover.js`. The server never reads the query string, so the token is
//! neither echoed nor logged.
//!
//! It is served whether or not recovery mail is configured, as the confirm
//! endpoint is: an admin-issued token (0033 *Admin-issued resets*) is spent
//! the same way, and is the only kind on a provider without mail. What
//! changes is the advice for a dead code: request a new mail, or ask an
//! administrator.

use axum::extract::State;
use axum::response::Response;
use re_ofscp_types::auth::{MAX_PASSWORD_LEN, MIN_PASSWORD_LEN};

use super::{Page, escape};
use crate::AppState;

/// `GET /recover`.
pub async fn page(State(state): State<AppState>) -> Response {
    let authority = state.config.domain.as_str();
    Page {
        title: "Set a new password",
        authority,
        scripts: &["recover.js"],
        main: form(authority, state.recovery.enabled()),
    }
    .render()
}

/// The recovery form. `mail` says whether this provider mails recovery
/// codes, which decides where the page sends someone for a new one.
fn form(authority: &str, mail: bool) -> String {
    let authority = escape(authority);
    let (source, token_help) = if mail {
        (
            "mail",
            "Paste the code from your recovery mail, or the one an \
             administrator gave you.",
        )
    } else {
        (
            "admin",
            "Paste the code an administrator of this provider gave you.",
        )
    };
    format!(
        "<section id=\"recover\" aria-labelledby=\"recover-title\">\n\
         <h1 id=\"recover-title\">Set a new password on {authority}</h1>\n\
         <noscript><p class=\"error\">This page needs JavaScript. You can also \
         reset your password from an OFSCP client.</p></noscript>\n\
         <form id=\"recover-form\" method=\"post\" action=\"/recover\" \
         data-source=\"{source}\" novalidate>\n\
         <div class=\"field\" id=\"token-field\">\n\
         <label for=\"token\">Recovery code</label>\n\
         <input id=\"token\" name=\"token\" type=\"text\" required \
         autocomplete=\"one-time-code\" autocapitalize=\"none\" spellcheck=\"false\" \
         aria-describedby=\"token-help\">\n\
         <p class=\"help\" id=\"token-help\">{token_help}</p>\n\
         </div>\n\
         <p class=\"note\" id=\"token-note\" hidden>Using the recovery code \
         from your link.</p>\n\
         <div class=\"field\">\n\
         <label for=\"password\">New password</label>\n\
         <input id=\"password\" name=\"password\" type=\"password\" required \
         data-min-bytes=\"{min}\" data-max-bytes=\"{max}\" \
         autocomplete=\"new-password\" \
         aria-describedby=\"password-help\">\n\
         <p class=\"help\" id=\"password-help\">At least {min} characters. \
         Accented letters, emoji and other \
         non-English characters may count as more than one.</p>\n\
         </div>\n\
         <div class=\"field\">\n\
         <label for=\"password2\">Repeat new password</label>\n\
         <input id=\"password2\" name=\"password2\" type=\"password\" required \
         autocomplete=\"new-password\">\n\
         </div>\n\
         <p class=\"error\" id=\"form-error\" role=\"alert\" hidden></p>\n\
         <button type=\"submit\" id=\"submit\" disabled>Set new password</button>\n\
         </form>\n\
         </section>\n\
         <section id=\"done\" aria-labelledby=\"done-title\" hidden>\n\
         <h1 id=\"done-title\" tabindex=\"-1\">Your password is changed</h1>\n\
         <p>Every device that was signed in to your account on \
         <strong>{authority}</strong> has been signed out.</p>\n\
         <p>To keep using your account, open your OFSCP client and sign in \
         again with your handle and the new password. Do the same on each of \
         your other devices.</p>\n\
         <p>This page keeps nothing.</p>\n\
         </section>\n",
        token_help = escape(token_help),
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
    fn every_input_has_a_label() {
        for mail in [true, false] {
            let html = form("social.example", mail);
            for id in ["token", "password", "password2"] {
                assert!(html.contains(&format!("<input id=\"{id}\"")), "{id}");
                assert!(html.contains(&format!("<label for=\"{id}\">")), "{id}");
            }
        }
    }

    #[test]
    fn the_advice_follows_the_token_source() {
        assert!(form("social.example", true).contains("data-source=\"mail\""));
        let admin = form("social.example", false);
        assert!(admin.contains("data-source=\"admin\""));
        assert!(!admin.contains("recovery mail"));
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
