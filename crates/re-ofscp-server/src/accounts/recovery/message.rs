//! The recovery mail's text (docs/decisions/0033).
//!
//! Plain text only, with the token on a line of its own. No link: this
//! provider serves no recovery page, so the user pastes the token into
//! their OFSCP app, which calls `POST /api/auth/recover/confirm`
//! (§4.1.3, lost-conn/ofscp#71 lets a link be added once a page exists).
//! Everything in it but the token is the account's own handle and our
//! domain, both from fixed grammars, so nothing a stranger wrote can
//! reach the message.

use re_ofscp_types::Authority;

use super::tokens::MAIL_TTL_SECS;
use crate::mail::Mail;

/// The message mailing `token` for `handle@domain` to `to`.
pub fn recovery_mail(domain: &Authority, handle: &str, to: &str, token: &str) -> Mail {
    let minutes = MAIL_TTL_SECS / 60;
    Mail {
        to: to.to_owned(),
        subject: format!("Reset your password on {domain}"),
        text: format!(
            "Someone asked to reset the password of {handle}@{domain}.\n\
             \n\
             Your recovery code is:\n\
             \n\
             {token}\n\
             \n\
             Enter it in your app with a new password within {minutes} minutes. \
             It works once, and only the newest code you were sent works.\n\
             \n\
             Resetting the password signs out every device of the account; \
             sign in again on each with the new password.\n\
             \n\
             If you did not ask for this, ignore this message: your password \
             stays as it is.\n"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mail_names_the_account_and_carries_the_token_alone_on_a_line() {
        let domain = Authority::parse_canonical("social.example").unwrap();
        let m = recovery_mail(&domain, "alice", "alice@example.net", "rt_tok");
        assert_eq!(m.to, "alice@example.net");
        assert_eq!(m.subject, "Reset your password on social.example");
        assert!(m.text.contains("alice@social.example"));
        assert!(m.text.lines().any(|l| l == "rt_tok"), "{}", m.text);
        assert!(m.text.contains("30 minutes"));
    }
}
