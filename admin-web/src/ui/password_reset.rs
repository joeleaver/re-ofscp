//! Admin-issued password resets (docs/decisions/0033): the fallback when
//! the provider cannot mail a recovery token. The token is shown once, for
//! the admin to hand to the user, who spends it with "forgot password" in
//! their client (`POST /api/auth/recover/confirm`).

use re_ofscp_types::admin::PasswordResetIssued;
use rinch::prelude::*;

use super::common::{CopyButton, Pending, confirm_dialog, failure};
use crate::logic::request;
use crate::logic::time::display;
use crate::session::Session;

/// The confirmation [`PasswordReset`] asks for issuing a token for
/// `handle`.
pub fn ask(handle: String) -> Pending<String> {
    Pending {
        title: "Issue a password reset?".to_owned(),
        message: format!(
            "This makes a one-time token that sets a new password for {handle} and signs out \
             all of their devices once used. Any earlier reset token for {handle} stops \
             working. Hand it to the user through a channel you trust."
        ),
        confirm: format!("Issue a token for {handle}"),
        action: handle,
    }
}

/// What the panel says the token is for.
fn issued_for(issued: &PasswordResetIssued) -> String {
    format!(
        "For {}; usable once, until {}.",
        issued.handle,
        display(&issued.expires_at)
    )
}

/// The confirmation dialog for a reset `pending` holds, and the issued
/// token once there is one.
#[component]
pub fn PasswordReset(pending: Signal<Option<Pending<String>>>) -> NodeHandle {
    let session = use_store::<Session>();
    let busy = Signal::new(false);
    let error = Signal::new(None::<String>);
    let issued = Signal::new(None::<PasswordResetIssued>);
    let issue = move |handle: String| {
        busy.set(true);
        spawn_local(async move {
            let call = request::issue_password_reset(&handle);
            match session.call::<PasswordResetIssued>(call).await {
                Ok(token) => {
                    busy.set(false);
                    pending.set(None);
                    issued.set(Some(token));
                }
                Err(e) => {
                    if let Some(m) = failure(&e) {
                        busy.set(false);
                        error.set(Some(m));
                    }
                }
            }
        });
    };
    rsx! {
        div {
            if let Some(token) = issued.get() {
                div { class: "secret",
                    Text { weight: "600", "Reset token issued. Copy it now: it is never shown again." }
                    Text { size: "sm", {issued_for(&token)} }
                    div { class: "secret-value",
                        code { {token.token.clone()} }
                        CopyButton { text: token.token.clone() }
                    }
                    Group {
                        Button { variant: "default", size: "xs", onclick: move || issued.set(None),
                            "I've copied it; hide it"
                        }
                    }
                }
            }
            {confirm_dialog(__scope, pending, busy, error, issue)}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_confirmation_names_the_account() {
        let p = ask("alice".to_owned());
        assert_eq!(p.action, "alice");
        assert!(p.message.contains("signs out"), "{}", p.message);
        assert!(p.confirm.ends_with("alice"));
    }

    #[test]
    fn the_panel_says_whom_the_token_is_for() {
        let issued = PasswordResetIssued {
            handle: "alice".to_owned(),
            token: "rt_x".to_owned(),
            expires_at: "2026-12-31T12:00:00Z".to_owned(),
        };
        let s = issued_for(&issued);
        assert!(s.starts_with("For alice; usable once, until "), "{s}");
        assert!(!s.contains("rt_x"));
    }
}
