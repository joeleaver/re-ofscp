//! Mail through Resend's HTTPS API (docs/decisions/0033):
//! `POST https://api.resend.com/emails` with `Authorization: Bearer
//! <RESEND_API_KEY>` and a JSON body of `from`, `to`, `subject` and `text`.
//!
//! It goes through the outbound client (docs/decisions/0006), so https
//! only, public addresses only, no redirects, bounded time and body. Its
//! client has its own slots and an open federation policy: Resend is
//! infrastructure the operator chose, not a federation peer, so an
//! allow-list policy must not cut recovery mail off. Any status but `2xx`
//! is a failure, reported by its code alone: the answer's body is never
//! read, so it cannot reach a log.

use std::str::FromStr;
use std::sync::Arc;

use axum::http::{HeaderMap, HeaderValue, header};
use futures_util::future::BoxFuture;
use lettre::Address;
use lettre::message::Mailbox;
use re_ofscp_types::Authority;
use serde::Serialize;

use super::{Mail, MailError, MailSender, SEND_TIMEOUT};
use crate::config::Redacted;
use crate::federation::FederationPolicy;
use crate::outbound::{OutboundClient, OutboundConfig, OutboundError};

/// Resend's API host.
pub const API_HOST: &str = "api.resend.com";
/// The path messages are posted to.
pub const EMAILS_PATH: &str = "/emails";

/// Most sends to Resend in flight at once.
const IN_FLIGHT: usize = 8;

/// Resend's API, as an authority.
pub fn api_authority() -> Result<Authority, super::BuildError> {
    Authority::parse_canonical(API_HOST)
        .map_err(|e| super::BuildError::Resend(format!("{API_HOST}: {e}")))
}

/// The JSON body of `POST /emails`.
#[derive(Serialize)]
struct Email<'a> {
    from: String,
    to: [&'a str; 1],
    subject: &'a str,
    text: &'a str,
}

/// The request for `mail` from `from`: its body. (The headers are fixed:
/// [`ResendSender::headers`].)
pub fn body(from: &Mailbox, mail: &Mail) -> Result<Vec<u8>, MailError> {
    Address::from_str(&mail.to).map_err(|_| MailError::Recipient)?;
    serde_json::to_vec(&Email {
        from: from.to_string(),
        to: [mail.to.as_str()],
        subject: &mail.subject,
        text: &mail.text,
    })
    .map_err(|_| MailError::Transport("encoding the request"))
}

/// Sends through Resend.
pub struct ResendSender {
    client: Arc<OutboundClient>,
    api: Authority,
    authorization: HeaderValue,
    from: Mailbox,
}

impl std::fmt::Debug for ResendSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResendSender")
            .field("api", &self.api)
            .field("authorization", &"<redacted>")
            .field("from", &self.from)
            .finish_non_exhaustive()
    }
}

impl ResendSender {
    /// The client production sends with: the outbound rules, its own
    /// slots, [`SEND_TIMEOUT`], and an open federation policy (see the
    /// module docs).
    pub fn client() -> Result<Arc<OutboundClient>, super::BuildError> {
        let mut config = OutboundConfig::new(Vec::new(), Arc::new(FederationPolicy::open()));
        config.timeout = SEND_TIMEOUT;
        config.max_in_flight = IN_FLIGHT;
        config.max_in_flight_per_target = IN_FLIGHT;
        OutboundClient::new(&config)
            .map(Arc::new)
            .map_err(|e| super::BuildError::Resend(e.to_string()))
    }

    /// A sender posting to `https://{api}/emails` through `client`.
    pub fn new(
        client: Arc<OutboundClient>,
        api: Authority,
        api_key: &Redacted<String>,
        from: Mailbox,
    ) -> Result<Self, super::BuildError> {
        let mut authorization =
            HeaderValue::from_str(&format!("Bearer {}", api_key.0)).map_err(|_| {
                super::BuildError::Resend("RESEND_API_KEY is not a header value".into())
            })?;
        authorization.set_sensitive(true);
        Ok(Self {
            client,
            api,
            authorization,
            from,
        })
    }

    /// The headers of every request.
    fn headers(&self) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, self.authorization.clone());
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        headers
    }

    async fn post(&self, mail: &Mail) -> Result<(), MailError> {
        let body = body(&self.from, mail)?;
        let ready = self
            .client
            .ready(&self.api, EMAILS_PATH)
            .await
            .map_err(outbound)?;
        let posted = self
            .client
            .post(ready, self.headers(), body)
            .await
            .map_err(outbound)?;
        if posted.status.is_success() {
            Ok(())
        } else {
            Err(MailError::Refused(posted.status.as_u16()))
        }
    }
}

/// The category of an outbound failure, with nothing from the peer.
fn outbound(e: OutboundError) -> MailError {
    match e {
        OutboundError::Timeout => MailError::Timeout,
        OutboundError::Redirect(status) => MailError::Refused(status),
        OutboundError::Busy(_) => MailError::Transport("too many sends in flight"),
        OutboundError::Denied(_) | OutboundError::PolicyUnknown | OutboundError::Refused(_) => {
            MailError::Transport("refused by the outbound rules")
        }
        OutboundError::TooLarge(_) => MailError::Transport("answer too large"),
        OutboundError::Network(_) => MailError::Transport("network or TLS failure"),
    }
}

impl MailSender for ResendSender {
    fn send<'a>(&'a self, mail: &'a Mail) -> BoxFuture<'a, Result<(), MailError>> {
        Box::pin(self.post(mail))
    }

    fn transport(&self) -> &'static str {
        "resend"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mail(to: &str) -> Mail {
        Mail {
            to: to.to_owned(),
            subject: "Reset your password".to_owned(),
            text: "code: rt_abc".to_owned(),
        }
    }

    #[test]
    fn the_body_has_from_to_subject_and_text() {
        let from = Mailbox::from_str("re-ofscp <no-reply@m.jkbase.app>").unwrap();
        let body = body(&from, &mail("alice@example.net")).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "from": "re-ofscp <no-reply@m.jkbase.app>",
                "to": ["alice@example.net"],
                "subject": "Reset your password",
                "text": "code: rt_abc",
            })
        );
        assert_eq!(
            super::body(&from, &mail("not an address")),
            Err(MailError::Recipient)
        );
    }

    #[test]
    fn the_key_is_sensitive_and_never_printed() {
        let key = Redacted("re_secret_key".to_owned());
        let sender = ResendSender::new(
            ResendSender::client().unwrap(),
            api_authority().unwrap(),
            &key,
            Mailbox::from_str("a@b.example").unwrap(),
        )
        .unwrap();
        let headers = sender.headers();
        assert!(headers[header::AUTHORIZATION].is_sensitive());
        assert_eq!(headers[header::AUTHORIZATION], "Bearer re_secret_key");
        assert!(!format!("{sender:?}").contains("re_secret_key"));
    }
}
