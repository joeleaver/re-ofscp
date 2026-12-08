//! Outgoing mail: the account-recovery messages (spec §4.1.3,
//! docs/decisions/0033).
//!
//! [`MailSender`] is the seam. Production has two implementations, chosen
//! by `MAIL_TRANSPORT` ([`config`]): [`smtp::SmtpSender`] and
//! [`resend::ResendSender`]. Tests put a fake behind it.
//!
//! A [`Mail`] holds a recovery token in its text and a person's address in
//! `to`, so neither ever reaches a log: its `Debug` redacts both, and the
//! errors here carry only a category and a status code, never a server's
//! reply, which could quote the message or the address.

pub mod config;
pub mod resend;
pub mod smtp;

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::BoxFuture;

use self::config::{MailConfig, Transport};

/// How long one send may take, whatever the transport, from connecting to
/// the server's acceptance.
pub const SEND_TIMEOUT: Duration = Duration::from_secs(15);

/// One message, in plain text.
#[derive(Clone, PartialEq, Eq)]
pub struct Mail {
    /// The recipient's address.
    pub to: String,
    /// The subject line.
    pub subject: String,
    /// The body.
    pub text: String,
}

impl fmt::Debug for Mail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mail")
            .field("to", &"<redacted>")
            .field("subject", &self.subject)
            .field("text", &"<redacted>")
            .finish()
    }
}

/// Why a message was not accepted. Nothing in it quotes the message, the
/// address or the server's reply.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MailError {
    /// The recipient address cannot be used by this transport.
    #[error("the recipient address is not usable")]
    Recipient,
    /// The server refused the message, with this status (HTTP or SMTP).
    #[error("the mail server refused the message with status {0}")]
    Refused(u16),
    /// The send did not finish within [`SEND_TIMEOUT`].
    #[error("the mail server did not answer in time")]
    Timeout,
    /// Connecting, TLS, or the conversation failed (a category only).
    #[error("mail transport failed: {0}")]
    Transport(&'static str),
}

/// Sends mail.
pub trait MailSender: Send + Sync + fmt::Debug {
    /// Send `mail`; `Ok` once the server has accepted it.
    fn send<'a>(&'a self, mail: &'a Mail) -> BoxFuture<'a, Result<(), MailError>>;

    /// The transport's name, for logs (`smtp`, `resend`).
    fn transport(&self) -> &'static str;
}

/// Why the configured sender could not be built.
#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    /// The SMTP transport could not be set up.
    #[error("setting up SMTP: {0}")]
    Smtp(String),
    /// The Resend sender could not be set up.
    #[error("setting up Resend: {0}")]
    Resend(String),
}

/// The sender `config` describes, greeting SMTP servers as `hello` (our
/// own host name).
pub fn build(config: &MailConfig, hello: &str) -> Result<Arc<dyn MailSender>, BuildError> {
    Ok(match &config.transport {
        Transport::Smtp(smtp) => Arc::new(smtp::SmtpSender::new(smtp, config.from.clone(), hello)?),
        Transport::Resend { api_key } => Arc::new(resend::ResendSender::new(
            resend::ResendSender::client()?,
            resend::api_authority()?,
            api_key,
            config.from.clone(),
        )?),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mail_never_prints_its_address_or_body() {
        let mail = Mail {
            to: "alice@example.net".to_owned(),
            subject: "Reset your password".to_owned(),
            text: "your code: rt_secret".to_owned(),
        };
        let printed = format!("{mail:?}");
        assert!(!printed.contains("alice@"), "{printed}");
        assert!(!printed.contains("rt_secret"), "{printed}");
        assert!(printed.contains("Reset your password"));
    }
}
