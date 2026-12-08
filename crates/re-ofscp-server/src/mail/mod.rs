//! Outbound mail (docs/decisions/0033).
//!
//! Everything this provider mails goes through one seam, [`MailSender`], so
//! the transport is a deployment choice, not a code change. One transport
//! exists today, SMTP ([`smtp::SmtpSender`], over rustls with `lettre`);
//! which one runs is chosen by `MAIL_TRANSPORT` ([`config::MailConfig`]).
//! Another transport (an HTTPS mail API, say) would be another
//! implementation and another `MAIL_TRANSPORT` value; nothing else would
//! move.
//!
//! With no transport configured (the default: jkbase has no outbound mail)
//! there is no sender, and features that need one are not offered: account
//! recovery by email is not advertised and `POST /api/auth/recover`
//! answers `503` with no `Retry-After` (§4.1.3, lost-conn/ofscp#71).
//!
//! Senders never log an address or a message body: a recovery mail carries
//! a token, and the address is personal data.

pub mod config;
pub mod smtp;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

pub use config::{MailConfig, SmtpConfig, SmtpTls};

/// One plain-text message to one recipient.
#[derive(Clone, PartialEq, Eq)]
pub struct Mail {
    /// The recipient's address, already checked plausible
    /// (`accounts::recovery_email`).
    pub to: String,
    /// The subject line.
    pub subject: String,
    /// The plain-text body.
    pub body: String,
}

impl std::fmt::Debug for Mail {
    /// Neither the address nor the body (which may hold a token) is shown.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mail")
            .field("subject", &self.subject)
            .finish_non_exhaustive()
    }
}

/// Why a message was not handed to the transport. The text names the kind
/// of failure only, never the recipient or the body.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SendError {
    /// The message could not be built (an address the transport refused).
    #[error("the message could not be built: {0}")]
    Message(String),
    /// The transport failed: unreachable, timed out, refused, or rejected
    /// the message.
    #[error("the mail transport failed: {0}")]
    Transport(String),
}

/// The future [`MailSender::send`] returns.
pub type SendFuture<'a> = Pin<Box<dyn Future<Output = Result<(), SendError>> + Send + 'a>>;

/// Delivers mail. Implementations bound their own time (connect and send
/// timeouts), contact only the host the operator configured, and never log
/// recipients or bodies.
pub trait MailSender: Send + Sync + std::fmt::Debug {
    /// Hand `mail` to the transport. `Ok` means accepted for delivery, not
    /// delivered.
    fn send<'a>(&'a self, mail: &'a Mail) -> SendFuture<'a>;
}

/// Why the configured sender could not be set up.
#[derive(Debug, thiserror::Error)]
#[error("setting up the mail transport: {0}")]
pub struct BuildError(pub String);

/// The sender `config` describes, or `None` when no transport is
/// configured.
pub fn from_config(config: Option<&MailConfig>) -> Result<Option<Arc<dyn MailSender>>, BuildError> {
    Ok(match config {
        None => None,
        Some(MailConfig::Smtp(smtp)) => Some(Arc::new(smtp::SmtpSender::new(smtp)?)),
    })
}
