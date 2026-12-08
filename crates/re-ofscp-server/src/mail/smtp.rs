//! The SMTP [`MailSender`] (docs/decisions/0033), on `lettre` over rustls.
//!
//! - It connects only to the configured `SMTP_HOST`: recipients never
//!   choose a host, so the outbound-request rules for user-named hosts
//!   (CLAUDE.md, security requirement 3) have nothing to apply to.
//! - TLS is required: `STARTTLS` must succeed before anything is sent
//!   (credentials included), or the connection is TLS from the first byte.
//!   Certificates are verified against the bundled Mozilla roots, TLS 1.2
//!   at least.
//! - Each command, and the connect, times out after [`COMMAND_TIMEOUT`],
//!   and a whole send after [`SEND_TIMEOUT`].
//! - Errors are reported by kind only. A server's reply can quote the
//!   recipient, so its text is never logged or returned.

use std::time::Duration;

use lettre::message::Mailbox;
use lettre::message::header::ContentType;
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{CertificateStore, Tls, TlsParameters, TlsVersion};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

use super::{BuildError, Mail, MailSender, SendError, SendFuture, SmtpConfig, SmtpTls};

/// Longest wait for the connect and for each SMTP command.
pub const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

/// Longest a whole send may take. The server is the operator's own relay
/// (a submission server, not a remote MX), which answers in well under
/// this; a send that takes longer holds a recovery worker, so it is cut
/// short (docs/decisions/0033).
pub const SEND_TIMEOUT: Duration = Duration::from_secs(30);

/// Sends mail through one configured SMTP server.
pub struct SmtpSender {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

impl std::fmt::Debug for SmtpSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpSender").finish_non_exhaustive()
    }
}

impl SmtpSender {
    /// A sender for `config`. Nothing is contacted until the first send.
    pub fn new(config: &SmtpConfig) -> Result<Self, BuildError> {
        let tls = TlsParameters::builder(config.host.clone())
            .certificate_store(CertificateStore::WebpkiRoots)
            .set_min_tls_version(TlsVersion::Tlsv12)
            .build_rustls()
            .map_err(|e| BuildError(format!("TLS parameters: {e}")))?;
        let tls = match config.tls {
            SmtpTls::StartTls => Tls::Required(tls),
            SmtpTls::Implicit => Tls::Wrapper(tls),
        };
        let mut builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&config.host)
            .port(config.port)
            .tls(tls)
            .timeout(Some(COMMAND_TIMEOUT));
        if let Some((user, pass)) = &config.credentials {
            builder = builder.credentials(Credentials::new(user.clone(), pass.0.clone()));
        }
        let from = config
            .from
            .parse::<Mailbox>()
            .map_err(|_| BuildError("MAIL_FROM is not an address the mailer accepts".to_owned()))?;
        Ok(Self {
            transport: builder.build(),
            from,
        })
    }

    async fn deliver(&self, mail: &Mail) -> Result<(), SendError> {
        let to = mail
            .to
            .parse::<Mailbox>()
            .map_err(|_| SendError::Message("the recipient address was refused".to_owned()))?;
        let message = Message::builder()
            .from(self.from.clone())
            .to(to)
            .subject(mail.subject.clone())
            .header(ContentType::TEXT_PLAIN)
            .body(mail.body.clone())
            .map_err(|_| SendError::Message("the message could not be assembled".to_owned()))?;
        match tokio::time::timeout(SEND_TIMEOUT, self.transport.send(message)).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => Err(SendError::Transport(kind(&e).to_owned())),
            Err(_) => Err(SendError::Transport("timed out".to_owned())),
        }
    }
}

/// What went wrong, without the server's words.
fn kind(e: &lettre::transport::smtp::Error) -> &'static str {
    if e.is_timeout() {
        "timed out"
    } else if e.is_tls() {
        "TLS failed"
    } else if e.is_permanent() {
        "permanently refused"
    } else if e.is_transient() {
        "temporarily refused"
    } else if e.is_client() {
        "client error"
    } else {
        "connection failed"
    }
}

impl MailSender for SmtpSender {
    fn send<'a>(&'a self, mail: &'a Mail) -> SendFuture<'a> {
        Box::pin(self.deliver(mail))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Redacted;

    #[test]
    fn senders_build_for_both_tls_modes_without_contacting_anything() {
        for tls in [SmtpTls::StartTls, SmtpTls::Implicit] {
            let sender = SmtpSender::new(&SmtpConfig {
                host: "smtp.example.com".to_owned(),
                port: tls.default_port(),
                tls,
                credentials: Some(("mailer".to_owned(), Redacted("secret-pass".to_owned()))),
                from: "no-reply@social.example".to_owned(),
            })
            .unwrap();
            assert!(!format!("{sender:?}").contains("secret-pass"));
        }
    }
}
