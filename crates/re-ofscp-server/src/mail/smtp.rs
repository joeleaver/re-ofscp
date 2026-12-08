//! Mail over SMTP submission with `lettre` (docs/decisions/0033).
//!
//! Always TLS: implicit on port 465, STARTTLS everywhere else, and STARTTLS
//! is *required* (a server that does not offer it is sent nothing, not
//! even credentials). Certificates are checked against the bundled Mozilla
//! roots with rustls, TLS 1.2 at least. Each send has [`SEND_TIMEOUT`] for
//! the whole conversation and the same per command.
//!
//! The SMTP host is the operator's choice, not someone else's, so the
//! outbound rules for user-named hosts (CLAUDE.md, security requirement
//! 3) do not apply; TLS and the timeouts do.

use std::str::FromStr;

use futures_util::future::BoxFuture;
use lettre::message::header::ContentType;
use lettre::message::{Mailbox, Message};
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{CertificateStore, Tls, TlsParameters, TlsVersion};
use lettre::transport::smtp::extension::ClientId;
use lettre::{Address, AsyncSmtpTransport, AsyncTransport, Tokio1Executor};

use super::config::{SmtpConfig, SmtpTls};
use super::{BuildError, Mail, MailError, MailSender, SEND_TIMEOUT};

/// Sends over SMTP.
pub struct SmtpSender {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
    /// Our host name: the greeting and the right side of `Message-ID`s.
    hello: String,
    host: String,
    port: u16,
}

impl std::fmt::Debug for SmtpSender {
    // The transport holds the credentials: never printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpSender")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("from", &self.from)
            .finish_non_exhaustive()
    }
}

impl SmtpSender {
    /// A sender for `config`, from `from`, greeting as `hello`.
    pub fn new(config: &SmtpConfig, from: Mailbox, hello: &str) -> Result<Self, BuildError> {
        let tls = TlsParameters::builder(config.host.clone())
            .certificate_store(CertificateStore::WebpkiRoots)
            .set_min_tls_version(TlsVersion::Tlsv12)
            .build_rustls()
            .map_err(|_| BuildError::Smtp("the TLS settings could not be built".to_owned()))?;
        let tls = match config.tls {
            SmtpTls::Implicit => Tls::Wrapper(tls),
            SmtpTls::StartTls => Tls::Required(tls),
        };
        let mut builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&config.host)
            .port(config.port)
            .tls(tls)
            .timeout(Some(SEND_TIMEOUT))
            .hello_name(ClientId::Domain(hello.to_owned()));
        if let Some((user, password)) = &config.credentials {
            builder = builder.credentials(Credentials::new(user.clone(), password.0.clone()));
        }
        Ok(Self {
            transport: builder.build(),
            from,
            hello: hello.to_owned(),
            host: config.host.clone(),
            port: config.port,
        })
    }

    async fn deliver(&self, mail: &Mail) -> Result<(), MailError> {
        let message = message(&self.from, &self.hello, mail)?;
        match tokio::time::timeout(SEND_TIMEOUT, self.transport.send(message)).await {
            Err(_) => Err(MailError::Timeout),
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => Err(category(&e)),
        }
    }
}

/// `mail` as a plain-text message from `from`, with a fresh `Message-ID`
/// on `hello`.
pub fn message(from: &Mailbox, hello: &str, mail: &Mail) -> Result<Message, MailError> {
    let to = Address::from_str(&mail.to).map_err(|_| MailError::Recipient)?;
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|_| MailError::Transport("random source failed"))?;
    let id: String = id.iter().map(|b| format!("{b:02x}")).collect();
    Message::builder()
        .from(from.clone())
        .to(Mailbox::new(None, to))
        .subject(mail.subject.clone())
        .message_id(Some(format!("<{id}@{hello}>")))
        .header(ContentType::TEXT_PLAIN)
        .body(mail.text.clone())
        .map_err(|_| MailError::Transport("building the message"))
}

/// What went wrong, without the server's words (they may quote the
/// address).
fn category(e: &lettre::transport::smtp::Error) -> MailError {
    if let Some(code) = e.status() {
        return MailError::Refused(code.into());
    }
    if e.is_timeout() {
        MailError::Timeout
    } else if e.is_tls() {
        MailError::Transport("TLS failure")
    } else {
        MailError::Transport("connection or protocol failure")
    }
}

impl MailSender for SmtpSender {
    fn send<'a>(&'a self, mail: &'a Mail) -> BoxFuture<'a, Result<(), MailError>> {
        Box::pin(self.deliver(mail))
    }

    fn transport(&self) -> &'static str {
        "smtp"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Redacted;

    #[test]
    fn messages_are_plain_text_with_our_message_id() {
        let from = Mailbox::from_str("re-ofscp <no-reply@m.jkbase.app>").unwrap();
        let mail = Mail {
            to: "alice@example.net".to_owned(),
            subject: "Reset your password".to_owned(),
            text: "code: rt_abc".to_owned(),
        };
        let text = String::from_utf8(message(&from, "social.example", &mail).unwrap().formatted())
            .unwrap();
        assert!(
            text.contains("From: re-ofscp <no-reply@m.jkbase.app>"),
            "{text}"
        );
        assert!(text.contains("To: alice@example.net"), "{text}");
        assert!(text.contains("Subject: Reset your password"), "{text}");
        assert!(text.contains("Content-Type: text/plain"), "{text}");
        assert!(text.contains("@social.example>"), "{text}");
        let bad = Mail {
            to: "nobody".to_owned(),
            ..mail
        };
        assert_eq!(
            message(&from, "social.example", &bad).err(),
            Some(MailError::Recipient)
        );
    }

    #[test]
    fn the_password_is_never_printed() {
        let config = SmtpConfig {
            host: "smtp.example".to_owned(),
            port: 587,
            tls: SmtpTls::StartTls,
            credentials: Some(("mailer".to_owned(), Redacted("hunter2-secret".to_owned()))),
        };
        let from = Mailbox::from_str("a@b.example").unwrap();
        let sender = SmtpSender::new(&config, from, "social.example").unwrap();
        assert!(!format!("{sender:?}").contains("hunter2-secret"));
    }
}
