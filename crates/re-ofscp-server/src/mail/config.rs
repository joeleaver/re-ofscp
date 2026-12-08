//! The mail settings (docs/decisions/0033), read with the rest of the
//! configuration. On jkbase each is a project secret.
//!
//! | Variable | Meaning |
//! | --- | --- |
//! | `MAIL_TRANSPORT` | `smtp` or `resend`; unset turns recovery mail off |
//! | `MAIL_FROM` | the `From` mailbox, e.g. `re-ofscp <no-reply@m.example>` |
//! | `RESEND_API_KEY` | Resend's API key (`resend` only) |
//! | `SMTP_HOST` | the submission server (`smtp` only) |
//! | `SMTP_PORT` | `465` for implicit TLS, anything else STARTTLS; default `587` |
//! | `SMTP_USERNAME`, `SMTP_PASSWORD` | credentials, both or neither |
//!
//! Every mistake is an error, never a quiet "off": a setting for a
//! transport that is not chosen, a chosen transport missing what it needs,
//! or mail settings with no `MAIL_TRANSPORT`.

use std::str::FromStr;

use lettre::message::Mailbox;

use crate::config::{ConfigError, Redacted};

/// The SMTP submission port with STARTTLS (RFC 6409).
pub const SUBMISSION_PORT: u16 = 587;
/// The SMTP submission port with implicit TLS (RFC 8314).
pub const SUBMISSIONS_PORT: u16 = 465;

/// Every variable this module reads.
const VARS: [&str; 7] = [
    "MAIL_TRANSPORT",
    "MAIL_FROM",
    "RESEND_API_KEY",
    "SMTP_HOST",
    "SMTP_PORT",
    "SMTP_USERNAME",
    "SMTP_PASSWORD",
];

/// The SMTP-only variables.
const SMTP_VARS: [&str; 4] = ["SMTP_HOST", "SMTP_PORT", "SMTP_USERNAME", "SMTP_PASSWORD"];

/// How recovery mail is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailConfig {
    /// The `From` mailbox. With Resend its domain must be one verified
    /// there.
    pub from: Mailbox,
    /// The transport and its settings.
    pub transport: Transport,
}

/// A mail transport and its settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transport {
    /// SMTP submission, always over TLS.
    Smtp(SmtpConfig),
    /// Resend's HTTPS API.
    Resend {
        /// `Authorization: Bearer` for `POST /emails`.
        api_key: Redacted<String>,
    },
}

impl Transport {
    /// Its `MAIL_TRANSPORT` name.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Smtp(_) => "smtp",
            Self::Resend { .. } => "resend",
        }
    }
}

/// How TLS is set up with the SMTP server. There is no plaintext option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmtpTls {
    /// TLS from the first byte (port 465).
    Implicit,
    /// A plaintext greeting upgraded with STARTTLS, which is required: a
    /// server that does not offer it gets nothing.
    StartTls,
}

/// SMTP submission settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmtpConfig {
    /// The server's host name, which its certificate must name.
    pub host: String,
    /// Its port.
    pub port: u16,
    /// Implicit TLS on 465, STARTTLS otherwise.
    pub tls: SmtpTls,
    /// Username and password, if the server wants them.
    pub credentials: Option<(String, Redacted<String>)>,
}

fn invalid(name: &'static str, reason: impl Into<String>) -> ConfigError {
    ConfigError::Invalid {
        name,
        reason: reason.into(),
    }
}

/// A variable's value, trimmed; empty counts as unset.
fn var(get: &impl Fn(&str) -> Option<String>, name: &str) -> Option<String> {
    get(name)
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

/// The mail settings, or `None` when no `MAIL_TRANSPORT` (and no other
/// mail variable) is set.
pub fn from_lookup(
    get: &impl Fn(&str) -> Option<String>,
) -> Result<Option<MailConfig>, ConfigError> {
    let Some(transport) = var(get, "MAIL_TRANSPORT") else {
        if let Some(name) = VARS.into_iter().find(|n| var(get, n).is_some()) {
            return Err(invalid(
                name,
                "is set but MAIL_TRANSPORT is not; set MAIL_TRANSPORT to \"smtp\" or \"resend\"",
            ));
        }
        return Ok(None);
    };
    let from = var(get, "MAIL_FROM").ok_or(ConfigError::Missing("MAIL_FROM"))?;
    let from = Mailbox::from_str(&from).map_err(|_| {
        invalid(
            "MAIL_FROM",
            "must be a mailbox, e.g. `re-ofscp <no-reply@mail.example>`",
        )
    })?;
    let transport = match transport.as_str() {
        "resend" => resend(get)?,
        "smtp" => Transport::Smtp(smtp(get)?),
        other => {
            return Err(invalid(
                "MAIL_TRANSPORT",
                format!("{other:?} is not supported: use \"smtp\" or \"resend\""),
            ));
        }
    };
    Ok(Some(MailConfig { from, transport }))
}

fn resend(get: &impl Fn(&str) -> Option<String>) -> Result<Transport, ConfigError> {
    if let Some(name) = SMTP_VARS.into_iter().find(|n| var(get, n).is_some()) {
        return Err(invalid(
            name,
            "is an SMTP setting, but MAIL_TRANSPORT is \"resend\"",
        ));
    }
    let api_key = var(get, "RESEND_API_KEY").ok_or(ConfigError::Missing("RESEND_API_KEY"))?;
    // It goes into a header: printable ASCII without spaces.
    if !api_key.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(invalid(
            "RESEND_API_KEY",
            "must be printable ASCII without spaces",
        ));
    }
    Ok(Transport::Resend {
        api_key: Redacted(api_key),
    })
}

fn smtp(get: &impl Fn(&str) -> Option<String>) -> Result<SmtpConfig, ConfigError> {
    if var(get, "RESEND_API_KEY").is_some() {
        return Err(invalid(
            "RESEND_API_KEY",
            "is a Resend setting, but MAIL_TRANSPORT is \"smtp\"",
        ));
    }
    let host = var(get, "SMTP_HOST")
        .ok_or(ConfigError::Missing("SMTP_HOST"))?
        .to_ascii_lowercase();
    let valid_host = host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        });
    if !valid_host {
        return Err(invalid(
            "SMTP_HOST",
            "must be a host name (no port, scheme or address literal)",
        ));
    }
    let port = match var(get, "SMTP_PORT") {
        None => SUBMISSION_PORT,
        Some(p) => p
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| invalid("SMTP_PORT", "must be a port number, 1 to 65535"))?,
    };
    let tls = if port == SUBMISSIONS_PORT {
        SmtpTls::Implicit
    } else {
        SmtpTls::StartTls
    };
    let credentials = match (var(get, "SMTP_USERNAME"), get("SMTP_PASSWORD")) {
        (None, None) => None,
        (Some(user), Some(password)) if !password.is_empty() => Some((user, Redacted(password))),
        (Some(_), _) => return Err(ConfigError::Missing("SMTP_PASSWORD")),
        (None, Some(_)) => return Err(ConfigError::Missing("SMTP_USERNAME")),
    };
    Ok(SmtpConfig {
        host,
        port,
        tls,
        credentials,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FROM: &str = "re-ofscp <no-reply@m.jkbase.app>";
    const KEY: &str = "re_test_0123456789abcdef";
    const PASSWORD: &str = "smtp-secret-password";

    fn read(pairs: &[(&str, &str)]) -> Result<Option<MailConfig>, ConfigError> {
        from_lookup(&|k: &str| {
            pairs
                .iter()
                .find(|(pk, _)| *pk == k)
                .map(|(_, v)| (*v).to_owned())
        })
    }

    fn err_name(r: Result<Option<MailConfig>, ConfigError>) -> String {
        match r {
            Err(ConfigError::Missing(n)) => format!("missing {n}"),
            Err(ConfigError::Invalid { name, .. }) => format!("invalid {name}"),
            Ok(c) => panic!("accepted: {c:?}"),
        }
    }

    #[test]
    fn unset_is_off_and_stray_settings_are_refused() {
        assert_eq!(read(&[]).unwrap(), None);
        assert_eq!(read(&[("MAIL_TRANSPORT", "  ")]).unwrap(), None);
        for name in VARS.into_iter().skip(1) {
            assert_eq!(err_name(read(&[(name, "x")])), format!("invalid {name}"));
        }
    }

    #[test]
    fn resend_needs_a_key_and_a_from_mailbox() {
        let c = read(&[
            ("MAIL_TRANSPORT", "resend"),
            ("MAIL_FROM", FROM),
            ("RESEND_API_KEY", KEY),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(c.from.to_string(), FROM);
        assert_eq!(c.from.email.domain(), "m.jkbase.app");
        assert_eq!(
            c.transport,
            Transport::Resend {
                api_key: Redacted(KEY.to_owned())
            }
        );
        assert_eq!(c.transport.name(), "resend");
        assert_eq!(
            err_name(read(&[("MAIL_TRANSPORT", "resend"), ("MAIL_FROM", FROM)])),
            "missing RESEND_API_KEY"
        );
        assert_eq!(
            err_name(read(&[
                ("MAIL_TRANSPORT", "resend"),
                ("RESEND_API_KEY", KEY)
            ])),
            "missing MAIL_FROM"
        );
        for (name, value) in [
            ("MAIL_FROM", "not an address"),
            ("MAIL_FROM", "a@b, c@d"),
            ("RESEND_API_KEY", "two words"),
            ("SMTP_HOST", "smtp.example"),
            ("MAIL_TRANSPORT", "sendmail"),
        ] {
            let mut pairs = vec![
                ("MAIL_TRANSPORT", "resend"),
                ("MAIL_FROM", FROM),
                ("RESEND_API_KEY", KEY),
            ];
            pairs.retain(|(k, _)| *k != name);
            pairs.push((name, value));
            assert_eq!(err_name(read(&pairs)), format!("invalid {name}"), "{value}");
        }
    }

    #[test]
    fn smtp_defaults_to_starttls_on_587_and_uses_implicit_tls_on_465() {
        let base = [
            ("MAIL_TRANSPORT", "smtp"),
            ("MAIL_FROM", FROM),
            ("SMTP_HOST", "Smtp.Example.NET"),
        ];
        let c = read(&base).unwrap().unwrap();
        assert_eq!(
            c.transport,
            Transport::Smtp(SmtpConfig {
                host: "smtp.example.net".to_owned(),
                port: 587,
                tls: SmtpTls::StartTls,
                credentials: None,
            })
        );
        let mut pairs = base.to_vec();
        pairs.extend([
            ("SMTP_PORT", "465"),
            ("SMTP_USERNAME", "mailer"),
            ("SMTP_PASSWORD", PASSWORD),
        ]);
        let Transport::Smtp(s) = read(&pairs).unwrap().unwrap().transport else {
            panic!("not smtp");
        };
        assert_eq!(s.port, 465);
        assert_eq!(s.tls, SmtpTls::Implicit);
        assert_eq!(
            s.credentials,
            Some(("mailer".to_owned(), Redacted(PASSWORD.to_owned())))
        );
    }

    #[test]
    fn smtp_mistakes_are_refused() {
        let base = [
            ("MAIL_TRANSPORT", "smtp"),
            ("MAIL_FROM", FROM),
            ("SMTP_HOST", "smtp.example"),
        ];
        let with = |extra: &[(&'static str, &'static str)]| {
            let mut pairs: Vec<_> = base
                .iter()
                .filter(|(k, _)| extra.iter().all(|(e, _)| e != k))
                .copied()
                .collect();
            pairs.extend_from_slice(extra);
            err_name(read(&pairs))
        };
        assert_eq!(
            err_name(read(&[("MAIL_TRANSPORT", "smtp"), ("MAIL_FROM", FROM)])),
            "missing SMTP_HOST"
        );
        for host in [
            "smtp.example:25",
            "https://smtp.example",
            "10.0.0.1:1",
            "a..b",
            "-a.b",
        ] {
            assert_eq!(with(&[("SMTP_HOST", host)]), "invalid SMTP_HOST", "{host}");
        }
        for port in ["0", "70000", "x"] {
            assert_eq!(with(&[("SMTP_PORT", port)]), "invalid SMTP_PORT", "{port}");
        }
        assert_eq!(with(&[("SMTP_USERNAME", "u")]), "missing SMTP_PASSWORD");
        assert_eq!(with(&[("SMTP_PASSWORD", "p")]), "missing SMTP_USERNAME");
        assert_eq!(with(&[("RESEND_API_KEY", KEY)]), "invalid RESEND_API_KEY");
    }

    #[test]
    fn secrets_never_reach_debug_output() {
        let resend = read(&[
            ("MAIL_TRANSPORT", "resend"),
            ("MAIL_FROM", FROM),
            ("RESEND_API_KEY", KEY),
        ])
        .unwrap();
        let smtp = read(&[
            ("MAIL_TRANSPORT", "smtp"),
            ("MAIL_FROM", FROM),
            ("SMTP_HOST", "smtp.example"),
            ("SMTP_USERNAME", "mailer"),
            ("SMTP_PASSWORD", PASSWORD),
        ])
        .unwrap();
        let printed = format!("{resend:?} {smtp:?}");
        assert!(!printed.contains(KEY), "{printed}");
        assert!(!printed.contains(PASSWORD), "{printed}");
        assert!(printed.contains("<redacted>"));
    }
}
