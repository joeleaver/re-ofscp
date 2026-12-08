//! Mail transport configuration (docs/decisions/0033).
//!
//! On jkbase the runtime clears the environment, so every variable here is
//! a project secret (`jkbase secret set KEY=value`), the password most of
//! all.
//!
//! | Variable | Meaning |
//! | --- | --- |
//! | `MAIL_TRANSPORT` | `smtp`, or unset for no mail (the default) |
//! | `MAIL_FROM` | the sender address, e.g. `no-reply@social.example` (required with a transport) |
//! | `SMTP_HOST` | the SMTP server's host name (required for `smtp`) |
//! | `SMTP_TLS` | `starttls` (the default) or `implicit` (TLS from the first byte) |
//! | `SMTP_PORT` | default 587 for `starttls`, 465 for `implicit` |
//! | `SMTP_USERNAME`, `SMTP_PASSWORD` | credentials: both or neither |
//!
//! Mail is always sent over TLS, verified against the bundled Mozilla
//! roots: there is no plaintext mode, since a recovery mail carries a
//! credential.

use crate::accounts::recovery_email;
use crate::config::{ConfigError, Redacted};

/// The configured transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MailConfig {
    /// `MAIL_TRANSPORT=smtp`.
    Smtp(SmtpConfig),
}

/// How the SMTP connection is secured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmtpTls {
    /// Plain connect, then `STARTTLS`, which is required (port 587).
    StartTls,
    /// TLS from the first byte (port 465).
    Implicit,
}

impl SmtpTls {
    /// The usual port for this mode.
    pub fn default_port(self) -> u16 {
        match self {
            Self::StartTls => 587,
            Self::Implicit => 465,
        }
    }
}

/// An SMTP transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmtpConfig {
    /// The server's host name (also the name its certificate must carry).
    pub host: String,
    /// Its port.
    pub port: u16,
    /// How the connection is secured.
    pub tls: SmtpTls,
    /// Username and password, if the server wants them.
    pub credentials: Option<(String, Redacted<String>)>,
    /// The sender address.
    pub from: String,
}

impl MailConfig {
    /// Read the mail configuration through `get`: `None` when
    /// `MAIL_TRANSPORT` is unset or empty.
    pub fn from_lookup(get: &impl Fn(&str) -> Option<String>) -> Result<Option<Self>, ConfigError> {
        let set = |name: &str| {
            get(name)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let Some(transport) = set("MAIL_TRANSPORT") else {
            return Ok(None);
        };
        if transport != "smtp" {
            return Err(ConfigError::Invalid {
                name: "MAIL_TRANSPORT",
                reason: format!("{transport:?} is not supported: use \"smtp\", or leave it unset"),
            });
        }
        let from = set("MAIL_FROM").ok_or(ConfigError::Missing("MAIL_FROM"))?;
        if recovery_email::check(&from).is_err() {
            return Err(ConfigError::Invalid {
                name: "MAIL_FROM",
                reason: "must be an email address, e.g. no-reply@social.example".to_owned(),
            });
        }
        let host = set("SMTP_HOST").ok_or(ConfigError::Missing("SMTP_HOST"))?;
        if !is_host_name(&host) {
            return Err(ConfigError::Invalid {
                name: "SMTP_HOST",
                reason: "must be a host name, e.g. smtp.example.com".to_owned(),
            });
        }
        let tls = match set("SMTP_TLS").as_deref() {
            None | Some("starttls") => SmtpTls::StartTls,
            Some("implicit") => SmtpTls::Implicit,
            Some(other) => {
                return Err(ConfigError::Invalid {
                    name: "SMTP_TLS",
                    reason: format!("{other:?} is not \"starttls\" or \"implicit\""),
                });
            }
        };
        let port = match set("SMTP_PORT") {
            None => tls.default_port(),
            Some(p) => p
                .parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or(ConfigError::Invalid {
                    name: "SMTP_PORT",
                    reason: "must be a port number, 1 to 65535".to_owned(),
                })?,
        };
        // The password is not trimmed: it is used exactly as given.
        let password = get("SMTP_PASSWORD").filter(|p| !p.is_empty());
        let credentials = match (set("SMTP_USERNAME"), password) {
            (None, None) => None,
            (Some(user), Some(pass)) => Some((user, Redacted(pass))),
            (Some(_), None) => return Err(ConfigError::Missing("SMTP_PASSWORD")),
            (None, Some(_)) => return Err(ConfigError::Missing("SMTP_USERNAME")),
        };
        Ok(Some(Self::Smtp(SmtpConfig {
            host,
            port,
            tls,
            credentials,
            from,
        })))
    }
}

/// A DNS host name: dot-separated labels of letters, digits and hyphens,
/// neither starting nor ending with a hyphen. No IP literals: the
/// certificate is checked against the name.
fn is_host_name(s: &str) -> bool {
    s.len() <= 253
        && s.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
        && !s.split('.').all(|l| l.chars().all(|c| c.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(pairs: &[(&str, &str)]) -> Result<Option<MailConfig>, ConfigError> {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        MailConfig::from_lookup(&|k: &str| {
            pairs.iter().find(|(pk, _)| pk == k).map(|(_, v)| v.clone())
        })
    }

    fn smtp(pairs: &[(&str, &str)]) -> SmtpConfig {
        match parse(pairs).unwrap() {
            Some(MailConfig::Smtp(s)) => s,
            None => panic!("no transport"),
        }
    }

    fn invalid(pairs: &[(&str, &str)]) -> &'static str {
        match parse(pairs) {
            Err(ConfigError::Invalid { name, .. } | ConfigError::Missing(name)) => name,
            other => panic!("expected an error, got {other:?}"),
        }
    }

    const BASE: [(&str, &str); 3] = [
        ("MAIL_TRANSPORT", "smtp"),
        ("MAIL_FROM", "no-reply@social.example"),
        ("SMTP_HOST", "smtp.example.com"),
    ];

    fn with(extra: &[(&'static str, &'static str)]) -> Vec<(&'static str, &'static str)> {
        let mut v: Vec<_> = BASE
            .iter()
            .filter(|(k, _)| !extra.iter().any(|(ek, _)| ek == k))
            .copied()
            .collect();
        v.extend_from_slice(extra);
        v
    }

    #[test]
    fn no_transport_means_no_mail() {
        assert_eq!(parse(&[]).unwrap(), None);
        assert_eq!(parse(&[("MAIL_TRANSPORT", "  ")]).unwrap(), None);
        // The other variables are ignored without a transport.
        assert_eq!(parse(&[("SMTP_HOST", "smtp.example.com")]).unwrap(), None);
    }

    #[test]
    fn minimal_smtp_uses_starttls_on_587_without_credentials() {
        let s = smtp(&BASE);
        assert_eq!(s.host, "smtp.example.com");
        assert_eq!(s.port, 587);
        assert_eq!(s.tls, SmtpTls::StartTls);
        assert_eq!(s.credentials, None);
        assert_eq!(s.from, "no-reply@social.example");
    }

    #[test]
    fn implicit_tls_defaults_to_465_and_ports_can_be_set() {
        assert_eq!(smtp(&with(&[("SMTP_TLS", "implicit")])).port, 465);
        let s = smtp(&with(&[("SMTP_TLS", "implicit"), ("SMTP_PORT", "2465")]));
        assert_eq!((s.tls, s.port), (SmtpTls::Implicit, 2465));
        assert_eq!(smtp(&with(&[("SMTP_PORT", " 2525 ")])).port, 2525);
    }

    #[test]
    fn credentials_come_in_pairs_and_the_password_is_kept_exactly() {
        let s = smtp(&with(&[
            ("SMTP_USERNAME", "mailer"),
            ("SMTP_PASSWORD", " p@ss word "),
        ]));
        let (user, pass) = s.credentials.unwrap();
        assert_eq!(user, "mailer");
        assert_eq!(pass.0, " p@ss word ");
        assert_eq!(format!("{pass:?}"), "<redacted>");
        assert_eq!(
            invalid(&with(&[("SMTP_USERNAME", "mailer")])),
            "SMTP_PASSWORD"
        );
        assert_eq!(invalid(&with(&[("SMTP_PASSWORD", "x")])), "SMTP_USERNAME");
    }

    #[test]
    fn the_config_debug_never_shows_the_password() {
        let s = smtp(&with(&[
            ("SMTP_USERNAME", "mailer"),
            ("SMTP_PASSWORD", "hunter2-secret"),
        ]));
        assert!(!format!("{s:?}").contains("hunter2-secret"));
    }

    #[test]
    fn bad_values_name_their_variable() {
        assert_eq!(invalid(&[("MAIL_TRANSPORT", "sendgrid")]), "MAIL_TRANSPORT");
        assert_eq!(invalid(&[("MAIL_TRANSPORT", "SMTP")]), "MAIL_TRANSPORT");
        assert_eq!(
            invalid(&[
                ("MAIL_TRANSPORT", "smtp"),
                ("SMTP_HOST", "smtp.example.com")
            ]),
            "MAIL_FROM"
        );
        assert_eq!(
            invalid(&with(&[("MAIL_FROM", "not an address")])),
            "MAIL_FROM"
        );
        assert_eq!(
            invalid(&[("MAIL_TRANSPORT", "smtp"), ("MAIL_FROM", "a@b.example")]),
            "SMTP_HOST"
        );
        for host in [
            "smtp.example.com:25",
            "-bad.example",
            "192.0.2.1",
            "a..b",
            "[::1]",
        ] {
            assert_eq!(
                invalid(&with(&[("SMTP_HOST", host)])),
                "SMTP_HOST",
                "{host}"
            );
        }
        assert_eq!(invalid(&with(&[("SMTP_TLS", "none")])), "SMTP_TLS");
        for port in ["0", "65536", "smtp", "-1"] {
            assert_eq!(
                invalid(&with(&[("SMTP_PORT", port)])),
                "SMTP_PORT",
                "{port}"
            );
        }
    }
}
