//! Where the admin console lives (`ADMIN_BASE_URL`, `ADMIN_LOOPBACK_HTTP`;
//! docs/decisions/0005 and 0029).

use re_ofscp_types::Authority;
use url::Url;

use super::ConsoleOrigins;
use crate::config::ConfigError;
use crate::origin::{https_origin, separate_host, url_authority};

/// Why `ADMIN_BASE_URL` must be set whenever the admin API is on.
const REQUIRED: &str = "required when ADMIN_SECRET_KEY is set: the console's origin \
                        (its own host in production, or https://{DOMAIN} for a console \
                        served on the provider's host)";

/// The console's origin, from which it is served and calls `/api/admin`.
#[derive(Debug, Clone)]
pub struct AdminOrigin {
    /// `ADMIN_BASE_URL` (an `https` origin, path `/`). Required when the
    /// admin API is on, since where the console is served is a deployment
    /// fact the server cannot guess; otherwise `https://{DOMAIN}/`.
    pub url: Url,
    /// The console's host when `ADMIN_BASE_URL` names one other than
    /// `DOMAIN`: that host then serves `/api/admin` and nothing else, and
    /// `DOMAIN` serves no admin API (src/hosts.rs).
    pub separate_host: Option<String>,
    /// Local development only (`ADMIN_LOOPBACK_HTTP=true`, default off):
    /// the console also accepts requests from `http://` its host, so it
    /// can be served without TLS on a developer's machine. Refused unless
    /// that host is `localhost` or a `*.localhost` name, which always
    /// resolve to loopback (RFC 6761 §6.3), so a public deployment cannot
    /// turn it on.
    pub loopback_http: bool,
}

impl AdminOrigin {
    /// Read `ADMIN_BASE_URL` and `ADMIN_LOOPBACK_HTTP` through `get`, for
    /// the provider `domain`; `enabled` says whether the admin API is on
    /// (`ADMIN_SECRET_KEY` is set).
    pub fn from_lookup(
        get: &impl Fn(&str) -> Option<String>,
        domain: &Authority,
        enabled: bool,
    ) -> Result<Self, ConfigError> {
        let base = get("ADMIN_BASE_URL")
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        let url = match base {
            Some(v) => https_origin("ADMIN_BASE_URL", &v)?,
            None if enabled => {
                return Err(ConfigError::Invalid {
                    name: "ADMIN_BASE_URL",
                    reason: REQUIRED.to_owned(),
                });
            }
            None => https_origin("DOMAIN", &format!("https://{domain}"))?,
        };
        let loopback_http = match get("ADMIN_LOOPBACK_HTTP").as_deref().map(str::trim) {
            None | Some("false") => false,
            Some("true") if is_loopback_name(&url) => true,
            Some("true") => {
                return Err(ConfigError::Invalid {
                    name: "ADMIN_LOOPBACK_HTTP",
                    reason: "only allowed when the console's host (ADMIN_BASE_URL, else \
                             DOMAIN) is localhost or a *.localhost name"
                        .to_owned(),
                });
            }
            Some(other) => {
                return Err(ConfigError::Invalid {
                    name: "ADMIN_LOOPBACK_HTTP",
                    reason: format!("{other:?} is not \"true\" or \"false\""),
                });
            }
        };
        Ok(Self {
            separate_host: separate_host("ADMIN_BASE_URL", &url, domain)?,
            url,
            loopback_http,
        })
    }

    /// The console's `host[:port]`.
    pub fn authority(&self) -> String {
        url_authority(&self.url)
    }

    /// The origins console requests may come from.
    pub fn console_origins(&self) -> ConsoleOrigins {
        ConsoleOrigins::new(&self.authority(), self.loopback_http)
    }
}

/// Whether `url`'s host is `localhost` or a `*.localhost` name, which
/// resolvers must answer with loopback addresses (RFC 6761 §6.3).
fn is_loopback_name(url: &Url) -> bool {
    let host = url.host_str().unwrap_or_default();
    host == "localhost" || host.ends_with(".localhost")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(domain: &str, vars: &[(&str, &str)]) -> Result<AdminOrigin, ConfigError> {
        let domain = Authority::canonicalize(domain).unwrap();
        let get = |k: &str| {
            vars.iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| (*v).to_owned())
        };
        AdminOrigin::from_lookup(&get, &domain, false)
    }

    #[test]
    fn with_the_admin_api_on_the_base_url_is_required() {
        let domain = Authority::canonicalize("providera.com").unwrap();
        let none = |_: &str| None;
        assert!(matches!(
            AdminOrigin::from_lookup(&none, &domain, true),
            Err(ConfigError::Invalid {
                name: "ADMIN_BASE_URL",
                ..
            })
        ));
        let blank = |k: &str| (k == "ADMIN_BASE_URL").then(|| " ".to_owned());
        assert!(AdminOrigin::from_lookup(&blank, &domain, true).is_err());
        let set = |k: &str| (k == "ADMIN_BASE_URL").then(|| "https://providera.com".to_owned());
        let o = AdminOrigin::from_lookup(&set, &domain, true).unwrap();
        assert_eq!(o.separate_host, None);
    }

    #[test]
    fn by_default_the_console_is_on_the_domain() {
        let o = read("providera.com", &[]).unwrap();
        assert_eq!(o.url.as_str(), "https://providera.com/");
        assert_eq!(o.separate_host, None);
        assert_eq!(
            o.console_origins(),
            ConsoleOrigins::new("providera.com", false)
        );
        let o = read(
            "providera.com",
            &[("ADMIN_BASE_URL", " https://ProviderA.com/ ")],
        )
        .unwrap();
        assert_eq!(o.separate_host, None);
    }

    #[test]
    fn a_base_url_names_the_console_host() {
        let o = read(
            "providera.com",
            &[("ADMIN_BASE_URL", "https://Admin.ProviderA.com")],
        )
        .unwrap();
        assert_eq!(o.separate_host.as_deref(), Some("admin.providera.com"));
        assert_eq!(
            o.console_origins(),
            ConsoleOrigins::new("admin.providera.com", false)
        );
        for bad in [
            "https://providera.com:8443",
            "http://admin.providera.com",
            "https://admin.providera.com/admin",
            "https://admin.providera.com/?a=1",
        ] {
            assert!(
                matches!(
                    read("providera.com", &[("ADMIN_BASE_URL", bad)]),
                    Err(ConfigError::Invalid {
                        name: "ADMIN_BASE_URL",
                        ..
                    })
                ),
                "{bad}"
            );
        }
    }

    #[test]
    fn loopback_http_is_off_by_default_and_only_for_localhost() {
        let flag =
            |domain: &str, vars: &[(&str, &str)]| read(domain, vars).map(|o| o.loopback_http);
        assert!(!flag("localhost:8090", &[]).unwrap());
        assert!(!flag("localhost:8090", &[("ADMIN_LOOPBACK_HTTP", "false")]).unwrap());
        assert!(flag("localhost:8090", &[("ADMIN_LOOPBACK_HTTP", "true")]).unwrap());
        assert!(flag("admin.localhost", &[("ADMIN_LOOPBACK_HTTP", " true ")]).unwrap());
        // The console's host decides, not DOMAIN's.
        assert!(
            flag(
                "social.example",
                &[
                    ("ADMIN_BASE_URL", "https://console.localhost:8090"),
                    ("ADMIN_LOOPBACK_HTTP", "true")
                ]
            )
            .unwrap()
        );
        for (domain, vars) in [
            ("social.example", &[("ADMIN_LOOPBACK_HTTP", "true")][..]),
            ("localhost.example", &[("ADMIN_LOOPBACK_HTTP", "true")]),
            ("notlocalhost:8090", &[("ADMIN_LOOPBACK_HTTP", "true")]),
            ("localhost:8090", &[("ADMIN_LOOPBACK_HTTP", "yes")]),
            ("localhost:8090", &[("ADMIN_LOOPBACK_HTTP", "1")]),
            (
                "localhost:8090",
                &[
                    ("ADMIN_BASE_URL", "https://admin.example"),
                    ("ADMIN_LOOPBACK_HTTP", "true"),
                ],
            ),
        ] {
            assert!(
                matches!(
                    read(domain, vars),
                    Err(ConfigError::Invalid {
                        name: "ADMIN_LOOPBACK_HTTP",
                        ..
                    })
                ),
                "{domain} {vars:?}"
            );
        }
    }
}
