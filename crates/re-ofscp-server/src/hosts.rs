//! Which host serves what (docs/decisions/0029 *Hosts*).
//!
//! Up to three hosts route to this server:
//!
//! * the **console host** (`ADMIN_BASE_URL`, when it names a host other
//!   than `DOMAIN`) serves the admin API, `/api/admin/…`, and nothing else;
//!   jkbase serves the console's static files at its `/`;
//! * the **attachment host** (`MEDIA_BASE_URL`, likewise) serves
//!   `/media/…` and nothing else (§5.8 *Serving attachments*: attachments
//!   SHOULD come from an origin that serves no web client);
//! * **`DOMAIN`**, and any other host, serves the OFSCP API, and neither
//!   of those two surfaces once it has a host of its own. There, `/admin`
//!   and `/admin/…`, where the console used to be, answer `301` to the
//!   same path on the console host.
//!
//! So an attachment never shares an origin with the API or the console,
//! and the console's cookie and origin checks have an origin to itself.

use axum::extract::{Request, State};
use axum::http::header::{HOST, LOCATION};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::config::Config;
use crate::media::serve::PREFIX as MEDIA_PREFIX;
use crate::origin::url_authority;
use crate::problem::Problem;

/// The admin API's path.
const ADMIN_API: &str = "/api/admin";
/// Where the console used to be served under `DOMAIN`.
const OLD_CONSOLE: &str = "/admin";

/// The hosts with surfaces of their own.
#[derive(Debug, Clone, Default)]
pub struct Hosts {
    /// The console host, when it is not `DOMAIN`.
    console: Option<Console>,
    /// The attachment host (`host[:port]`, lower case), when it is not
    /// `DOMAIN`.
    media: Option<String>,
}

#[derive(Debug, Clone)]
struct Console {
    /// `host[:port]`, lower case.
    authority: String,
    /// `https://{authority}`, without a trailing slash.
    origin: String,
}

/// What to do with a request.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Serve,
    NotFound,
    /// `301` to this URL.
    Moved(String),
}

impl Hosts {
    /// The split `config` asks for.
    pub fn from_config(config: &Config) -> Self {
        let console = config.admin_origin.separate_host.as_ref().map(|_| Console {
            authority: url_authority(&config.admin_origin.url),
            origin: config
                .admin_origin
                .url
                .as_str()
                .trim_end_matches('/')
                .to_owned(),
        });
        Self {
            console,
            media: config.media.separate_host.clone(),
        }
    }

    fn decide(&self, host: Option<&str>, path: &str, query: Option<&str>) -> Verdict {
        let to = |h: &str| host.is_some_and(|x| x.eq_ignore_ascii_case(h));
        let admin_api = under(path, ADMIN_API);
        let media = path.starts_with(MEDIA_PREFIX);
        let serve_if = |ok: bool| {
            if ok {
                Verdict::Serve
            } else {
                Verdict::NotFound
            }
        };
        if let Some(console) = &self.console
            && to(&console.authority)
        {
            return serve_if(admin_api);
        }
        if let Some(media_host) = &self.media
            && to(media_host)
        {
            return serve_if(media);
        }
        if let Some(console) = &self.console {
            if admin_api {
                return Verdict::NotFound;
            }
            if under(path, OLD_CONSOLE) {
                let rest = &path[OLD_CONSOLE.len()..];
                let rest = if rest.is_empty() { "/" } else { rest };
                let query = query.map(|q| format!("?{q}")).unwrap_or_default();
                return Verdict::Moved(format!("{}{rest}{query}", console.origin));
            }
        }
        serve_if(!(media && self.media.is_some()))
    }
}

/// Whether `path` is `prefix` or below it, at a segment boundary.
fn under(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Middleware: keep each request to its host's surfaces (`404` for a path
/// the host does not serve).
pub async fn confine(State(hosts): State<Hosts>, req: Request, next: Next) -> Response {
    let host = req
        .headers()
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| req.uri().authority().map(|a| a.as_str()));
    match hosts.decide(host, req.uri().path(), req.uri().query()) {
        Verdict::Serve => next.run(req).await,
        Verdict::NotFound => Problem::not_found().into_response(),
        Verdict::Moved(to) => match HeaderValue::try_from(to) {
            Ok(location) => (StatusCode::MOVED_PERMANENTLY, [(LOCATION, location)]).into_response(),
            // A request path is always a valid header value; refuse
            // rather than redirect somewhere else if it ever is not.
            Err(_) => Problem::not_found().into_response(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOMAIN: Option<&str> = Some("providera.com");
    const CONSOLE: Option<&str> = Some("admin.providera.com");
    const FILES: Option<&str> = Some("files.providera.com");

    fn split(console: bool, media: bool) -> Hosts {
        Hosts {
            console: console.then(|| Console {
                authority: "admin.providera.com".to_owned(),
                origin: "https://admin.providera.com".to_owned(),
            }),
            media: media.then(|| "files.providera.com".to_owned()),
        }
    }

    fn serves(hosts: &Hosts, host: Option<&str>, path: &str) -> bool {
        hosts.decide(host, path, None) == Verdict::Serve
    }

    #[test]
    fn with_one_host_everything_is_served_everywhere() {
        let hosts = Hosts::default();
        for path in ["/media/t/a.png", "/api/me", "/api/admin/session", "/admin/"] {
            assert!(serves(&hosts, DOMAIN, path), "{path}");
            assert!(serves(&hosts, None, path), "{path}");
        }
    }

    #[test]
    fn the_media_host_serves_only_attachments_and_the_domain_none() {
        let hosts = split(false, true);
        assert!(serves(&hosts, FILES, "/media/t/a.png"));
        assert!(serves(
            &hosts,
            Some("FILES.providera.com"),
            "/media/t/a.png"
        ));
        for path in [
            "/api/me",
            "/admin/",
            "/api/admin/session",
            "/mediax",
            "/media",
        ] {
            assert!(!serves(&hosts, FILES, path), "{path}");
        }
        assert!(!serves(&hosts, DOMAIN, "/media/t/a.png"));
        assert!(!serves(&hosts, None, "/media/t/a.png"));
        assert!(serves(&hosts, DOMAIN, "/api/me"));
        assert!(serves(&hosts, DOMAIN, "/api/admin/session"));
        assert!(serves(&hosts, None, "/api/health"));
    }

    #[test]
    fn the_console_host_serves_only_the_admin_api_and_the_domain_none() {
        let hosts = split(true, true);
        for path in ["/api/admin", "/api/admin/session", "/api/admin/accounts/x"] {
            assert!(serves(&hosts, CONSOLE, path), "{path}");
            assert!(serves(&hosts, Some("Admin.ProviderA.com"), path), "{path}");
            assert!(!serves(&hosts, DOMAIN, path), "{path}");
            assert!(!serves(&hosts, None, path), "{path}");
            assert!(!serves(&hosts, FILES, path), "{path}");
        }
        for path in [
            "/api/health",
            "/api/me",
            "/api/adminx",
            "/.well-known/ofscp-provider",
            "/media/t/a.png",
            "/admin/",
            "/",
        ] {
            assert!(!serves(&hosts, CONSOLE, path), "{path}");
        }
        assert!(serves(&hosts, DOMAIN, "/api/me"));
        assert!(serves(&hosts, DOMAIN, "/api/adminx"));
        assert!(serves(&hosts, FILES, "/media/t/a.png"));
    }

    #[test]
    fn the_old_console_path_moves_to_the_console_host() {
        let hosts = split(true, false);
        let moved = |host, path, query| hosts.decide(host, path, query);
        let to = |url: &str| Verdict::Moved(url.to_owned());
        assert_eq!(
            moved(DOMAIN, "/admin", None),
            to("https://admin.providera.com/")
        );
        assert_eq!(
            moved(DOMAIN, "/admin/", None),
            to("https://admin.providera.com/")
        );
        assert_eq!(
            moved(None, "/admin/accounts/x", Some("q=a%20b")),
            to("https://admin.providera.com/accounts/x?q=a%20b")
        );
        // A path that only looks like the console's is not moved, and the
        // target is always the console host whatever the path.
        assert_eq!(moved(DOMAIN, "/administrator", None), Verdict::Serve);
        assert_eq!(
            moved(DOMAIN, "/admin//evil.example", None),
            to("https://admin.providera.com//evil.example")
        );
        // On the console host itself nothing is under /admin.
        assert_eq!(moved(CONSOLE, "/admin/", None), Verdict::NotFound);
        // Without a console host /admin is left alone.
        assert_eq!(
            split(false, true).decide(DOMAIN, "/admin", None),
            Verdict::Serve
        );
    }
}
