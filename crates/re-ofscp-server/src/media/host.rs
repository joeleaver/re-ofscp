//! The attachment host (§5.8 *Serving attachments*: attachments SHOULD
//! come from an origin that serves no web client).
//!
//! When `MEDIA_BASE_URL` names a host other than `DOMAIN` and routes it to
//! this server, that host serves `/media/…` and nothing else, and `DOMAIN`
//! serves no attachments, so a file never shares an origin with the API
//! or the admin console.

use axum::extract::{Request, State};
use axum::http::header::HOST;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use super::serve::PREFIX;
use crate::problem::Problem;

/// Which host may serve which paths.
#[derive(Debug, Clone)]
pub struct HostSplit {
    /// The attachment host (`host[:port]`, lower case), or `None` when
    /// attachments are served under `DOMAIN`.
    media_host: Option<String>,
}

impl HostSplit {
    pub fn new(media_host: Option<String>) -> Self {
        Self { media_host }
    }

    /// Whether a request to `host` for `path` reaches the routes.
    fn allows(&self, host: Option<&str>, path: &str) -> bool {
        let Some(media_host) = &self.media_host else {
            return true;
        };
        let to_media_host = host.is_some_and(|h| h.eq_ignore_ascii_case(media_host));
        to_media_host == path.starts_with(PREFIX)
    }
}

/// Middleware: answer `404` for a path the request's host does not serve.
pub async fn confine(State(split): State<HostSplit>, req: Request, next: Next) -> Response {
    let host = req
        .headers()
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| req.uri().authority().map(|a| a.as_str()));
    if split.allows(host, req.uri().path()) {
        next.run(req).await
    } else {
        Problem::not_found().into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_a_media_host_everything_is_served_everywhere() {
        let split = HostSplit::new(None);
        assert!(split.allows(Some("providera.com"), "/media/t/a.png"));
        assert!(split.allows(Some("providera.com"), "/api/me"));
        assert!(split.allows(None, "/admin/"));
    }

    #[test]
    fn the_media_host_serves_only_attachments_and_the_domain_none() {
        let split = HostSplit::new(Some("files.example".to_owned()));
        assert!(split.allows(Some("files.example"), "/media/t/a.png"));
        assert!(split.allows(Some("FILES.example"), "/media/t/a.png"));
        assert!(!split.allows(Some("files.example"), "/api/me"));
        assert!(!split.allows(Some("files.example"), "/admin/"));
        assert!(!split.allows(Some("files.example"), "/mediax"));
        assert!(!split.allows(Some("providera.com"), "/media/t/a.png"));
        assert!(!split.allows(None, "/media/t/a.png"));
        assert!(split.allows(Some("providera.com"), "/api/me"));
        assert!(split.allows(None, "/api/health"));
    }
}
