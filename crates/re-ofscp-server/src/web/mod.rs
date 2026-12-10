//! The provider's own web pages (docs/decisions/0035): the sign-up page at
//! the account-invite link, `GET /register?invite={token}` (§4.1.1), and
//! the recovery page at the recovery link, `GET /recover?token={token}`
//! (§4.1.3).
//!
//! Each page is a small server-rendered HTML document plus static CSS and
//! JavaScript served from [`ASSETS`], with no third-party resources and no
//! inline script or style. Every response from these routes carries
//! [`secure`]'s headers: a strict CSP, `Referrer-Policy: no-referrer` (a
//! page's URL can hold a token), `nosniff`, and `no-store` on the HTML.
//!
//! Tokens in a page's query string are read by the page's script, never by
//! the server: the HTML does not echo them, and the request log keeps only
//! the path (`crate::logpath`), so they reach no log.
//!
//! Adding a page: render it with [`Page`], put its script under `assets/`,
//! list that in [`ASSETS`], and route the page in [`router`].

mod recover;
mod register;

use axum::Router;
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, ETAG, REFERRER_POLICY,
    X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, get};

use crate::{AppState, Problem, etag};

/// The pages' Content-Security-Policy: their own script, style and API
/// only, no framing, no `<base>`, and forms that post nowhere else.
pub const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
     connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// The sign-up page (§4.1.1).
pub const REGISTER_PATH: &str = "/register";

/// The recovery page (§4.1.3).
pub const RECOVER_PATH: &str = "/recover";

/// Where the pages' static files are served.
pub const ASSET_PREFIX: &str = "/web/";

/// A static file: its name under [`ASSET_PREFIX`], content type and bytes.
struct Asset {
    name: &'static str,
    content_type: &'static str,
    body: &'static str,
}

const CSS: &str = "text/css; charset=utf-8";
const JS: &str = "text/javascript; charset=utf-8";
const HTML: &str = "text/html; charset=utf-8";

/// Every static file the pages use.
static ASSETS: [Asset; 4] = [
    Asset {
        name: "pages.css",
        content_type: CSS,
        body: include_str!("assets/pages.css"),
    },
    Asset {
        name: "common.js",
        content_type: JS,
        body: include_str!("assets/common.js"),
    },
    Asset {
        name: "register.js",
        content_type: JS,
        body: include_str!("assets/register.js"),
    },
    Asset {
        name: "recover.js",
        content_type: JS,
        body: include_str!("assets/recover.js"),
    },
];

/// Every path [`router`] serves: the pages, then their static files.
///
/// jkbase sends a request to the app only when a `[routes]` entry in
/// `jkbase.toml` covers its path, and answers anything else with the
/// platform's own 404; `tests/scaffold.rs` checks each of these paths
/// against that table.
pub fn paths() -> Vec<String> {
    [REGISTER_PATH, RECOVER_PATH]
        .into_iter()
        .map(str::to_owned)
        .chain(ASSETS.iter().map(|a| format!("{ASSET_PREFIX}{}", a.name)))
        .collect()
}

/// The pages' routes, each [`secured`].
///
/// A page added here must be added to [`paths`] too: axum cannot list a
/// router's routes, so that list is what the jkbase routes check reads.
pub fn router() -> Router<AppState> {
    let assets = ASSETS
        .iter()
        .fold(Router::new(), |r, asset: &'static Asset| {
            // Tagged once: the files are compiled in.
            let tag = etag::strong(asset.body.as_bytes()).ok();
            r.route(
                &format!("{ASSET_PREFIX}{}", asset.name),
                secured(get(move |headers: HeaderMap| async move {
                    serve(asset, tag, &headers)
                })),
            )
        });
    assets
        .route(REGISTER_PATH, secured(get(register::page)))
        .route(RECOVER_PATH, secured(get(recover::page)))
}

/// `route` with [`secure`] around every answer it gives, a `405 Method Not
/// Allowed` (such as the form's no-script POST) included. The 405 is the
/// route's own fallback: the app router's `method_not_allowed_fallback`
/// fills in only routes without one, outside any layer of theirs.
fn secured(route: MethodRouter<AppState>) -> MethodRouter<AppState> {
    route
        .fallback(|| async { Problem::method_not_allowed() })
        .layer(middleware::map_response(secure))
}

/// `asset`, tagged with a strong `ETag` of its bytes and `no-cache`, so a
/// browser revalidates it on each use (a deploy never pairs a fresh page
/// with a stale script) and gets `304 Not Modified` while it is unchanged.
fn serve(asset: &Asset, tag: Option<HeaderValue>, headers: &HeaderMap) -> Response {
    let no_cache = (CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    let content_type = (CONTENT_TYPE, HeaderValue::from_static(asset.content_type));
    match tag {
        Some(tag) if etag::not_modified(&tag, headers) => {
            (StatusCode::NOT_MODIFIED, [no_cache, (ETAG, tag)]).into_response()
        }
        Some(tag) => ([content_type, no_cache, (ETAG, tag)], asset.body).into_response(),
        // A base64 digest is always a valid header value; were it not, the
        // file is still served, only without a tag.
        None => ([content_type, no_cache], asset.body).into_response(),
    }
}

/// The headers every page and asset response carries. A response that set
/// no `Cache-Control` of its own is never stored.
async fn secure(mut res: Response) -> Response {
    let headers = res.headers_mut();
    headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(CSP));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    if !headers.contains_key(CACHE_CONTROL) {
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    res
}

/// A page's frame: the document, its stylesheet and scripts, and the
/// provider authority in its header, shown before anything is typed
/// (§4.1.1: a forged link is a ready-made phishing page).
pub(crate) struct Page<'a> {
    /// The document title, before the authority.
    pub title: &'a str,
    /// The provider's authority (§2.2).
    pub authority: &'a str,
    /// The page's own scripts under [`ASSET_PREFIX`], loaded after
    /// `common.js`.
    pub scripts: &'a [&'a str],
    /// The `<main>` content, already escaped.
    pub main: String,
}

impl Page<'_> {
    /// The finished HTML response: `200`, never stored.
    pub fn render(&self) -> Response {
        let authority = escape(self.authority);
        let title = escape(self.title);
        let scripts: String = std::iter::once("common.js")
            .chain(self.scripts.iter().copied())
            .map(|s| {
                format!(
                    "<script src=\"{ASSET_PREFIX}{}\" defer></script>\n",
                    escape(s)
                )
            })
            .collect();
        let html = format!(
            "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
             <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
             <meta name=\"referrer\" content=\"no-referrer\">\n\
             <title>{title} · {authority}</title>\n\
             <link rel=\"stylesheet\" href=\"{ASSET_PREFIX}pages.css\">\n{scripts}</head>\n\
             <body data-authority=\"{authority}\">\n\
             <header class=\"provider\">\n<p class=\"provider-label\">OFSCP provider</p>\n\
             <p class=\"provider-name\">{authority}</p>\n\
             <p class=\"provider-hint\">Check that this is the provider you expect \
             before you type a password.</p>\n</header>\n\
             <main>\n{main}</main>\n</body>\n</html>\n",
            main = self.main,
        );
        (
            StatusCode::OK,
            [
                (CONTENT_TYPE, HeaderValue::from_static(HTML)),
                (CACHE_CONTROL, HeaderValue::from_static("no-store")),
            ],
            html,
        )
            .into_response()
    }
}

/// `s` escaped for HTML text and double-quoted attributes.
pub(crate) fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_covers_text_and_attributes() {
        assert_eq!(
            escape(r#"<a href="x">'&'</a>"#),
            "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;"
        );
        assert_eq!(escape("social.example:8443"), "social.example:8443");
    }

    #[test]
    fn every_asset_is_named_once() {
        for (i, a) in ASSETS.iter().enumerate() {
            assert!(
                ASSETS[i + 1..].iter().all(|b| b.name != a.name),
                "{}",
                a.name
            );
            assert!(!a.body.is_empty(), "{}", a.name);
        }
    }
}
