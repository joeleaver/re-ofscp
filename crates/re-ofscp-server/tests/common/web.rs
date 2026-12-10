//! The provider's own web pages (tests/web_*.rs; docs/decisions/0035):
//! fetching them, their headers, and capturing the log they write.

use std::io;
use std::sync::{Arc, Mutex, OnceLock};

use axum::Router;
use axum::body::Body;
use axum::http::header::{CONTENT_SECURITY_POLICY, REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS};
use axum::http::{HeaderMap, Request, StatusCode};
use tower::ServiceExt;
use tracing::level_filters::LevelFilter;

/// The pages' Content-Security-Policy.
pub const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
                       connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// `GET path` on `host`: status, headers, body.
pub async fn get_on(app: &Router, host: &str, path: &str) -> (StatusCode, HeaderMap, String) {
    let req = Request::get(path)
        .header("host", host)
        .header("x-test-ip", "10.9.0.1")
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, headers, String::from_utf8(bytes.to_vec()).unwrap())
}

/// `GET path` on the provider's domain.
pub async fn get(app: &Router, path: &str) -> (StatusCode, HeaderMap, String) {
    get_on(app, "providera.com", path).await
}

/// Header `name` as text, or `""`.
pub fn header(h: &HeaderMap, name: impl axum::http::header::AsHeaderName) -> &str {
    h.get(name).map_or("", |v| v.to_str().unwrap())
}

/// The headers every page and asset carries.
pub fn assert_secured(h: &HeaderMap, path: &str) {
    assert_eq!(header(h, CONTENT_SECURITY_POLICY), CSP, "{path}");
    assert_eq!(header(h, REFERRER_POLICY), "no-referrer", "{path}");
    assert_eq!(header(h, X_CONTENT_TYPE_OPTIONS), "nosniff", "{path}");
}

/// Log output, shared with the subscriber that writes it.
#[derive(Clone, Default)]
pub struct Captured(Arc<Mutex<Vec<u8>>>);

impl Captured {
    /// Everything written so far.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

impl io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Capture every log level, as JSON with the spans, on this thread until
/// the guard drops. Use it from a current-thread runtime, so the
/// thread-local subscriber sees every span and event the requests make.
pub fn capture_logs() -> (Captured, tracing::subscriber::DefaultGuard) {
    keep_registrations_locked();
    let logs = Captured::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_current_span(true)
        .with_span_list(true)
        .with_max_level(LevelFilter::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    (logs, guard)
}

/// Make every callsite registration consult the whole dispatcher list.
///
/// While exactly one dispatcher is registered, tracing-core takes it to be
/// the only one, and registers a callsite against the default of whichever
/// thread reaches it first. A capturing test's thread-local subscriber is
/// then that one dispatcher, so a callsite another test's thread reaches
/// first is cached as disabled, and this thread's events at it are lost
/// (an intermittent empty capture). Two no-op dispatchers that are never
/// dropped keep the list at two or more, so each registration reads the
/// list, capturing subscribers included, under its lock.
///
/// This leaves one window, once per test process. A registration that
/// read the old single-dispatcher state just before the first call here
/// can still store its result after the rebuilds this call triggers.
/// Closing it would need the dispatchers registered before any test
/// thread runs, which libtest offers no hook for.
fn keep_registrations_locked() {
    static KEEP: OnceLock<[tracing::Dispatch; 2]> = OnceLock::new();
    KEEP.get_or_init(|| {
        [(), ()].map(|()| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()))
    });
}
