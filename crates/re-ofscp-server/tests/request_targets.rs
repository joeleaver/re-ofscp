//! Signed request targets (spec §4.4.2 *Targets*, §4.5 step 2): a
//! non-conforming target is refused `400` before the authority is checked,
//! so what is verified is what was sent and what is routed. A trailing
//! slash or a dot segment never reaches a handler it does not name.
//! Bodies on `GET` and `HEAD` (§2.5) are read and digested like any other.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::groups::{Env, Party, env_with_remotes, local};
use common::harness::{rand_u64, send};
use common::messages::{Chan, call, post, public_channel, raw, text};
use re_ofscp_server::signing::Clock;
use re_ofscp_server::signing::canonical::{CanonicalRequest, content_digest, sign};
use re_ofscp_server::timefmt;
use serde_json::{Value, json};

/// What a signer signs, and what it sends.
struct Signed<'a> {
    method: &'a str,
    /// The path and query the signature covers.
    signed: &'a str,
    /// The request-target sent.
    sent: &'a str,
    /// The body the digest covers.
    digested: &'a [u8],
    /// The body sent.
    body: &'a [u8],
    host: &'a str,
}

impl<'a> Signed<'a> {
    /// `target` signed and sent as it is, with no body.
    fn as_sent(method: &'a str, target: &'a str) -> Self {
        Self {
            method,
            signed: target,
            sent: target,
            digested: b"",
            body: b"",
            host: "providera.com",
        }
    }

    fn request(&self, env: &Env, by: &Party) -> Request<Body> {
        let timestamp = timefmt::rfc3339(env.clock.now().unix_timestamp());
        let digest = content_digest(self.digested);
        let nonce = format!("{:016x}{:016x}", rand_u64(), rand_u64());
        let (path, query) = match self.signed.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (self.signed, None),
        };
        let canonical = CanonicalRequest {
            authority: "providera.com",
            method: self.method,
            path,
            query,
            timestamp: &timestamp,
            nonce: &nonce,
            content_digest: &digest,
        }
        .render()
        .unwrap();
        Request::builder()
            .method(self.method)
            .uri(self.sent)
            .header("host", self.host)
            .header("x-ofscp-actor", &by.actor)
            .header("x-ofscp-key-id", &by.key_id)
            .header("x-ofscp-timestamp", &timestamp)
            .header("x-ofscp-nonce", &nonce)
            .header("x-ofscp-content-digest", &digest)
            .header("x-ofscp-signature", sign(&by.key, &canonical))
            .body(Body::from(self.body.to_vec()))
            .unwrap()
    }

    async fn send(&self, env: &Env, by: &Party) -> (StatusCode, Value) {
        let (s, j, _, _) = send(&env.app, self.request(env, by)).await;
        (s, j)
    }
}

fn assert_bad_request(status: StatusCode, body: &Value, what: &str) {
    assert_eq!(status, StatusCode::BAD_REQUEST, "{what}: {body}");
    assert_eq!(body["errorCode"], "bad_request", "{what}: {body}");
}

/// A public channel of alice's with one message, `m`.
async fn setup() -> (Env, Party, Chan, String) {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let chan = public_channel(&env, &alice).await;
    let m = post(&env, &alice, &chan, text("hi")).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    (env, alice, chan, m)
}

#[tokio::test]
async fn non_conforming_signed_targets_are_400() {
    let (env, alice, chan, m) = setup().await;
    let messages = chan.messages();
    let message = chan.message(&m);
    for target in [
        // Dot segments, however spelled, are resolved by parsing.
        format!("{messages}/../messages"),
        format!("{messages}/./{m}"),
        format!("{messages}/%2e%2e/messages"),
        format!("{messages}/%2E/{m}"),
        // `'` in a query is `%27` once parsed.
        format!("{messages}?cursor='x'"),
        // Characters parsing percent-encodes in a path (the HTTP layer
        // itself refuses others, such as a backtick, before any of this).
        format!("{message}/reactions/a{{b}}"),
        format!("{message}/reactions/a^b"),
        format!("{message}/reactions/a\"b"),
        format!("{message}/reactions/caf\u{e9}"),
        // `\` is a path separator once parsed.
        format!("{messages}\\{m}"),
        // Non-ASCII in a query is UTF-8 percent-encoded.
        format!("{messages}?caf\u{e9}=1"),
    ] {
        for method in ["GET", "DELETE", "PUT"] {
            let (s, b) = Signed::as_sent(method, &target).send(&env, &alice).await;
            assert_bad_request(s, &b, &format!("{method} {target}"));
        }
    }
    // The message was not touched by any of them.
    let (s, b) = call(&env, Some(&alice), "GET", &message, None).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(b.get("deletedAt").is_none(), "{b}");
}

#[tokio::test]
async fn the_target_check_comes_after_step_1_and_before_the_authority() {
    let (env, alice, chan, _) = setup().await;
    let target = format!("{}/../messages", chan.messages());
    // A request for another host is refused for its target first.
    let mut wrong_host = Signed::as_sent("GET", &target);
    wrong_host.host = "providerb.com";
    let (s, b) = wrong_host.send(&env, &alice).await;
    assert_bad_request(s, &b, "wrong host");
    // A request missing a signing header fails step 1 first.
    let mut req = Signed::as_sent("GET", &target).request(&env, &alice);
    req.headers_mut().remove("x-ofscp-nonce");
    let (s, b, _, _) = send(&env.app, req).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{b}");
}

#[tokio::test]
async fn conforming_targets_verify_and_unsigned_ones_are_not_judged() {
    let (env, alice, chan, m) = setup().await;
    for target in [
        format!("{}?limit=5&foo=%27x%27&a|b=%7B", chan.messages()),
        format!("{}?", chan.messages()),
        chan.reactions(&m),
    ] {
        let (s, b) = Signed::as_sent("GET", &target).send(&env, &alice).await;
        assert_eq!(s, StatusCode::OK, "{target}: {b}");
    }
    // §4.4.2 applies to signed requests only: an anonymous read of a
    // non-conforming target is answered as the route would answer it.
    let (s, b) = raw(
        &env,
        None,
        "GET",
        &format!("{}?foo='x'", chan.messages()),
        "",
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

/// The `http` crate drops a fragment while parsing the request-target, so
/// the provider verifies, and acts on, the target's parsed form (§4.4.2
/// *Verifiers*; docs/decisions/0026).
#[test]
fn the_http_layer_drops_a_fragment() {
    // What the verifier and the router see of a target with a fragment. If
    // this ever keeps the fragment, the verifier would refuse such targets
    // instead (as non-conforming), and docs/decisions/0026 must be revisited.
    for (sent, seen) in [("/x?a=1#f", "/x?a=1"), ("/x#f?a=1", "/x"), ("/x#", "/x")] {
        let uri: axum::http::Uri = sent.parse().unwrap();
        assert_eq!(uri.path_and_query().unwrap().as_str(), seen, "{sent}");
    }
}

#[tokio::test]
async fn a_fragment_is_verified_and_routed_as_the_parsed_form() {
    let (env, alice, chan, _) = setup().await;
    let messages = chan.messages();
    let with_fragment = format!("{messages}?limit=1#frag");
    let parsed = format!("{messages}?limit=1");
    let signed_parsed = Signed {
        signed: &parsed,
        ..Signed::as_sent("GET", &with_fragment)
    };
    let (s, b) = signed_parsed.send(&env, &alice).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    // A signature over the fragment, as sent, covers a string the provider
    // never sees.
    let (s, b) = Signed::as_sent("GET", &with_fragment)
        .send(&env, &alice)
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{b}");
}

/// An absolute-form request-target contributes its path and query, an
/// empty path counting as `/` (§4.4.2), as `uri.path()` does for the
/// canonical string. So `https://providera.com?x=1` is the target `/?x=1`:
/// conforming, and judged on its signature, not refused as non-conforming.
#[tokio::test]
async fn an_absolute_form_target_with_an_empty_path_is_slash() {
    let (env, alice, _, _) = setup().await;
    for (sent, signed) in [
        ("https://providera.com?x=1", "/?x=1"),
        ("https://providera.com", "/"),
    ] {
        let (s, b) = Signed {
            signed,
            ..Signed::as_sent("GET", sent)
        }
        .send(&env, &alice)
        .await;
        assert_ne!(s, StatusCode::BAD_REQUEST, "{sent}: {b}");
        assert_ne!(s, StatusCode::UNAUTHORIZED, "{sent}: {b}");
    }
}

/// The oracle's question: a trailing slash or a dot segment never reaches
/// the delete of the message or of a reaction it does not name.
#[tokio::test]
async fn trailing_slashes_and_dot_segments_delete_nothing() {
    let (env, alice, chan, m) = setup().await;
    let reaction = chan.reaction(&m, "like");
    let (s, b) = call(
        &env,
        Some(&alice),
        "PUT",
        &reaction,
        Some(json!({"unicode": "+1"})),
    )
    .await;
    assert!(s.is_success(), "{b}");

    let message = chan.message(&m);
    for (target, want) in [
        (format!("{message}/"), StatusCode::NOT_FOUND),
        (format!("{message}//"), StatusCode::NOT_FOUND),
        (format!("{message}/reactions/"), StatusCode::NOT_FOUND),
        (format!("{reaction}/"), StatusCode::NOT_FOUND),
        (format!("{message}/reactions/.."), StatusCode::BAD_REQUEST),
        (
            format!("{message}/reactions/%2e%2e"),
            StatusCode::BAD_REQUEST,
        ),
        (format!("{message}/reactions/."), StatusCode::BAD_REQUEST),
        (format!("{reaction}/.."), StatusCode::BAD_REQUEST),
        (format!("{message}/replies/.."), StatusCode::BAD_REQUEST),
    ] {
        let (s, b) = Signed::as_sent("DELETE", &target).send(&env, &alice).await;
        assert_eq!(s, want, "DELETE {target}: {b}");
        // Unsigned, nothing is deleted either.
        let (s, b) = raw(&env, None, "DELETE", &target, "").await;
        assert!(s.is_client_error(), "unsigned DELETE {target}: {s} {b}");
    }
    let (s, b) = call(&env, Some(&alice), "GET", &message, None).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(b.get("deletedAt").is_none(), "{b}");
    let (_, page) = call(&env, Some(&alice), "GET", &chan.reactions(&m), None).await;
    assert_eq!(page["items"].as_array().map(Vec::len), Some(1), "{page}");
}

/// §2.5 *Bodies on `GET` and `HEAD`*: this provider reads the body, so the
/// digest covers it and a digest of the empty body is a mismatch (`400`),
/// while the body's content is ignored (*Undefined request bodies*).
#[tokio::test]
async fn get_and_head_bodies_are_read_and_digested() {
    let (env, alice, chan, _) = setup().await;
    let target = chan.messages();
    let body = br#"{"not":"read"}"#;
    for method in ["GET", "HEAD"] {
        let digested = Signed {
            digested: body,
            body,
            ..Signed::as_sent(method, &target)
        };
        let (s, b) = digested.send(&env, &alice).await;
        assert_eq!(s, StatusCode::OK, "{method}: {b}");

        let empty_digest = Signed {
            body,
            ..Signed::as_sent(method, &target)
        };
        let (s, b) = empty_digest.send(&env, &alice).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{method}: {b}");

        // Unsigned, the body is ignored.
        let (s, b) = raw(&env, None, method, &target, "not json").await;
        assert_eq!(s, StatusCode::OK, "{method}: {b}");
    }
}
