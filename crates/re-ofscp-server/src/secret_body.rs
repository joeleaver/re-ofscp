//! JSON request bodies that carry a password or another secret, and every
//! other body an admin sends (so that none of them is an exception).

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRequest, Request};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::de::DeserializeOwned;
use serde_json::value::RawValue;

use crate::json_text;
use crate::object_body::Object;
use crate::problem::Problem;

/// A `T` read from a JSON object, as `Json<Object<T>>` reads it, for a body
/// whose values no answer may repeat. Serde's error for a value of the wrong
/// type or form quotes the value, and the answer's `detail` would carry it to
/// whatever logs or shows the answer; this answers a fixed text instead. A
/// text beyond the bounds (docs/decisions/0025) is told which: those texts
/// are fixed too.
#[derive(Debug)]
pub struct SecretBody<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for SecretBody<T> {
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Response> {
        // The text first, with none of it interpreted, so that a bound is
        // known from the check itself and not from an error's message.
        let Json(raw) = Json::<Box<RawValue>>::from_request(req, state)
            .await
            .map_err(refusal)?;
        json_text::check(&raw, json_text::MAX_DEPTH).map_err(|e| refused(&e.to_string()))?;
        match serde_json::from_str::<Object<T>>(raw.get()) {
            Ok(Object(value)) => Ok(Self(value)),
            Err(_) => Err(refused("the body does not match the schema")),
        }
    }
}

/// The answer to a body that gave no JSON text. Every `detail` is fixed: an
/// error that came with the body says whatever its stream put in it.
fn refusal(rejection: JsonRejection) -> Response {
    match rejection {
        JsonRejection::MissingJsonContentType(e) => e.into_response(),
        JsonRejection::JsonSyntaxError(_) => refused("the body is not valid JSON"),
        JsonRejection::BytesRejection(e) if e.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            Problem::payload_too_large().into_response()
        }
        JsonRejection::BytesRejection(_) => refused("the body could not be read"),
        // Any JSON value is a raw one, so this is a kind axum came to add.
        _ => refused("the body was refused"),
    }
}

/// A `400` that says `detail`, which must quote nothing of the body.
fn refused(detail: &str) -> Response {
    Problem::bad_request().with_detail(detail).into_response()
}

#[cfg(test)]
mod tests {
    use axum::body::{Body, to_bytes};
    use serde::Deserialize;

    use super::*;

    const SECRET: &str = "hunter2hunter2";

    #[derive(Debug, Deserialize)]
    struct Login {
        #[allow(dead_code)]
        password: String,
    }

    async fn refuse(content_type: Option<&str>, body: Body) -> (StatusCode, String) {
        let mut req = Request::post("/");
        if let Some(content_type) = content_type {
            req = req.header("content-type", content_type);
        }
        let req = req.body(body).unwrap();
        let res = SecretBody::<Login>::from_request(req, &()).await;
        let res = res.unwrap_err();
        let status = res.status();
        let problem = res.extensions().get::<Problem>().map(|p| format!("{p:?}"));
        let body = to_bytes(res.into_body(), usize::MAX).await.unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        (status, body + &problem.unwrap_or_default())
    }

    #[tokio::test]
    async fn a_failed_transfer_is_refused_without_its_error() {
        let failed = futures_util::stream::once(async {
            Err::<Vec<u8>, _>(std::io::Error::other(format!("{SECRET} inner")))
        });
        let (s, text) = refuse(Some("application/json"), Body::from_stream(failed)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(text.contains("the body could not be read"), "{text}");
        assert!(!text.contains(SECRET), "{text}");
    }

    #[tokio::test]
    async fn a_body_over_the_size_limit_is_413() {
        let long = format!("{{\"password\": \"{}\"}}", SECRET.repeat(1 << 18));
        let (s, text) = refuse(Some("application/json"), long.into()).await;
        assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
        let fixed = Problem::payload_too_large();
        assert_eq!(text, format!("{fixed:?}"));
        assert!(!text.contains(SECRET), "{}", &text[..200]);
    }

    #[tokio::test]
    async fn a_body_without_a_json_content_type_is_415() {
        for content_type in [None, Some("text/plain")] {
            let body = format!("{{\"password\": \"{SECRET}\"}}");
            let (s, text) = refuse(content_type, body.into()).await;
            assert_eq!(s, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{content_type:?}");
            assert!(!text.contains(SECRET), "{text}");
        }
    }
}
