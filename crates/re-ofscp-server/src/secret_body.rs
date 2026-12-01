//! JSON request bodies that carry a password or another secret, and every
//! other body an admin sends (so that none of them is an exception).

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRequest, Request};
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

fn refusal(rejection: JsonRejection) -> Response {
    match rejection {
        // Says what is wrong with the request's headers or its transfer.
        JsonRejection::MissingJsonContentType(e) => e.into_response(),
        JsonRejection::BytesRejection(e) => e.into_response(),
        // `JsonSyntaxError`, and any kind axum comes to add: any JSON value
        // is a raw one.
        _ => refused("the body is not valid JSON"),
    }
}

/// A `400` that says `detail`, which must quote nothing of the body.
fn refused(detail: &str) -> Response {
    Problem::bad_request().with_detail(detail).into_response()
}
