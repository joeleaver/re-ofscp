//! JSON request bodies that carry a password or another secret, and every
//! other body an admin sends (so that none of them is an exception).

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRequest, Request};
use axum::response::{IntoResponse, Response};
use serde::de::DeserializeOwned;

use crate::object_body::Object;
use crate::problem::Problem;

/// A `T` read from a JSON object, as `Json<Object<T>>` reads it, for a body
/// whose values no answer may repeat. Serde's error for a value of the wrong type or
/// form quotes the value, and the answer's `detail` would carry it to
/// whatever logs or shows the answer; this answers a fixed text instead.
#[derive(Debug)]
pub struct SecretBody<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for SecretBody<T> {
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Response> {
        match Json::<Object<T>>::from_request(req, state).await {
            Ok(Json(Object(value))) => Ok(Self(value)),
            Err(rejection) => Err(refusal(rejection)),
        }
    }
}

fn refusal(rejection: JsonRejection) -> Response {
    match rejection {
        // Says what is wrong with the request's headers or its transfer.
        JsonRejection::MissingJsonContentType(e) => e.into_response(),
        JsonRejection::BytesRejection(e) => e.into_response(),
        JsonRejection::JsonSyntaxError(_) => Problem::bad_request()
            .with_detail("the body is not valid JSON")
            .into_response(),
        // `JsonDataError`, and any kind axum comes to add.
        _ => Problem::bad_request()
            .with_detail("the body does not match the schema")
            .into_response(),
    }
}
