//! HTTP endpoints for channel messages (spec §7.1, §7.2), under
//! `/api/groups/{g}/channels/{c}/messages`.
//!
//! | Route | Auth | Who |
//! | --- | --- | --- |
//! | `POST …/messages` | signed | readers holding `post:<type>` |
//! | `GET …/messages` | optional | effective read access (§11.3) |
//! | `GET …/messages/{m}` | optional | effective read access |
//! | `PATCH …/messages/{m}` | signed | the author, within the edit window |
//! | `DELETE …/messages/{m}` | signed | the author, or `moderate` |
//! | `GET …/messages/{m}/replies` | optional | effective read access |
//! | `GET …/messages/{m}/reactions` | optional | effective read access |
//! | `PUT …/messages/{m}/reactions/{key}` | signed | readers holding `react` |
//! | `DELETE …/messages/{m}/reactions/{key}` | signed | the reaction's author |
//!
//! Remote actors use them exactly as local ones do, by their full
//! `handle@domain` (§8.2). A channel the caller cannot read is `404`, as
//! one that does not exist (§11.3); an unsigned read is an anonymous
//! viewer's (§4.5). A provider signature is `401` on every route
//! (docs/decisions/0021).

use std::collections::HashMap;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use ofscp_core::wire::{Message, MessagesPage, Paged, Reaction, ReactionPut};
use serde_json::Value;
use serde_json::value::RawValue;

use super::Created;
use super::error::{DbOutcome, MessageError, Refusal, db_outcome};
use super::reactions::Added;
use super::validate::Invalid;
use crate::AppState;
use crate::groups::Caller;
use crate::json_text::Bounded;
use crate::object_body::Object;
use crate::optional_body;
use crate::problem::Problem;
use crate::query::QueryParams;
use crate::signing::Authenticated;

/// Largest request body: an article at its limit with room for its
/// attachments and metadata.
pub const MESSAGE_BODY_LIMIT: usize = 512 * 1024;
/// Longest local id (§2.2).
const MAX_LOCAL_ID: usize = 128;

impl From<MessageError> for Problem {
    fn from(e: MessageError) -> Self {
        match e {
            MessageError::NotFound(d) => Problem::not_found().with_detail(d),
            MessageError::Forbidden(d) => Problem::forbidden().with_detail(d),
            MessageError::Invalid(i) => Problem::bad_request().with_detail(i.0),
            MessageError::BadCursor(c) => Problem::bad_request().with_detail(c.to_string()),
            MessageError::Conflict(d) => Problem::conflict().with_detail(d),
            MessageError::Refused(Refusal::Refused) => Problem::dm_refused(),
            MessageError::Refused(Refusal::Pending) => Problem::dm_request_pending(),
            MessageError::Numbering(c) => {
                tracing::info!(channel = %c, "message operation: channel being numbered");
                Problem::service_unavailable(super::numbering::RETRY_AFTER_SECS)
            }
            MessageError::Unknown(e) => {
                tracing::error!(error = %e, "message operation: a group read's outcome is unknown");
                Problem::service_unavailable(1)
            }
            MessageError::Db(e) => match db_outcome(&e) {
                DbOutcome::Unknown => {
                    tracing::error!(error = %e, "message operation: outcome unknown");
                    Problem::service_unavailable(1)
                }
                // Other writers kept winning a compare-and-set, or another
                // process's create is pending on the log
                // (`scoped_write::foreign_pending`). Usually nothing was written; if
                // an edit or delete had applied before its event could be
                // recorded, a retry is still safe (a repeated edit changes
                // nothing, a repeated delete is already done).
                DbOutcome::Busy => {
                    tracing::warn!(error = %e, "message operation: contended");
                    Problem::service_unavailable(1)
                }
                DbOutcome::GuestUpgrading => {
                    tracing::info!(error = e.kind(), "message operation: a guest is upgrading");
                    Problem::guest_upgrading()
                }
                DbOutcome::Failed => {
                    tracing::error!(error = %e, "message operation failed");
                    Problem::internal()
                }
            },
        }
    }
}

/// The message routes, to be merged inside the signature layer.
pub fn router() -> Router<AppState> {
    const BASE: &str = "/api/groups/{group_id}/channels/{channel_id}/messages";
    Router::new()
        .route(BASE, get(history).post(create))
        .route(
            "/api/groups/{group_id}/channels/{channel_id}/messages/{message_id}",
            get(get_message).patch(edit).delete(delete),
        )
        .route(
            "/api/groups/{group_id}/channels/{channel_id}/messages/{message_id}/replies",
            get(replies),
        )
        .route(
            "/api/groups/{group_id}/channels/{channel_id}/messages/{message_id}/reactions",
            get(reactions),
        )
        .route(
            "/api/groups/{group_id}/channels/{channel_id}/messages/{message_id}/reactions/{key}",
            put(add_reaction).delete(remove_reaction),
        )
        .layer(DefaultBodyLimit::max(MESSAGE_BODY_LIMIT))
}

fn is_local_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_LOCAL_ID
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// The ids of a channel route; a bad one names nothing, and is answered
/// as a missing channel, the one `404` body these routes give (§11.3).
fn channel_ids(g: &str, c: &str) -> Result<(), Problem> {
    if is_local_id(g) && is_local_id(c) {
        Ok(())
    } else {
        Err(Problem::not_found().with_detail("no such channel"))
    }
}

/// `POST …/messages` (§7.1): `201` with a new message, `200` with the one
/// an earlier create with the same `clientMessageId` made.
async fn create(
    State(state): State<AppState>,
    auth: Authenticated,
    Path((g, c)): Path<(String, String)>,
    Json(Bounded(body)): Json<Bounded<Value>>,
) -> Result<Response, Problem> {
    let actor = auth.actor();
    channel_ids(&g, &c)?;
    Ok(
        match state.messages.create(actor, &g, &c, body, None).await? {
            Created::New(m) => (StatusCode::CREATED, Json(m.to_wire())).into_response(),
            Created::Existing(m) => (StatusCode::OK, Json(m.to_wire())).into_response(),
        },
    )
}

/// `GET …/messages` (§7.2).
async fn history(
    State(state): State<AppState>,
    caller: Caller,
    Path((g, c)): Path<(String, String)>,
    q: QueryParams,
) -> Result<Json<MessagesPage>, Problem> {
    channel_ids(&g, &c)?;
    Ok(Json(state.messages.history(&caller, &g, &c, &q).await?))
}

/// `GET …/messages/{messageId}`.
async fn get_message(
    State(state): State<AppState>,
    caller: Caller,
    Path((g, c, m)): Path<(String, String, String)>,
) -> Result<Json<Message>, Problem> {
    channel_ids(&g, &c)?;
    Ok(Json(
        state.messages.get(&caller, &g, &c, &m).await?.to_wire(),
    ))
}

/// `PATCH …/messages/{messageId}` (§7.1): the edited message.
async fn edit(
    State(state): State<AppState>,
    auth: Authenticated,
    Path((g, c, m)): Path<(String, String, String)>,
    Json(Bounded(body)): Json<Bounded<Value>>,
) -> Result<Json<Message>, Problem> {
    let actor = auth.actor();
    channel_ids(&g, &c)?;
    let edited = state.messages.edit(actor, &g, &c, &m, body, None).await?;
    Ok(Json(edited.to_wire()))
}

/// `DELETE …/messages/{messageId}` (§7.1): `204`.
async fn delete(
    State(state): State<AppState>,
    auth: Authenticated,
    Path((g, c, m)): Path<(String, String, String)>,
) -> Result<StatusCode, Problem> {
    let actor = auth.actor();
    channel_ids(&g, &c)?;
    state.messages.delete(actor, &g, &c, &m, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET …/messages/{messageId}/replies` (§7.2).
async fn replies(
    State(state): State<AppState>,
    caller: Caller,
    Path((g, c, m)): Path<(String, String, String)>,
    q: QueryParams,
) -> Result<Json<MessagesPage>, Problem> {
    channel_ids(&g, &c)?;
    Ok(Json(state.messages.replies(&caller, &g, &c, &m, &q).await?))
}

/// `GET …/messages/{messageId}/reactions` (§7.1).
async fn reactions(
    State(state): State<AppState>,
    caller: Caller,
    Path((g, c, m)): Path<(String, String, String)>,
    q: QueryParams,
) -> Result<Json<Paged<Reaction>>, Problem> {
    channel_ids(&g, &c)?;
    Ok(Json(
        state.messages.reactions(&caller, &g, &c, &m, &q).await?,
    ))
}

/// The optional body of `PUT …/reactions/{key}` (§7.1): an absent
/// (zero-length) body is not checked; any other must match
/// `reaction-put-request.json`. Of members with the same name the last counts
/// (decision 0020, *Optional request bodies*), which a derived decode refuses.
pub(crate) fn reaction_put(body: &[u8]) -> Result<ReactionPut, Invalid> {
    let Some(body) = optional_body::present(body) else {
        return Ok(ReactionPut::default());
    };
    let read = || {
        let Object(members): Object<HashMap<String, Box<RawValue>>> = serde_json::from_slice(body)?;
        // A `String`, so a present `null` is refused.
        let field = |name| {
            members
                .get(name)
                .map(|raw| serde_json::from_str::<String>(raw.get()))
                .transpose()
        };
        Ok(ReactionPut {
            unicode: field("unicode")?,
            image: field("image")?,
        })
    };
    read().map_err(|e: serde_json::Error| Invalid(format!("invalid reaction body: {e}")))
}

/// `PUT …/messages/{messageId}/reactions/{key}` (§7.1): `201` with a new
/// reaction, `200` with the one the caller already held.
async fn add_reaction(
    State(state): State<AppState>,
    auth: Authenticated,
    Path((g, c, m, key)): Path<(String, String, String, String)>,
    body: Bytes,
) -> Result<Response, Problem> {
    let actor = auth.actor();
    channel_ids(&g, &c)?;
    let put = reaction_put(&body);
    Ok(
        match state
            .messages
            .add_reaction(
                actor,
                &g,
                &c,
                &m,
                &key,
                put.as_ref().map_err(Clone::clone),
                None,
            )
            .await?
        {
            Added::New(r) => (StatusCode::CREATED, Json(r.to_wire())).into_response(),
            Added::Existing(r) => (StatusCode::OK, Json(r.to_wire())).into_response(),
        },
    )
}

/// `DELETE …/messages/{messageId}/reactions/{key}` (§7.1): `204`, whether
/// or not the caller held the reaction.
async fn remove_reaction(
    State(state): State<AppState>,
    auth: Authenticated,
    Path((g, c, m, key)): Path<(String, String, String, String)>,
) -> Result<StatusCode, Problem> {
    let actor = auth.actor();
    channel_ids(&g, &c)?;
    state
        .messages
        .remove_reaction(actor, &g, &c, &m, &key, None)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::DbError;
    use crate::groups::ops::GroupError;

    fn retry_after(p: Problem) -> Option<String> {
        let r = p.into_response();
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        r.headers()
            .get(axum::http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    }

    #[test]
    fn only_an_error_known_to_have_had_no_effect_is_answered_500() {
        for e in [
            DbError::Unavailable("down".into()),
            DbError::Query("rejected".into()),
            DbError::Decode("garbled".into()),
            DbError::Contended("busy".into()),
            DbError::Conflict("unique".into()),
            DbError::Vanished("gone".into()),
        ] {
            let failed = db_outcome(&e) == DbOutcome::Failed;
            let no_effect = crate::db::had_no_effect(&e);
            assert_eq!(
                failed,
                no_effect && !matches!(e, DbError::Contended(_)),
                "{e:?}"
            );
        }
    }

    #[test]
    fn database_errors_that_may_have_had_effect_or_are_busy_are_503() {
        for e in [
            DbError::Unavailable("down".into()),
            DbError::Query("rejected".into()),
            DbError::Decode("garbled".into()),
            DbError::Contended("busy".into()),
        ] {
            let p = Problem::from(MessageError::Db(e));
            assert_eq!(retry_after(p).as_deref(), Some("1"));
        }
        // A group operation's unknown outcome, whatever its error.
        for e in [
            DbError::Conflict("unique".into()),
            DbError::Vanished("gone".into()),
        ] {
            let p = Problem::from(MessageError::from(GroupError::Unknown(e)));
            assert_eq!(retry_after(p).as_deref(), Some("1"));
        }
        let p = Problem::from(MessageError::from(GroupError::Busy));
        assert_eq!(retry_after(p).as_deref(), Some("1"));
        // Another process's pending create (decision 0022): transient.
        let p = Problem::from(super::super::scoped_write::foreign_pending("chn_1"));
        assert_eq!(retry_after(p).as_deref(), Some("1"));
        // A channel being numbered: back once it is.
        let p = Problem::from(MessageError::Numbering("chn_1".into()));
        assert_eq!(
            retry_after(p),
            Some(super::super::numbering::RETRY_AFTER_SECS.to_string())
        );
        // Known to have had no effect, and no retry would cure it.
        for e in [
            DbError::Conflict("unique".into()),
            DbError::Vanished("gone".into()),
        ] {
            let p = Problem::from(MessageError::Db(e));
            assert_eq!(p.status(), StatusCode::INTERNAL_SERVER_ERROR);
        }
        let p = Problem::from(MessageError::Conflict("edited"));
        assert_eq!(p.status(), StatusCode::CONFLICT);
    }

    #[test]
    fn a_reaction_body_may_be_absent_empty_or_valid_but_not_invalid() {
        assert_eq!(reaction_put(b"").unwrap(), ReactionPut::default());
        assert_eq!(reaction_put(b"{}").unwrap(), ReactionPut::default());
        assert_eq!(
            reaction_put(br#"{"unicode":"x"}"#)
                .unwrap()
                .unicode
                .as_deref(),
            Some("x")
        );
        for bad in [
            &b"null"[..],
            b"[]",
            br#"{"unicode":null}"#,
            b"{",
            b" ",
            b" \n",
            br#"["x", null]"#,
            b"{\"x\":\"\xff\"}",
            b"{\"\xff\":1}",
            br#"{"unicode":"x","unicode":null}"#,
            br#"{"unicode":"\ud800"}"#,
            br#"{"image":1e999}"#,
        ] {
            assert!(reaction_put(bad).is_err());
        }
        // Valid JSON, even where nothing here could represent it.
        for ok in [&br#"{"x":1e999}"#[..], br#"{"x":"\ud800"}"#] {
            assert_eq!(reaction_put(ok).unwrap(), ReactionPut::default());
        }
        // The last member of a name counts, whatever the others hold.
        let put =
            reaction_put(br#"{"unicode":5,"image":"a","unicode":"x","image":"b","x":1,"x":2}"#)
                .unwrap();
        assert_eq!(put.unicode.as_deref(), Some("x"));
        assert_eq!(put.image.as_deref(), Some("b"));
    }
}
