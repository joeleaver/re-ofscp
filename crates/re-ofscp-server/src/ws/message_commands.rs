//! The messaging commands of an authenticated connection (spec §7.1
//! "Sending messages", "Editing & deleting messages", "Reactions",
//! "Typing indicators"), run in order on the connection's command worker
//! after the subscription commands of [`super::commands`].
//!
//! Each runs the same operation as its REST equivalent
//! ([`crate::messages`]), with the same order of checks; a rejection is an
//! `error` with the command's `id` in `correlationId` (§7.3). A success
//! fans out to the channel's readers, and the requesting connection's copy
//! carries the `correlationId`, subscribed or not. A command that changed
//! nothing fans out nothing, and the requester alone gets the answer as it
//! stands, without a `cursor` (it is not a timeline event): the existing
//! message of a repeated `clientMessageId` as `message.created` (§7.1
//! *Idempotency*), an already deleted message as `message.deleted`, a
//! reaction already held as `reaction.added`, and one not held as
//! `reaction.removed` (decision 0017).

use std::sync::Arc;

use ofscp_core::wire::ReactionPut;
use ofscp_core::ws::{ChannelMessageDelete, ReactionAdd, ReactionRemove, Typing as TypingCommand};
use ofscp_core::{DmId, LocalId};
use serde::de::DeserializeOwned;
use serde_json::Value;

use super::commands::Session;
use super::dm_topics::{DmTypingVerdict, dm_topic};
use super::protocol::{self, Command, WsError};
use super::typing::{Target, Typing};
use crate::dms::NO_CONVERSATION;
use crate::messages::{
    Created, DbOutcome, Deleted, Live, MessageError, Messages, Origin, Refusal, db_outcome,
};
use crate::problem;

/// The commands this module runs.
pub const MESSAGE_COMMANDS: &[&str] = &[
    "message.create",
    "message.update",
    "message.delete",
    "reaction.add",
    "reaction.remove",
    "typing.start",
    "typing.stop",
];

/// The local id `data` names in `field`, for the commands whose §7.1 order
/// of checks decides when a malformed one is answered (`message.create` and
/// `message.update`). One that is missing or no local id names nothing, as
/// the empty string does, so the visibility (or message) step answers it
/// `not_found`.
fn named<'a>(data: &'a Value, field: &str) -> &'a str {
    data.get(field)
        .and_then(Value::as_str)
        .filter(|id| LocalId::new(id).is_ok())
        .unwrap_or_default()
}

/// The WebSocket answer to a failed message operation (§7.3).
fn ws_error(e: MessageError) -> WsError {
    match e {
        MessageError::NotFound(d) => WsError::not_found(d),
        MessageError::Forbidden(d) => WsError::forbidden(d),
        MessageError::Invalid(i) => WsError::bad_request(i.0),
        MessageError::BadCursor(c) => WsError::bad_request(c.to_string()),
        MessageError::Conflict(d) => WsError::new(&problem::CONFLICT, d),
        // Only a DM's writes are gated, and none has a command (§7.4).
        MessageError::Refused(Refusal::Refused) => {
            WsError::new(&problem::DM_REFUSED, "refused by the recipient")
        }
        MessageError::Refused(Refusal::Pending) => {
            WsError::new(&problem::DM_REQUEST_PENDING, "a message request is pending")
        }
        MessageError::Numbering(c) => {
            tracing::info!(channel = %c, "message command: channel being numbered");
            WsError::service_unavailable(
                "the channel is being prepared; retry",
                crate::messages::numbering::RETRY_AFTER_SECS,
            )
        }
        MessageError::Unknown(e) => {
            tracing::error!(error = %e, "message command: a group read's outcome is unknown");
            WsError::service_unavailable("the provider is unavailable; retry", 1)
        }
        MessageError::Db(e) => match db_outcome(&e) {
            DbOutcome::Unknown => {
                tracing::error!(error = %e, "message command: outcome unknown");
                WsError::service_unavailable("the provider is unavailable; retry", 1)
            }
            // Other writers kept winning a compare-and-set, or another
            // process's create is pending on the log. A retry is safe
            // even if an edit or delete applied before its event was
            // recorded (a repeated edit changes nothing, a repeated delete
            // is done).
            DbOutcome::Busy => {
                tracing::warn!(error = %e, "message command: contended");
                WsError::service_unavailable("the channel is busy; retry", 1)
            }
            DbOutcome::GuestUpgrading => {
                tracing::info!(error = e.kind(), "message command: a guest is upgrading");
                WsError::service_unavailable(
                    "an account this command names is being upgraded; retry",
                    crate::problem::GUEST_UPGRADE_RETRY_SECS,
                )
            }
            DbOutcome::Failed => {
                tracing::error!(error = %e, "message command failed");
                WsError::internal("internal error")
            }
        },
    }
}

/// `data` as a `T`, or the `bad_request` §7.1 asks for.
fn parse<T: DeserializeOwned>(cmd: &Command) -> Result<T, WsError> {
    serde_json::from_value(cmd.data.clone()).map_err(|e| {
        WsError::bad_request(format!("{} data does not match its schema: {e}", cmd.kind))
    })
}

/// `data` without the fields that name the target, as the body the REST
/// route would receive.
fn body_without(data: &Value, names: &[&str]) -> Value {
    let mut body = data.clone();
    if let Some(object) = body.as_object_mut() {
        for name in names {
            object.remove(*name);
        }
    }
    body
}

impl Session {
    /// Run one of the [`MESSAGE_COMMANDS`]. Without a message log
    /// ([`super::Hub::messages`]) the connection dispatcher answers them
    /// as unsupported before they get here.
    pub(super) async fn message_command(&self, cmd: &Command, typing: Option<&mut Typing>) {
        let (Some(messages), Some(typing)) = (self.hub.messages(), typing) else {
            let e = WsError::bad_request(format!("{} is not supported by this provider", cmd.kind));
            return self.error(&cmd.id, &e);
        };
        let origin = Origin {
            conn: self.id,
            correlation_id: cmd.id.clone(),
        };
        let done = match cmd.kind.as_str() {
            "message.create" => self.create(messages, cmd, &origin).await,
            "message.update" => self.update(messages, cmd, &origin).await,
            "message.delete" => self.delete(messages, cmd, &origin).await,
            "reaction.add" => self.react(messages, cmd, &origin).await,
            "reaction.remove" => self.unreact(messages, cmd, &origin).await,
            "typing.start" => self.typing(messages, cmd, typing, true).await,
            "typing.stop" => self.typing(messages, cmd, typing, false).await,
            _ => Ok(()),
        };
        if let Err(e) = done {
            self.error(&cmd.id, &e);
        }
    }

    /// Answer the requester alone with `live`, correlated with `cmd`.
    fn answer(&self, cmd: &Command, live: &Live) {
        self.send(protocol::event(
            live.kind(),
            Some(&cmd.id),
            live.data(),
            self.hub.now(),
        ));
    }

    async fn create(
        &self,
        messages: &Arc<Messages>,
        cmd: &Command,
        origin: &Origin,
    ) -> Result<(), WsError> {
        let body = body_without(&cmd.data, &["groupId", "channelId"]);
        let created = messages
            .create(
                &self.actor,
                named(&cmd.data, "groupId"),
                named(&cmd.data, "channelId"),
                body,
                Some(origin),
            )
            .await
            .map_err(ws_error)?;
        if let Created::Existing(m) = created {
            self.answer(cmd, &Live::created(&m, None));
        }
        Ok(())
    }

    async fn update(
        &self,
        messages: &Arc<Messages>,
        cmd: &Command,
        origin: &Origin,
    ) -> Result<(), WsError> {
        let body = body_without(&cmd.data, &["groupId", "channelId", "messageId"]);
        messages
            .edit(
                &self.actor,
                named(&cmd.data, "groupId"),
                named(&cmd.data, "channelId"),
                named(&cmd.data, "messageId"),
                body,
                Some(origin),
            )
            .await
            .map_err(ws_error)?;
        Ok(())
    }

    async fn delete(
        &self,
        messages: &Arc<Messages>,
        cmd: &Command,
        origin: &Origin,
    ) -> Result<(), WsError> {
        let d: ChannelMessageDelete = parse(cmd)?;
        let deleted = messages
            .delete(
                &self.actor,
                d.group_id.as_str(),
                d.channel_id.as_str(),
                d.message_id.as_str(),
                Some(origin),
            )
            .await
            .map_err(ws_error)?;
        if let Deleted::Already(m) = deleted {
            self.answer(cmd, &Live::deleted(&m, None));
        }
        Ok(())
    }

    async fn react(
        &self,
        messages: &Arc<Messages>,
        cmd: &Command,
        origin: &Origin,
    ) -> Result<(), WsError> {
        let r: ReactionAdd = parse(cmd)?;
        let put = ReactionPut {
            unicode: r.unicode,
            image: r.image,
        };
        // A repeated add is answered by `add_reaction` itself, under the
        // channel's lock (§7.1, Q104), like a first one.
        messages
            .add_reaction(
                &self.actor,
                r.group_id.as_str(),
                r.channel_id.as_str(),
                r.message_id.as_str(),
                &r.key,
                Ok(&put),
                Some(origin),
            )
            .await
            .map_err(ws_error)?;
        Ok(())
    }

    async fn unreact(
        &self,
        messages: &Arc<Messages>,
        cmd: &Command,
        origin: &Origin,
    ) -> Result<(), WsError> {
        let r: ReactionRemove = parse(cmd)?;
        // A remove that removes nothing is answered by `remove_reaction`
        // itself, under the channel's lock (§7.1, Q104).
        messages
            .remove_reaction(
                &self.actor,
                r.group_id.as_str(),
                r.channel_id.as_str(),
                r.message_id.as_str(),
                &r.key,
                Some(origin),
            )
            .await
            .map_err(ws_error)?;
        Ok(())
    }

    /// `typing.start` / `typing.stop`: no answer on success; the event is
    /// `channel.typing` to the channel's readers. Both need read access,
    /// so a `stop` cannot probe a private channel either. A `dmId` target
    /// is a direct conversation's ([`Self::dm_typing`]).
    async fn typing(
        &self,
        messages: &Arc<Messages>,
        cmd: &Command,
        typing: &mut Typing,
        start: bool,
    ) -> Result<(), WsError> {
        let t: TypingCommand = parse(cmd)?;
        if let Some(dm_id) = dm_topic(t.channel_id.as_str()) {
            return self.dm_typing(dm_id.ok(), typing, start).await;
        }
        let group_id = messages
            .typing_target(&self.actor, &t.channel_id)
            .await
            .map_err(ws_error)?;
        if start {
            typing
                .start(Target::Channel {
                    group_id,
                    channel_id: t.channel_id,
                })
                .await;
        } else {
            typing.stop(t.channel_id.as_str()).await;
        }
        Ok(())
    }

    /// `typing.start` / `typing.stop` in conversation `dm_id` (§7.4
    /// *Typing*, §6.9, lost-conn/ofscp#76): a non-participant (or a
    /// malformed `dmId`) gets `not_found` either way. A `start` from a
    /// participant whose next DM would be refused gets `dm_refused`; one
    /// whose next DM would be a message request is dropped without an
    /// answer, as a delivered one has none. A `stop` is never answered
    /// with an error: it is delivered or dropped exactly as a `start` from
    /// the same participant would be now (a dropped one also forgets the
    /// indicator, so its expiry announces nothing either).
    async fn dm_typing(
        &self,
        dm_id: Option<DmId>,
        typing: &mut Typing,
        start: bool,
    ) -> Result<(), WsError> {
        let no_conversation = || WsError::not_found(NO_CONVERSATION);
        let dm_id = dm_id.ok_or_else(no_conversation)?;
        let verdict = self.hub.dm_typing(&self.actor, &dm_id).await.map_err(|e| {
            tracing::warn!(conn = %self.id, error = %e, "checking a DM typist failed");
            WsError::service_unavailable("the provider is unavailable; retry", 1)
        })?;
        match (verdict, start) {
            (DmTypingVerdict::NotFound, _) => Err(no_conversation()),
            (DmTypingVerdict::Deliver, true) => {
                typing.start(Target::Dm(dm_id)).await;
                Ok(())
            }
            (DmTypingVerdict::Deliver, false) => {
                typing.stop(dm_id.as_str()).await;
                Ok(())
            }
            (DmTypingVerdict::Refused, true) => Err(WsError::new(
                &problem::DM_REFUSED,
                "the recipient does not take direct messages from you",
            )),
            (DmTypingVerdict::Drop, true) => Ok(()),
            (DmTypingVerdict::Refused | DmTypingVerdict::Drop, false) => {
                typing.forget(dm_id.as_str());
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::db::DbError;

    #[test]
    fn the_target_fields_are_not_part_of_the_body() {
        let data = json!({
            "groupId": "g", "channelId": "c", "messageId": "m",
            "content": { "mime": "text/plain", "text": "hi" }
        });
        let body = body_without(&data, &["groupId", "channelId", "messageId"]);
        assert_eq!(
            body,
            json!({ "content": { "mime": "text/plain", "text": "hi" } })
        );
    }

    #[test]
    fn message_errors_keep_their_codes() {
        assert_eq!(ws_error(MessageError::NotFound("x")).code, "not_found");
        assert_eq!(ws_error(MessageError::Forbidden("x")).code, "forbidden");
        assert_eq!(ws_error(MessageError::Conflict("x")).code, "conflict");
        let e = ws_error(MessageError::Db(DbError::Unavailable("down".into())));
        assert_eq!(e.code, "service_unavailable");
        let e = ws_error(MessageError::Db(DbError::Contended("busy".into())));
        assert_eq!(e.code, "service_unavailable");
        // Its outcome unknown: retry, never `internal`.
        let e = ws_error(MessageError::Db(DbError::Decode("garbled".into())));
        assert_eq!(e.code, "service_unavailable");
        let e = ws_error(MessageError::Unknown(DbError::Conflict("unique".into())));
        assert_eq!(e.code, "service_unavailable");
        let e = ws_error(MessageError::Db(DbError::Conflict("unique".into())));
        assert_eq!(e.code, "internal_error");
    }

    #[test]
    fn an_id_that_is_missing_or_malformed_names_nothing() {
        let data = json!({"ok": "grp_1", "number": 7, "null": null, "space": "not an id"});
        assert_eq!(named(&data, "ok"), "grp_1");
        for field in ["missing", "number", "null", "space"] {
            assert_eq!(named(&data, field), "", "{field}");
        }
        assert_eq!(named(&json!("grp_1"), "ok"), "");
    }
}
