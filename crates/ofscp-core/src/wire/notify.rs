//! The notification feed and its settings (spec §10.1, §10.2).

use serde::{Deserialize, Deserializer, Serialize};

use super::common::object_only;
use super::{Timestamp, open_enum, some};
use crate::{Actor, DmId, LocalId};

open_enum! {
    /// Why a notification was made (§10.1).
    pub enum NotificationKind {
        /// You were mentioned.
        Mention = "mention",
        /// Someone replied to you.
        Reply = "reply",
        /// A new message, where your settings ask for all of them.
        Message = "message",
        /// A direct call to you that rang out unanswered (§9.7).
        MissedCall = "missedCall",
    }
}

/// An entry in your notification feed on your home provider (§10.1): a
/// channel message, or a missed direct call.
///
/// Its subject is read by `type`, as `notification.json` discriminates it:
/// a `missedCall` carries a call, any other type a message. An entry whose
/// fields do not fit the subject its type calls for, a type this version
/// does not know with other fields for example, decodes with
/// [`NotificationSubject::Other`] rather than failing: unknown values are
/// tolerated (§2.3), and one such entry must not fail a whole page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Notification {
    /// The notification's local id.
    pub id: LocalId,
    /// Why it was made.
    #[serde(rename = "type")]
    pub kind: NotificationKind,
    /// What caused it.
    #[serde(flatten)]
    pub subject: NotificationSubject,
    /// Who wrote the message, or who called.
    pub author: Actor,
    /// When.
    pub created_at: Timestamp,
    /// When you saw it in a list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seen_at: Option<Timestamp>,
    /// When you read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_at: Option<Timestamp>,
}

impl<'de> Deserialize<'de> for Notification {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        /// The entry's own fields, and the rest for its subject.
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Fields {
            id: LocalId,
            #[serde(rename = "type")]
            kind: NotificationKind,
            author: Actor,
            created_at: Timestamp,
            #[serde(default)]
            seen_at: Option<Timestamp>,
            #[serde(default)]
            read_at: Option<Timestamp>,
            #[serde(flatten)]
            rest: serde_json::Map<String, serde_json::Value>,
        }

        let f = Fields::deserialize(d)?;
        let subject = NotificationSubject::for_kind(&f.kind, f.rest);
        Ok(Self {
            id: f.id,
            kind: f.kind,
            subject,
            author: f.author,
            created_at: f.created_at,
            seen_at: f.seen_at,
            read_at: f.read_at,
        })
    }
}

/// What a [`Notification`] is about: a call for `missedCall`, a message
/// for any other type (`notification.json`), or, when the entry's fields
/// do not fit that, its other fields as they came.
///
/// Decoded on its own, a subject is read by its fields: a message's, then
/// a call's, then anything else as [`NotificationSubject::Other`]. A
/// [`Notification`] reads its subject by its `type`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum NotificationSubject {
    /// A channel message.
    #[serde(rename_all = "camelCase")]
    Message {
        /// The message.
        source_message_id: LocalId,
        /// Its channel.
        channel_id: LocalId,
        /// That channel's group.
        group_id: LocalId,
    },
    /// A missed direct call.
    #[serde(rename_all = "camelCase")]
    Call {
        /// The call.
        call_id: LocalId,
        /// Its conversation.
        dm_id: DmId,
        /// Whether it was a video call.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        video: Option<bool>,
    },
    /// A subject this version cannot read: the entry's fields other than
    /// `id`, `type`, `author`, `createdAt`, `seenAt` and `readAt`, as
    /// they came. A client shows such an entry generically, or not at all.
    /// The map is written as the entry's other members, so one built by
    /// hand must not hold any of those six keys.
    Other(serde_json::Map<String, serde_json::Value>),
}

impl NotificationSubject {
    /// The subject of an entry of type `kind` whose other fields are
    /// `fields`: a call for `missedCall`, a message otherwise, and
    /// [`Self::Other`] when the fields do not fit.
    fn for_kind(
        kind: &NotificationKind,
        fields: serde_json::Map<String, serde_json::Value>,
    ) -> Self {
        /// A call subject's fields.
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct CallFields {
            call_id: LocalId,
            dm_id: DmId,
            #[serde(default)]
            video: Option<bool>,
        }
        /// A message subject's fields.
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct MessageFields {
            source_message_id: LocalId,
            channel_id: LocalId,
            group_id: LocalId,
        }

        let read = if *kind == NotificationKind::MissedCall {
            CallFields::deserialize(&fields).ok().map(|c| Self::Call {
                call_id: c.call_id,
                dm_id: c.dm_id,
                video: c.video,
            })
        } else {
            MessageFields::deserialize(&fields)
                .ok()
                .map(|m| Self::Message {
                    source_message_id: m.source_message_id,
                    channel_id: m.channel_id,
                    group_id: m.group_id,
                })
        };
        read.unwrap_or(Self::Other(fields))
    }
}

/// Unread notifications, by kind.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationCounts {
    /// Unread mentions.
    pub mention: u64,
    /// Unread replies.
    pub reply: u64,
    /// Unread messages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<u64>,
    /// Unread missed calls.
    #[serde(
        default,
        rename = "missedCall",
        skip_serializing_if = "Option::is_none"
    )]
    pub missed_call: Option<u64>,
}

/// `GET /api/me/notifications` (§10.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationsResponse {
    /// Newest first.
    pub items: Vec<Notification>,
    /// What is still unread.
    pub counts: NotificationCounts,
    /// The cursor for the next page, if there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// The optional body of `POST /api/me/notifications/seen` and `.../read`
/// (§10.1, `notifications-mark-request.json`, lost-conn/ofscp#50). `ids`,
/// when present, is an array of strings: `null` is refused, as reading it
/// as absent would mark everything. Only an object decodes, as for
/// [`JoinCreate`](super::JoinCreate).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct NotificationsMarkRequest {
    /// The entries to mark: all of the caller's when absent **or empty**.
    /// Ids that are not the caller's are ignored, so any string may be sent,
    /// whether or not it is a local id. A client with a list of entries to
    /// mark should send no request when that list is empty.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ids: Option<Vec<String>>,
}

impl<'de> Deserialize<'de> for NotificationsMarkRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// [`NotificationsMarkRequest`]'s fields, read only from a map.
        #[derive(Deserialize)]
        struct Fields {
            #[serde(default, deserialize_with = "some")]
            ids: Option<Vec<String>>,
        }

        let Fields { ids } = object_only(deserializer)?;
        Ok(Self { ids })
    }
}

/// The answer to `POST /api/me/notifications/seen` or `.../read` (§10.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationsMarkResponse {
    /// How many entries changed.
    pub affected: u64,
    /// What is still unread.
    pub counts: NotificationCounts,
}

open_enum! {
    /// What a notification setting applies to (§10.1).
    pub enum NotificationScope {
        /// A whole group.
        Group = "group",
        /// One channel.
        Channel = "channel",
    }
}

open_enum! {
    /// Which messages notify you (§10.1).
    pub enum NotificationMode {
        /// Every message.
        All = "all",
        /// Mentions and replies.
        Mentions = "mentions",
        /// None.
        None = "none",
    }
}

/// One notification setting (§10.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationSetting {
    /// A group or a channel.
    pub scope_type: NotificationScope,
    /// Its local id.
    pub scope_id: LocalId,
    /// Which messages notify you there.
    pub mode: NotificationMode,
}

/// `GET /api/me/notification-settings` (§10.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationSettingsResponse {
    /// Your settings.
    pub prefs: Vec<NotificationSetting>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn entry(kind: &str, subject: serde_json::Value) -> serde_json::Value {
        let mut e = json!({
            "id": "ntf_1",
            "type": kind,
            "author": "jane@a.com",
            "createdAt": "2026-12-08T10:00:00Z"
        });
        if let (Some(e), Some(s)) = (e.as_object_mut(), subject.as_object()) {
            e.extend(s.clone());
        }
        e
    }

    fn message_fields() -> serde_json::Value {
        json!({ "sourceMessageId": "msg_1", "channelId": "chn_1", "groupId": "grp_1" })
    }

    fn call_fields() -> serde_json::Value {
        json!({ "callId": "call_1", "dmId": format!("dm_{}", "a".repeat(64)) })
    }

    #[test]
    fn the_subject_is_read_by_type() {
        let n: Notification = serde_json::from_value(entry("mention", message_fields())).unwrap();
        assert!(matches!(n.subject, NotificationSubject::Message { .. }));
        let n: Notification = serde_json::from_value(entry("missedCall", call_fields())).unwrap();
        assert!(matches!(n.subject, NotificationSubject::Call { .. }));
        // An unknown type is message-shaped (`notification.json`'s `else`).
        let n: Notification = serde_json::from_value(entry("dm", message_fields())).unwrap();
        assert_eq!(n.kind, NotificationKind::Other("dm".to_owned()));
        assert!(matches!(n.subject, NotificationSubject::Message { .. }));
        // The type decides, not the fields: a `mention` with only call
        // fields is not read as a call.
        let n: Notification = serde_json::from_value(entry("mention", call_fields())).unwrap();
        assert!(matches!(n.subject, NotificationSubject::Other(_)));
    }

    #[test]
    fn an_entry_of_an_unknown_shape_keeps_its_fields() {
        let wire = entry(
            "contactRequest",
            json!({
                "requestId": "req_1",
                "note": "hi",
                "seenAt": "2026-12-08T10:05:00Z",
                "readAt": "2026-12-08T10:06:00Z"
            }),
        );
        let n: Notification = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(n.kind, NotificationKind::Other("contactRequest".to_owned()));
        // The entry's own fields are its own, never the subject's.
        assert!(n.seen_at.is_some() && n.read_at.is_some());
        let NotificationSubject::Other(fields) = &n.subject else {
            panic!("expected Other, got {:?}", n.subject);
        };
        assert_eq!(
            serde_json::Value::Object(fields.clone()),
            json!({ "requestId": "req_1", "note": "hi" })
        );
        // Written back, it is the entry as it came.
        assert_eq!(serde_json::to_value(&n).unwrap(), wire);
        // A `missedCall` missing its `dmId` degrades the same way.
        let n: Notification =
            serde_json::from_value(entry("missedCall", json!({ "callId": "call_1" }))).unwrap();
        assert!(matches!(n.subject, NotificationSubject::Other(_)));
    }

    #[test]
    fn one_odd_entry_does_not_fail_the_page() {
        let page = json!({
            "items": [
                entry("mention", message_fields()),
                entry("somethingNew", json!({ "thing": 1 })),
            ],
            "counts": { "mention": 1, "reply": 0 }
        });
        let p: NotificationsResponse = serde_json::from_value(page).unwrap();
        assert_eq!(p.items.len(), 2);
        assert!(matches!(p.items[1].subject, NotificationSubject::Other(_)));
    }

    #[test]
    fn the_entrys_own_fields_are_still_required() {
        let mut no_author = entry("mention", message_fields());
        no_author.as_object_mut().map(|o| o.remove("author"));
        assert!(serde_json::from_value::<Notification>(no_author).is_err());
        assert!(serde_json::from_value::<Notification>(json!([1, 2])).is_err());
    }

    #[test]
    fn a_subject_alone_is_read_by_its_fields() {
        let s: NotificationSubject = serde_json::from_value(call_fields()).unwrap();
        assert!(matches!(s, NotificationSubject::Call { .. }));
        let s: NotificationSubject = serde_json::from_value(json!({ "x": 1 })).unwrap();
        assert!(matches!(s, NotificationSubject::Other(_)));
    }
}
