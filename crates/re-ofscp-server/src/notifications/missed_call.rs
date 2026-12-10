//! `missedCall` entries (§9.7 *Ending a ring*, §10.1 *Missed calls*;
//! docs/decisions/0028, *Direct calls*).
//!
//! The call layer (`calls/notices`) decides whether a ring that ended
//! `missed` or `cancelled` makes an entry: only where the caller's DM
//! would be delivered to the callee now, as an accepted conversation's.
//! This module stores the entry and announces it. Notification settings
//! (§10.2) do not govern it, and it belongs to no channel, so it is
//! always listed (`Notifications::visible`). Its push is the call layer's
//! (`push` kind `missedCall`), which re-checks that the entry still exists
//! ([`Notifications::has_entry`]).

use std::sync::Weak;

use ofscp_core::ws::NotificationCreated;
use ofscp_core::{Actor, LocalId};

use super::store::{NewEntry, NewSubject, StoredEntry, kind};
use super::{NOTIFICATION_CREATED, Notifications, to_wire};
use crate::db::DbError;

/// A missed call to record in the callee's feed.
#[derive(Debug, Clone)]
pub struct MissedCall<'a> {
    /// The callee: a local user, whose feed it joins.
    pub callee: &'a Actor,
    /// The caller, the entry's `author`.
    pub caller: &'a Actor,
    /// The call.
    pub call_id: &'a LocalId,
    /// Whether it was a video call.
    pub video: bool,
    /// When the ring ended, in unix seconds.
    pub now: i64,
}

impl Notifications {
    /// Store `call`'s `missedCall` entry in the callee's feed and send
    /// `notification.created` to the callee's connections (§10.1). `None`
    /// when the callee already has an entry for that call.
    pub async fn add_missed_call(
        &self,
        call: &MissedCall<'_>,
    ) -> Result<Option<StoredEntry>, DbError> {
        let owner = call.callee.to_string();
        let author = call.caller.to_string();
        let new = NewEntry {
            owner: &owner,
            kind: kind::MISSED_CALL,
            subject: NewSubject::Call {
                call_id: call.call_id.as_str(),
                video: call.video,
            },
            author: &author,
            now: call.now,
        };
        let Some(stored) = self.feed.insert(&new).await? else {
            return Ok(None);
        };
        if let Some(hub) = self.hub.get().and_then(Weak::upgrade) {
            let notification = to_wire(call.callee, &stored)?;
            match serde_json::to_value(NotificationCreated { notification }) {
                Ok(data) => hub.send_to_actor(call.callee, NOTIFICATION_CREATED, data),
                Err(e) => tracing::error!(error = %e, "serializing notification.created failed"),
            }
        }
        Ok(Some(stored))
    }

    /// Whether `owner` still has the entry `id` in their feed.
    pub async fn has_entry(&self, owner: &Actor, id: &str) -> Result<bool, DbError> {
        self.feed.has(&owner.to_string(), id).await
    }
}
