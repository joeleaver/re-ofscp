//! Whether a use's holder still holds its upload (§5.8 *Revocation*): the
//! sweeper's recheck of each `UploadUse` row (docs/decisions/0029).
//!
//! * `m {messageId}`: the message's current version carries the upload in
//!   its `attachments` (a tombstone carries nothing). A body that cannot
//!   be read is taken to carry it: a guess must keep, never remove.
//! * `a {handle}`: the user's `avatar` is the upload's URL. A guest's
//!   claim (§4.8.1, decision 0032) moves the guest's avatar uses to the
//!   handle it claims before that account exists: while the handle is the
//!   claim's reservation, the guest's avatar is what it holds.
//! * `g {groupId}`: the group is active and its `avatar` is the upload's
//!   URL. A group being deleted holds nothing: its deletion cannot be
//!   undone (§5.8 *Revocation*: the reference ends when the group is
//!   deleted).
//! * `p icon`: the provider's icon (`ProviderIcon`) is the upload's URL
//!   (§3.1; docs/decisions/0029 *Provider icon*). Removing or changing the
//!   icon ends the reference.
//! * `r {reactionId}`: the reaction exists with the upload's URL as its
//!   `image`. Only its author's upload was claimed, and its author changes
//!   only by a guest's upgrade, which re-keys reactions and uploads in
//!   separate steps, so the author is not compared. A tombstoned message
//!   keeps its reactions, so they keep holding until it is reaped.

use serde::Deserialize;

use crate::db::{Db, DbError, Ql};
use crate::messages::model::MessageDoc;

/// The upload a use names, as the holder checks need it.
#[derive(Debug, Clone, Copy)]
pub struct Held<'a> {
    pub upload_id: &'a str,
    /// The upload's file URL, as issued.
    pub url: &'a str,
}

#[derive(Deserialize)]
struct MessageRow {
    message_id: String,
    doc: String,
    deleted_at: i64,
}

#[derive(Deserialize)]
struct AvatarRow {
    #[serde(default)]
    avatar: Option<String>,
    #[serde(default)]
    pending: Option<bool>,
    #[serde(default)]
    claim_of: Option<String>,
}

#[derive(Deserialize)]
struct GroupAvatarRow {
    #[serde(default)]
    avatar: Option<String>,
}

#[derive(Deserialize)]
struct ReactionRow {
    image: String,
}

/// Whether `holder` (an `UploadUse.holder`) still holds `held`.
pub async fn holds(db: &Db, holder: &str, held: Held<'_>) -> Result<bool, DbError> {
    match holder.split_once(' ') {
        Some(("m", id)) => message_holds(db, id, held).await,
        Some(("a", handle)) => avatar_holds(db, handle, held).await,
        Some(("g", id)) => group_avatar_holds(db, id, held).await,
        Some(("r", id)) => reaction_holds(db, id, held).await,
        Some(("p", crate::provider_icon::SETTING_NAME)) => {
            Ok(crate::provider_icon::store::stored_url(db)
                .await?
                .as_deref()
                == Some(held.url))
        }
        _ => {
            // Not a holder this provider writes: keep the upload.
            tracing::warn!(holder, upload_id = held.upload_id, "unknown upload holder");
            Ok(true)
        }
    }
}

async fn message_holds(db: &Db, id: &str, held: Held<'_>) -> Result<bool, DbError> {
    let q = Ql::new("Message.filter(.message_id == ").str(id).raw(")");
    let Some(row) = db.fetch::<MessageRow>(&q).await?.pop().map(|r| r.data) else {
        return Ok(false);
    };
    if row.deleted_at > 0 {
        return Ok(false);
    }
    Ok(carries(
        &MessageDoc::from_stored(&row.message_id, &row.doc),
        held.upload_id,
    ))
}

/// Whether a message body carries upload `upload_id`.
fn carries(doc: &MessageDoc, upload_id: &str) -> bool {
    doc.unreadable || doc.attachments.iter().any(|a| a.id.as_str() == upload_id)
}

async fn avatar_holds(db: &Db, handle: &str, held: Held<'_>) -> Result<bool, DbError> {
    let Some(row) = user(db, handle).await? else {
        return Ok(false);
    };
    if row.avatar.as_deref() == Some(held.url) {
        return Ok(true);
    }
    // A claim's reservation takes the guest's avatar when the claim
    // finishes; until then it holds what the guest's avatar holds.
    match (row.pending, row.claim_of.as_deref()) {
        (Some(true), Some(guest)) if !guest.is_empty() => Ok(user(db, guest)
            .await?
            .and_then(|g| g.avatar)
            .is_some_and(|a| a == held.url)),
        _ => Ok(false),
    }
}

async fn user(db: &Db, handle: &str) -> Result<Option<AvatarRow>, DbError> {
    let q = Ql::new("User.filter(.handle == ").str(handle).raw(")");
    Ok(db.fetch::<AvatarRow>(&q).await?.pop().map(|r| r.data))
}

async fn group_avatar_holds(db: &Db, group_id: &str, held: Held<'_>) -> Result<bool, DbError> {
    let q = Ql::new("Group.filter(.group_id == ")
        .str(group_id)
        .raw(" && .status == ")
        .str(crate::groups::store::status::ACTIVE)
        .raw(")");
    Ok(db
        .fetch::<GroupAvatarRow>(&q)
        .await?
        .pop()
        .is_some_and(|r| r.data.avatar.as_deref() == Some(held.url)))
}

async fn reaction_holds(db: &Db, id: &str, held: Held<'_>) -> Result<bool, DbError> {
    let q = Ql::new("Reaction.filter(.reaction_id == ").str(id).raw(")");
    Ok(db
        .fetch::<ReactionRow>(&q)
        .await?
        .pop()
        .is_some_and(|r| r.data.image == held.url))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_body_carries_its_attachments_and_an_unreadable_one_everything() {
        let text = r#"{"content":{"mime":"text/plain","text":"x"},"attachments":[
            {"id":"att_1","mime":"image/png","url":"https://a.example/media/t/f","size":1}]}"#;
        let doc = MessageDoc::from_stored("msg_1", text);
        assert!(carries(&doc, "att_1"));
        assert!(!carries(&doc, "att_2"));
        assert!(!carries(&MessageDoc::default(), "att_1"));
        assert!(carries(
            &MessageDoc::from_stored("msg_2", "{not json"),
            "att_1"
        ));
    }
}
