//! The stored icon: the one `ProviderIcon` row (`schema.rhype`).
//!
//! Writes are last-writer-wins by design, like the federation mode
//! (docs/decisions/0012): writers in this process are serialized by
//! [`super::ProviderIcon`]'s lock, and two first-ever writes racing from
//! different processes meet at the `@unique` name, where one fails with
//! `Conflict` and that admin retries.

use serde::Deserialize;

use super::SETTING_NAME;
use crate::db::{Db, DbError, Ql};
use crate::timefmt::unix;

/// The icon as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredIcon {
    /// The upload's id.
    pub upload_id: String,
    /// The upload's file URL, as issued.
    pub url: String,
    /// The admin who set it.
    pub set_by: String,
    /// When, in unix seconds.
    pub set_at: i64,
}

#[derive(Deserialize)]
struct IconRow {
    upload_id: String,
    url: String,
    set_by: String,
    set_at: String,
}

#[derive(Deserialize)]
struct UrlRow {
    url: String,
}

fn row() -> Ql {
    Ql::new("ProviderIcon.filter(.name == ").str(SETTING_NAME)
}

/// The stored icon, if any.
pub async fn read(db: &Db) -> Result<Option<StoredIcon>, DbError> {
    let Some(r) = db.fetch::<IconRow>(&row().raw(")")).await?.pop() else {
        return Ok(None);
    };
    let r = r.data;
    let set_at =
        unix(&r.set_at).ok_or_else(|| DbError::Decode("ProviderIcon: bad set_at".to_owned()))?;
    Ok(Some(StoredIcon {
        upload_id: r.upload_id,
        url: r.url,
        set_by: r.set_by,
        set_at,
    }))
}

/// The stored icon's URL, if any: what the sweeper checks the `p icon`
/// holder against (`media/holders.rs`).
pub async fn stored_url(db: &Db) -> Result<Option<String>, DbError> {
    Ok(db
        .fetch::<UrlRow>(&row().raw(")"))
        .await?
        .pop()
        .map(|r| r.data.url))
}

/// Store `icon`: update the row, or create it the first time.
pub async fn write(db: &Db, icon: &StoredIcon) -> Result<(), DbError> {
    let update = row()
        .raw(").update({ upload_id: ")
        .str(&icon.upload_id)
        .raw(", url: ")
        .str(&icon.url)
        .raw(", set_by: ")
        .str(&icon.set_by)
        .raw(", set_at: ")
        .unix_seconds(icon.set_at)
        .raw(" })");
    if !db
        .write_one_object(&update)
        .await?
        .into_objects()
        .is_empty()
    {
        return Ok(());
    }
    let create = Ql::new("ProviderIcon.create({ name: ")
        .str(SETTING_NAME)
        .raw(", upload_id: ")
        .str(&icon.upload_id)
        .raw(", url: ")
        .str(&icon.url)
        .raw(", set_by: ")
        .str(&icon.set_by)
        .raw(", set_at: ")
        .unix_seconds(icon.set_at)
        .raw(" })");
    db.write_one_object(&create).await.map(|_| ())
}

/// Delete the row, if there is one.
pub async fn delete(db: &Db) -> Result<(), DbError> {
    db.write_one_object(&row().raw(").delete()"))
        .await
        .map(|_| ())
}
