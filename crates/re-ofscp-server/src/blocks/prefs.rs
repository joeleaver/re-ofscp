//! DM preferences (docs/decisions/0030, *DM consent*): `GET|PUT
//! /api/me/dm-settings`, stored as one `DmPreferences` row per user
//! (`owner` `@unique`). A user with no row has the defaults.

use std::sync::Arc;

use re_ofscp_types::Actor;
use serde::Deserialize;
use serde_json::Value;

use crate::db::{Db, DbError, Ql, Rekeyed};
use crate::privacy::RelError;
use crate::privacy::dm_prefs::{DmAllow, DmOthers, DmPreferences};
use crate::privacy::seams::{DmPreferencesSource, RelFuture};

/// How often a `PUT` tries again when a concurrent first `PUT` created the
/// row between its update and its create.
const PUT_ATTEMPTS: usize = 4;

#[derive(Deserialize)]
struct PrefsRow {
    allow: String,
    others: String,
}

impl PrefsRow {
    fn decode(self, owner: &str) -> Result<DmPreferences, DbError> {
        let bad = |what: &str| DbError::Decode(format!("dm preferences of {owner}: bad {what}"));
        Ok(DmPreferences {
            allow: DmAllow::parse(&self.allow).ok_or_else(|| bad("allow"))?,
            others: DmOthers::parse(&self.others).ok_or_else(|| bad("others"))?,
        })
    }
}

/// Read a `PUT /api/me/dm-settings` body: a JSON object with both `allow`
/// and `others`, each one of its values (`400` otherwise). Other members
/// are ignored.
pub fn put_body(body: &[u8]) -> Result<DmPreferences, String> {
    let value: Value = crate::json_text::from_slice(body)
        .map_err(|e| format!("the body must be a JSON object: {e}"))?;
    let obj = value
        .as_object()
        .ok_or_else(|| "the body must be a JSON object".to_owned())?;
    let text = |name: &str| obj.get(name).and_then(Value::as_str);
    let allow = text("allow").and_then(DmAllow::parse).ok_or_else(|| {
        "`allow` must be \"authenticated\", \"sharedGroups\", \"contacts\" or \"nobody\"".to_owned()
    })?;
    let others = text("others")
        .and_then(DmOthers::parse)
        .ok_or_else(|| "`others` must be \"requests\" or \"refuse\"".to_owned())?;
    Ok(DmPreferences { allow, others })
}

/// Local users' DM preferences.
#[derive(Debug, Clone)]
pub struct DmSettings {
    db: Arc<Db>,
}

impl DmSettings {
    /// Preferences stored in `db`.
    pub fn new(db: Arc<Db>) -> Self {
        Self { db }
    }

    /// `owner`'s preferences: the defaults when they never set any.
    pub async fn get(&self, owner: &Actor) -> Result<DmPreferences, DbError> {
        let me = owner.to_string();
        let q = Ql::new("DmPreferences.filter(.owner == ").str(&me).raw(")");
        match self.db.fetch::<PrefsRow>(&q).await?.into_iter().next() {
            Some(row) => row.data.decode(&me),
            None => Ok(DmPreferences::default()),
        }
    }

    /// Replace `owner`'s preferences with `prefs`, at `now` (unix seconds).
    pub async fn put(&self, owner: &Actor, prefs: DmPreferences, now: i64) -> Result<(), DbError> {
        let me = owner.to_string();
        for _ in 0..PUT_ATTEMPTS {
            let update = Ql::new("DmPreferences.filter(.owner == ")
                .str(&me)
                .raw(").update({ allow: ")
                .str(prefs.allow.as_str())
                .raw(", others: ")
                .str(prefs.others.as_str())
                .raw(", updated_at: ")
                .unix_seconds(now)
                .raw(" })");
            if !self
                .db
                .write_one_object(&update)
                .await?
                .into_objects()
                .is_empty()
            {
                return Ok(());
            }
            let create = Ql::new("DmPreferences.create({ owner: ")
                .actor(&me)
                .raw(", allow: ")
                .str(prefs.allow.as_str())
                .raw(", others: ")
                .str(prefs.others.as_str())
                .raw(", updated_at: ")
                .unix_seconds(now)
                .raw(" })");
            match self.db.write_one_object(&create).await {
                Ok(_) => return Ok(()),
                // A concurrent first `PUT` created the row: update it.
                Err(DbError::Conflict(_) | DbError::Contended(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Err(DbError::Contended(format!(
            "dm preferences of {me}: no write after {PUT_ATTEMPTS} attempts"
        )))
    }
}

impl DmSettings {
    /// Give `from`'s preferences, if any, to `to`: a guest claim's
    /// (§4.8.1). [`Rekeyed::Taken`] when `to` has its own already;
    /// [`Rekeyed::Changed`] when `from` has none.
    pub async fn rename(&self, from: &Actor, to: &Actor) -> Result<Rekeyed<()>, DbError> {
        let q = Ql::new("DmPreferences.filter(.owner == ")
            .str(&from.to_string())
            .raw(").update({ owner: ")
            .actor(&to.to_string())
            .raw(" })");
        match self
            .db
            .write_one_object(&q)
            .await
            .map(|r| r.into_objects().is_empty())
        {
            Ok(true) => Ok(Rekeyed::Changed),
            Ok(false) => Ok(Rekeyed::Moved(())),
            Err(DbError::Conflict(_)) => Ok(Rekeyed::Taken),
            Err(e) => Err(e),
        }
    }

    /// Delete `owner`'s preferences, if any. Idempotent.
    pub async fn delete(&self, owner: &Actor) -> Result<(), DbError> {
        let q = Ql::new("DmPreferences.filter(.owner == ")
            .str(&owner.to_string())
            .raw(").delete()");
        self.db.write_one_object(&q).await.map(|_| ())
    }
}

impl DmPreferencesSource for DmSettings {
    fn preferences<'a>(&'a self, owner: &'a Actor) -> RelFuture<'a, DmPreferences> {
        Box::pin(async move { self.get(owner).await.map_err(|e| RelError(e.to_string())) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_bodies_need_both_known_values() {
        let p = put_body(br#"{"allow":"contacts","others":"refuse","x":[1]}"#).unwrap();
        assert_eq!(p.allow, DmAllow::Contacts);
        assert_eq!(p.others, DmOthers::Refuse);
        for bad in [
            &b""[..],
            b"[]",
            b"{}",
            br#"{"allow":"contacts"}"#,
            br#"{"others":"refuse"}"#,
            br#"{"allow":"everyone","others":"refuse"}"#,
            br#"{"allow":"contacts","others":"drop"}"#,
            br#"{"allow":"Contacts","others":"refuse"}"#,
            br#"{"allow":null,"others":"refuse"}"#,
        ] {
            assert!(put_body(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
    }
}
