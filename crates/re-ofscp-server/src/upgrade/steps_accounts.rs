//! Re-keying the account's own rows (§4.8.1): device keys, privacy
//! settings and presence, and the allow and deny lists of other users that
//! name the guest.

use futures_util::future::BoxFuture;
use serde::Deserialize;

use super::rekey::{BATCH, Rekey, RekeyStep};
use crate::db::{DbError, Ql};

/// `DeviceKey`: the guest's keys are re-bound to the target and keep their
/// ids, so the device signs as the target with the same `keyId`.
pub struct DeviceKeys;

impl RekeyStep for DeviceKeys {
    fn tables(&self) -> &'static [&'static str] {
        &["DeviceKey"]
    }

    fn run<'a>(&'a self, r: &'a Rekey<'a>) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            let accounts = &r.state.accounts;
            let (from, to) = (r.guest.handle(), r.target.handle());
            accounts.store.rebind_keys(from, to).await.map_err(store)?;
            accounts.keys.invalidate(from);
            accounts.keys.invalidate(to);
            Ok(())
        })
    }
}

/// `PrivacySettings` and `Presence`, keyed by the local handle. A claim
/// renames the guest's; a merge drops them, since the target's own
/// settings are not changed (§4.8.1). Other users' allow and deny lists
/// that name the guest name the target instead.
pub struct AccountSettings;

impl RekeyStep for AccountSettings {
    fn tables(&self) -> &'static [&'static str] {
        &["PrivacySettings", "Presence"]
    }

    fn run<'a>(&'a self, r: &'a Rekey<'a>) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            own_row(r, "PrivacySettings.filter(.handle == ").await?;
            own_row(r, "Presence.filter(.handle == ").await?;
            lists(r).await
        })
    }
}

fn store(e: crate::accounts::StoreError) -> DbError {
    match e {
        crate::accounts::StoreError::Db(e) => e,
        other => DbError::Query(other.to_string()),
    }
}

/// The guest's own row of a table keyed by `handle`.
async fn own_row(r: &Rekey<'_>, head: &'static str) -> Result<(), DbError> {
    let one = || Ql::new(head).str(r.guest.handle());
    if r.merging() {
        return r.db().execute(&one().raw(").delete()")).await;
    }
    let q = one()
        .raw(").update({ handle: ")
        .str(r.target.handle())
        .raw(" })");
    match r.db().write_one_object(&q).await {
        Ok(_) => Ok(()),
        // A claim's target is new; a row of its own can only be one written
        // for it by an earlier run. Keep that one.
        Err(DbError::Conflict(_)) => r.db().execute(&one().raw(").delete()")).await,
        Err(e) => Err(e),
    }
}

#[derive(Deserialize)]
struct ListsRow {
    handle: String,
    allow_list: String,
    deny_list: String,
}

/// `list` with `from` replaced by `to` (once), as stored JSON.
fn replaced(list: &str, from: &str, to: &str) -> Result<String, DbError> {
    let mut actors: Vec<String> =
        serde_json::from_str(list).map_err(|_| DbError::Decode("privacy actor list".to_owned()))?;
    let had_target = actors.iter().any(|a| a == to);
    actors.retain(|a| a != from || !had_target);
    for a in &mut actors {
        if a == from {
            *a = to.to_owned();
        }
    }
    serde_json::to_string(&actors).map_err(|e| DbError::Decode(e.to_string()))
}

/// Every other user's allow and deny list naming the guest.
async fn lists(r: &Rekey<'_>) -> Result<(), DbError> {
    let (from, to) = (r.from(), r.to());
    let quoted = serde_json::to_string(&from).map_err(|e| DbError::Decode(e.to_string()))?;
    let read = Ql::new("PrivacySettings.filter(.allow_list.contains(")
        .str(&quoted)
        .raw(") || .deny_list.contains(")
        .str(&quoted)
        .raw(")).limit(")
        .uint(BATCH)
        .raw(")");
    loop {
        let rows = r.db().fetch::<ListsRow>(&read).await?;
        if rows.is_empty() {
            return Ok(());
        }
        for row in rows {
            let row = row.data;
            // Compare-and-set on both lists as read: a concurrent change is
            // read again on the next pass.
            let q = Ql::new("PrivacySettings.filter(.handle == ")
                .str(&row.handle)
                .raw(" && .allow_list == ")
                .str(&row.allow_list)
                .raw(" && .deny_list == ")
                .str(&row.deny_list)
                .raw(").update({ allow_list: ")
                .str(&replaced(&row.allow_list, &from, &to)?)
                .raw(", deny_list: ")
                .str(&replaced(&row.deny_list, &from, &to)?)
                .raw(" })");
            r.db().write_one_object(&q).await?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::replaced;

    #[test]
    fn a_list_names_the_target_once() {
        let (g, t) = ("guest_1@p.example", "ada@p.example");
        assert_eq!(
            replaced(r#"["guest_1@p.example","bo@q.example"]"#, g, t).unwrap(),
            r#"["ada@p.example","bo@q.example"]"#
        );
        assert_eq!(
            replaced(r#"["ada@p.example","guest_1@p.example"]"#, g, t).unwrap(),
            r#"["ada@p.example"]"#
        );
        assert_eq!(replaced("[]", g, t).unwrap(), "[]");
    }
}
