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

fn parse_list(list: &str) -> Result<Vec<String>, DbError> {
    serde_json::from_str(list).map_err(|_| DbError::Decode("privacy actor list".to_owned()))
}

/// `actors` with `from` replaced by `to`, naming `to` once.
fn replace_in(actors: &mut Vec<String>, from: &str, to: &str) {
    let had_target = actors.iter().any(|a| a == to);
    actors.retain(|a| a != from || !had_target);
    for a in actors.iter_mut() {
        if a == from {
            *a = to.to_owned();
        }
    }
}

/// An allow and a deny list (as stored JSON) with `from` replaced by `to`
/// in each. Where that leaves `to` in both (the owner allowed one of the
/// two and denied the other), the deny wins and `to` leaves the allow list
/// (docs/decisions/0032).
fn replaced(
    allow: &str,
    deny: &str,
    from: &str,
    to: &str,
) -> Result<(Vec<String>, Vec<String>), DbError> {
    let (mut allow, mut deny) = (parse_list(allow)?, parse_list(deny)?);
    replace_in(&mut allow, from, to);
    replace_in(&mut deny, from, to);
    if deny.iter().any(|a| a == to) {
        allow.retain(|a| a != to);
    }
    Ok((allow, deny))
}

fn json(list: &[String]) -> Result<String, DbError> {
    serde_json::to_string(list).map_err(|e| DbError::Decode(e.to_string()))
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
            let (allow, deny) = replaced(&row.allow_list, &row.deny_list, &from, &to)?;
            // Compare-and-set on both lists as read: a concurrent change is
            // read again on the next pass. The lists may name other guests,
            // which the write declares as every write of them does, so it
            // is an update of the one row the `@unique` handle selects
            // (`Ql::update_one`): a guest among them being re-keyed at the
            // same moment refuses it (docs/decisions/0040, *Why two
            // statuses*).
            let filter = Ql::new(".handle == ")
                .str(&row.handle)
                .raw(" && .allow_list == ")
                .str(&row.allow_list)
                .raw(" && .deny_list == ")
                .str(&row.deny_list);
            let set = allow
                .iter()
                .chain(&deny)
                .fold(Ql::new("allow_list: "), |q, a| q.names(a))
                .str(&json(&allow)?)
                .raw(", deny_list: ")
                .str(&json(&deny)?);
            let q = Ql::update_one("PrivacySettings", filter, set);
            r.db().write_one_object(&q).await?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{json, replaced as replace_lists};
    use crate::db::DbError;

    /// [`replace_lists`], as the stored JSON.
    fn replaced(
        allow: &str,
        deny: &str,
        from: &str,
        to: &str,
    ) -> Result<(String, String), DbError> {
        let (allow, deny) = replace_lists(allow, deny, from, to)?;
        Ok((json(&allow)?, json(&deny)?))
    }

    #[test]
    fn a_list_names_the_target_once() {
        let (g, t) = ("guest_1@p.example", "ada@p.example");
        let one = |list: &str| replaced(list, "[]", g, t).unwrap().0;
        assert_eq!(
            one(r#"["guest_1@p.example","bo@q.example"]"#),
            r#"["ada@p.example","bo@q.example"]"#
        );
        assert_eq!(
            one(r#"["ada@p.example","guest_1@p.example"]"#),
            r#"["ada@p.example"]"#
        );
        assert_eq!(one("[]"), "[]");
    }

    #[test]
    fn a_deny_of_either_wins_over_an_allow_of_the_other() {
        let (g, t) = ("guest_1@p.example", "ada@p.example");
        // Allowed the guest, denied the target.
        assert_eq!(
            replaced(r#"["guest_1@p.example"]"#, r#"["ada@p.example"]"#, g, t).unwrap(),
            ("[]".to_owned(), r#"["ada@p.example"]"#.to_owned())
        );
        // Denied the guest, allowed the target.
        assert_eq!(
            replaced(
                r#"["ada@p.example","bo@q.example"]"#,
                r#"["guest_1@p.example"]"#,
                g,
                t
            )
            .unwrap(),
            (
                r#"["bo@q.example"]"#.to_owned(),
                r#"["ada@p.example"]"#.to_owned()
            )
        );
    }
}
