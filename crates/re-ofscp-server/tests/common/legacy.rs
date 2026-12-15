//! State the release before the versioned-row protocol (v25/v26) can have
//! left in the database, written straight to it: rows marked with its own
//! transfer ids (`xfr_…`) and groups whose transfer it committed but never
//! finished (docs/decisions/0020, "Rows the old release left"). Nothing is
//! announced, and no statement of this release is involved.

use re_ofscp_server::db::Ql;
use re_ofscp_server::groups::model::StoredGroup;
use re_ofscp_types::Actor;

use super::groups::Env;

/// `q` followed by `value` as a string literal, or `null` for `None`.
fn str_or_null(q: Ql, value: Option<&str>) -> Ql {
    match value {
        Some(v) => q.str(v),
        None => q.raw("null"),
    }
}

/// The filter of `actor`'s row of `group`.
fn row(group: &str, actor: &Actor) -> Ql {
    Ql::new("Membership.filter(.key == ").str(&format!("{group} {actor}"))
}

/// Set `actor`'s active row of `group` to carry `transfer_id`, as the old
/// release marked a row a transfer prepared. The row's `joinedAt` (unix
/// seconds), as the old release's commit took it.
pub async fn mark(env: &Env, group: &str, actor: &Actor, transfer_id: &str) -> i64 {
    let q = row(group, actor)
        .raw(" && .status == \"active\").update({ transfer_id: ")
        .str(transfer_id)
        .raw(" })");
    let written = env.state.db.write_one_object(&q).await.unwrap();
    assert!(!written.into_objects().is_empty(), "no active row to mark");
    let store = &env.state.groups.store;
    let marked = store
        .member_row(group, actor)
        .await
        .unwrap()
        .expect("a row");
    re_ofscp_server::timefmt::unix(&marked.joined_at).unwrap()
}

/// Set the nickname on `actor`'s row of `group`, keeping its version, as
/// the old release's nickname edit did.
pub async fn set_nickname(env: &Env, group: &str, actor: &Actor, name: Option<&str>) {
    let q = str_or_null(
        row(group, actor).raw(").update({ display_name_override: "),
        name,
    );
    env.state.db.write_one_object(&q.raw(" })")).await.unwrap();
}

/// End `actor`'s active row of `group` as the old release's removal did
/// (`leaving`, guarded on its status alone, never on a version): so it
/// could end the row of one its own transfer was handing the group to,
/// leaving an owner with a dead row.
pub async fn retire(env: &Env, group: &str, actor: &Actor, now: i64) {
    let q = row(group, actor)
        .raw(" && .status == \"active\").update({ status: \"leaving\", updated_at: ")
        .unix_seconds(now)
        .raw(" })");
    let written = env.state.db.write_one_object(&q).await.unwrap();
    assert!(
        !written.into_objects().is_empty(),
        "no active row to retire"
    );
}

/// Delete `actor`'s row of `group` bearing `transfer_id`, as the old
/// release did on finishing that transfer to them: its new owner then has
/// no row at all.
pub async fn remove_transferred(env: &Env, group: &str, actor: &Actor, transfer_id: &str) {
    let q = row(group, actor)
        .raw(" && .transfer_id == ")
        .str(transfer_id)
        .raw(").delete()");
    env.state.db.write_one_object(&q).await.unwrap();
}

/// Set the nickname of `group`'s owner (as read) as the old release did:
/// its next revision, guarded on the revision and the owner, leaving any
/// unfinished transfer it records in place. The group as written.
pub async fn set_owner_nickname(env: &Env, group: &StoredGroup, name: Option<&str>) -> StoredGroup {
    let q = Ql::new("Group.filter(.group_id == ")
        .str(&group.id)
        .raw(" && .status == \"active\" && .revision == ")
        .int(group.revision)
        .raw(" && .owner == ")
        .str(&group.owner.to_string())
        .raw(").update({ revision: ")
        .int(group.revision.saturating_add(1))
        .raw(", owner_display_name: ");
    let q = str_or_null(q, name).raw(" })");
    let written = env.state.db.write_one_object(&q).await.unwrap();
    assert!(!written.into_objects().is_empty(), "the group moved on");
    let store = &env.state.groups.store;
    store.group(&group.id).await.unwrap().expect("the group")
}

/// Commit, as the old release did, a transfer `transfer_id` of `group` (as
/// read) to `to`, whose membership joined at `joined_at` (unix seconds):
/// the group names its new owner and records the unfinished transfer. The
/// group as written; `None` if it changed since it was read.
pub async fn commit(
    env: &Env,
    group: &StoredGroup,
    to: &Actor,
    joined_at: i64,
    transfer_id: &str,
    now: i64,
) -> Option<StoredGroup> {
    // An update of the one group the `@unique` id selects, as every write
    // storing a guest is (docs/decisions/0040).
    let filter = Ql::new(".group_id == ")
        .str(&group.id)
        .raw(" && .status == \"active\" && .revision == ")
        .int(group.revision)
        .raw(" && .owner == ")
        .str(&group.owner.to_string());
    let set = Ql::new("owner: ")
        .str(&to.to_string())
        .raw(", transfer_from: ")
        .actor(&group.owner.to_string())
        .raw(", transfer_id: ")
        .str(transfer_id)
        .raw(", owner_joined_at: ")
        .unix_seconds(joined_at)
        .raw(", revision: ")
        .int(group.revision.saturating_add(1))
        .raw(", owner_since: ")
        .unix_seconds(now)
        .raw(", updated_at: ")
        .unix_seconds(now)
        .raw(", owner_display_name: null");
    let q = Ql::update_one("Group", filter, set);
    let wrote = match env.state.db.write_one_object(&q).await {
        Ok(written) => !written.into_objects().is_empty(),
        Err(e) if re_ofscp_server::db::had_no_effect(&e) => false,
        Err(e) => panic!("the old release's commit failed: {e}"),
    };
    if !wrote {
        return None;
    }
    env.state.groups.store.group(&group.id).await.unwrap()
}
