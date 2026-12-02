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
    let q = Ql::new("Group.filter(.group_id == ")
        .str(&group.id)
        .raw(" && .status == \"active\" && .revision == ")
        .int(group.revision)
        .raw(" && .owner == ")
        .str(&group.owner.to_string())
        .raw(").update({ owner: ")
        .str(&to.to_string())
        .raw(", transfer_from: ")
        .str(&group.owner.to_string())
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
        .raw(", owner_display_name: null })");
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
