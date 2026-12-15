//! Re-keying every record that names a guest (§4.8.1): a registry of
//! per-table steps behind one trait (docs/decisions/0032, *Re-keying*).
//!
//! A step moves the rows of one table, or of a few tables one module owns,
//! from the guest to the target. Every step:
//!
//! - is **idempotent**: it finds what is still the guest's and moves it, so
//!   a resumed upgrade runs it again from the start, and a second run finds
//!   nothing;
//! - lets the **target's record win**: where the target already holds the
//!   equivalent row (the same `@unique` key once re-keyed), the guest's is
//!   dropped. A claim's target is new and holds nothing, so a claim only
//!   renames;
//! - writes each row with a filter that still names the guest, so a row
//!   another writer changed meanwhile is read again rather than clobbered.
//!
//! **Adding a table** that stores an actor or a local handle: write one
//! [`RekeyStep`] in the module that owns the table (or here, using
//! [`move_keyed`] when its `@unique` key embeds the actor) and add it to
//! [`registry`]. A unit test below fails for a type in `schema.rhype` that
//! no step covers and that is not listed as left as it is. Every write of
//! the table that stores a guest's actor or handle must declare it with
//! [`Ql::actor`] or [`Ql::names`], so that it is guarded on the guest
//! and cannot commit once the guest's re-keying has begun
//! (`db::guest_guard`; decision 0040). Where the module that owns the table has rules for who writes
//! it (decision 0020's groups), the step goes through that module's own
//! writes.

use futures_util::future::BoxFuture;
use re_ofscp_types::Actor;
use serde::Deserialize;

use super::record::Kind;
use super::{
    steps_accounts, steps_blocks, steps_content, steps_groups, steps_media, steps_personal,
    steps_relations,
};
use crate::AppState;
use crate::db::{Db, DbError, Ql};

/// Rows a step reads per batch of what is still the guest's.
pub const BATCH: u64 = 100;

/// One upgrade's re-keying: the guest, the target and what holds them.
pub struct Rekey<'a> {
    /// The provider.
    pub state: &'a AppState,
    /// Claim or merge.
    pub kind: Kind,
    /// The guest, canonical.
    pub guest: Actor,
    /// The account the guest becomes or is merged into, canonical.
    pub target: Actor,
}

impl Rekey<'_> {
    /// The database.
    pub fn db(&self) -> &Db {
        &self.state.db
    }

    /// Whether this is a merge (the target may already hold records).
    pub fn merging(&self) -> bool {
        self.kind == Kind::Merge
    }

    /// The guest's canonical actor text.
    pub fn from(&self) -> String {
        self.guest.to_string()
    }

    /// The target's canonical actor text.
    pub fn to(&self) -> String {
        self.target.to_string()
    }
}

/// One table's (or one module's tables') share of the re-keying.
pub trait RekeyStep: Send + Sync {
    /// The tables it covers, as named in `schema.rhype`, for logs and for
    /// the coverage test.
    fn tables(&self) -> &'static [&'static str];

    /// Move what is still the guest's to the target (module docs).
    fn run<'a>(&'a self, r: &'a Rekey<'a>) -> BoxFuture<'a, Result<(), DbError>>;
}

/// Every step, in the order they run. Device keys come first, so that the
/// guest's device signs as the target as soon as possible; messages before
/// read markers, whose counts of the reader's own messages depend on who
/// wrote what; blocks before contact pairs, which a moved pair re-checks
/// against; the notification feed before push, which reads it.
pub fn registry() -> &'static [&'static dyn RekeyStep] {
    &[
        &steps_accounts::DeviceKeys,
        &steps_accounts::AccountSettings,
        &steps_groups::Ownership,
        &steps_groups::Memberships,
        &steps_groups::GroupRecords,
        &steps_content::Messages,
        &steps_content::Reactions,
        &steps_personal::ReadMarkers,
        &steps_personal::Follows,
        &steps_personal::GroupPointers,
        &steps_blocks::Blocks,
        &steps_relations::Contacts,
        &steps_relations::DmPrefs,
        &crate::dms::rekey::DmRows,
        &steps_content::Notifications,
        &steps_personal::PushSubscriptions,
        &steps_media::Media,
    ]
}

/// Every table the registry covers.
pub fn covered_tables() -> Vec<&'static str> {
    registry()
        .iter()
        .flat_map(|s| s.tables().iter().copied())
        .collect()
}

/// A table whose `@unique` `key` embeds the actor named by another column.
pub struct Keyed {
    /// The open read of the guest's rows: `"T.filter(.owner == "`.
    pub list: &'static str,
    /// The open filter on one row: `"T.filter(.key == "`.
    pub by_key: &'static str,
    /// The actor column, as `"actor: "` within an update.
    pub set_actor: &'static str,
    /// The actor column's filter, as `" && .owner == "`.
    pub and_actor: &'static str,
    /// The key re-keyed from the guest (`.1`) to the target (`.2`); `None`
    /// for a key not of the expected form, which is dropped.
    pub rekey: fn(&str, &str, &str) -> Option<String>,
}

#[derive(Deserialize)]
struct KeyRow {
    key: String,
}

/// A key `"{actor} {rest}"` re-keyed from `from` to `to`.
pub fn owner_prefix(key: &str, from: &str, to: &str) -> Option<String> {
    let rest = key.strip_prefix(from)?.strip_prefix(' ')?;
    Some(format!("{to} {rest}"))
}

/// A key `"{rest} {actor}"` re-keyed from `from` to `to`.
pub fn actor_suffix(key: &str, from: &str, to: &str) -> Option<String> {
    let rest = key.strip_suffix(from)?.strip_suffix(' ')?;
    Some(format!("{rest} {to}"))
}

/// Move every row of `t` that names `from` to `to`, dropping a row whose
/// re-keyed key the target already holds. Returns the keys moved, as they
/// now are.
pub async fn move_keyed(db: &Db, t: &Keyed, from: &str, to: &str) -> Result<Vec<String>, DbError> {
    let read = Ql::new(t.list)
        .str(from)
        .raw(").limit(")
        .uint(BATCH)
        .raw(")");
    let mut moved = Vec::new();
    loop {
        let rows = db.fetch::<KeyRow>(&read).await?;
        if rows.is_empty() {
            return Ok(moved);
        }
        for row in rows {
            let old = row.data.key;
            let one = || Ql::new(t.by_key).str(&old).raw(t.and_actor).str(from);
            let Some(new) = (t.rekey)(&old, from, to) else {
                db.write_one_object(&one().raw(").delete()")).await?;
                continue;
            };
            let q = one()
                .raw(").update({ key: ")
                .str(&new)
                .raw(", ")
                .raw(t.set_actor)
                .str(to)
                .raw(" })");
            match db.write_one_object(&q).await {
                Ok(_) => moved.push(new),
                // The target's own record wins.
                Err(DbError::Conflict(_)) => {
                    db.write_one_object(&one().raw(").delete()")).await?;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_rekeyed_only_in_their_actor_part() {
        let (a, b) = ("guest_1@p.example", "ada@p.example");
        assert_eq!(
            owner_prefix("guest_1@p.example chn_1", a, b).as_deref(),
            Some("ada@p.example chn_1")
        );
        assert_eq!(owner_prefix("guest_10@p.example chn_1", a, b), None);
        assert_eq!(
            actor_suffix("grp_1 guest_1@p.example", a, b).as_deref(),
            Some("grp_1 ada@p.example")
        );
        assert_eq!(actor_suffix("grp_1 xguest_1@p.example", a, b), None);
    }

    /// Types that name no actor or local handle, or that name one as
    /// history or under another identity, and are left as they are
    /// (docs/decisions/0032, *What is not re-keyed*). `User` is the
    /// upgrade's own (`run.rs`); `GuestUpgrade` is its record,
    /// `UpgradedGuest` what it leaves (`tombstone.rs`), and `RekeyLease`
    /// names the guest being re-keyed (`lease.rs`).
    const LEFT_AS_THEY_ARE: &[&str] = &[
        "User",
        "GuestUpgrade",
        "UpgradedGuest",
        "RekeyLease",
        "RegistrationInvite",
        "InviteRedemption",
        "AccountSettlement",
        "ReplayNonce",
        "ReplayClock",
        "Admin",
        "AdminClaim",
        "AdminSession",
        "AdminAudit",
        "Channel",
        "GroupClaim",
        "FederationSetting",
        "FederationRule",
        // The provider's icon; `set_by` names an admin, not an actor.
        "ProviderIcon",
        // A peer provider; `added_by` names an admin, not an actor.
        "KnownProvider",
        // Names no actor; a direct conversation's moves with its log
        // (`dms::relog`).
        "TimelineEvent",
        // An upload's servable object; its upload names the uploader.
        "MediaObject",
        // A two-step upload's secret; its upload names the uploader.
        "UploadSlot",
        // Never issued for a guest, which has no password (decision 0033).
        "PasswordReset",
        // The calls forwarding unit's monthly egress meter; names no one
        // (decision 0028, *Egress*).
        "SfuEgressMonth",
    ];

    #[test]
    fn every_schema_type_is_re_keyed_or_left_on_purpose() {
        let schema = include_str!("../../../../schema.rhype");
        let covered = covered_tables();
        for line in schema.lines() {
            let Some(name) = line
                .strip_prefix("type ")
                .and_then(|rest| rest.split_whitespace().next())
            else {
                continue;
            };
            assert!(
                covered.contains(&name) != LEFT_AS_THEY_ARE.contains(&name),
                "schema type {name}: add a RekeyStep for it to `registry()`, \
                 or list it in LEFT_AS_THEY_ARE with the reason in decision 0032"
            );
        }
    }

    #[test]
    fn every_step_names_its_tables_once() {
        let tables = covered_tables();
        let mut sorted = tables.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), tables.len(), "{tables:?}");
    }
}
