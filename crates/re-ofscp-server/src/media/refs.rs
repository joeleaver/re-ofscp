//! References to uploads (§5.8 *Revocation*; docs/decisions/0029): one
//! `UploadUse` row per (upload, holder), claimed before the holder is
//! written, and the release hints that send the sweeper to recheck them.
//!
//! **Why it is race-free.** A writer first creates (or refreshes) its use
//! row, then bumps `Upload.claims` guarded on the upload being live. The
//! sweeper reads `claims` *before* it lists the uses, and removes an upload
//! only by a write guarded on that value. So either the writer's bump lands
//! first, and the sweep's guard fails (or the sweep sees the use row,
//! which the writer made before its bump), or the sweep lands first, and
//! the bump finds the upload no longer live and the writer refuses its
//! write as naming an unknown upload. A use row younger than
//! [`STALE_SECS`] always counts as held, so a writer between its claim and
//! its write is never mistaken for a dropped use; the writer checks
//! [`Claim::fresh`] just before writing, so it never writes after its claim
//! could have gone stale.

use serde::Deserialize;

use super::Media;
use super::rows::{self, MediaRows, UploadRow};
use crate::db::{DbError, Ql, key_range};

/// How old a use row must be before the sweeper may find it dropped: a
/// writer that claimed it may not have written its holder yet.
pub const STALE_SECS: i64 = 10 * 60;

/// How long after its claim a writer may still write the holder: well
/// inside [`STALE_SECS`], so no sweep can have dropped the use meanwhile.
pub const CLAIM_WRITE_SECS: i64 = 2 * 60;
const _: () = assert!(CLAIM_WRITE_SECS < STALE_SECS);

/// Tries at a compare-and-set on an `Upload` row others write meanwhile.
const CLAIM_ATTEMPTS: usize = 16;

/// Use rows read per query.
pub(super) const USE_PAGE: usize = 200;

/// What holds an upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holder<'a> {
    /// The current version of message `id`, in channel log `scope`.
    Message { id: &'a str, scope: &'a str },
    /// Reaction `id`, in channel log `scope`.
    Reaction { id: &'a str, scope: &'a str },
    /// The avatar of the local user `handle`.
    Avatar { handle: &'a str },
    /// The avatar of group `group_id`, hosted here (§5.5).
    GroupAvatar { group_id: &'a str },
    /// The provider's own discovery `icon` (§3.1; `ProviderIcon`).
    ProviderIcon,
}

impl Holder<'_> {
    /// `UploadUse.holder`.
    pub fn key(&self) -> String {
        match self {
            Holder::Message { id, .. } => format!("m {id}"),
            Holder::Reaction { id, .. } => format!("r {id}"),
            Holder::Avatar { handle } => format!("a {handle}"),
            Holder::GroupAvatar { group_id } => format!("g {group_id}"),
            Holder::ProviderIcon => "p icon".to_owned(),
        }
    }

    /// `UploadUse.scope`.
    pub fn scope(&self) -> &str {
        match self {
            Holder::Message { scope, .. } | Holder::Reaction { scope, .. } => scope,
            Holder::Avatar { .. } | Holder::GroupAvatar { .. } | Holder::ProviderIcon => "",
        }
    }

    /// The local user a use row by this holder names (an avatar's), which
    /// the write declares for a guest's upgrade (decision 0032).
    pub fn names(&self) -> Option<&str> {
        match self {
            Holder::Avatar { handle } => Some(handle),
            Holder::Message { .. }
            | Holder::Reaction { .. }
            | Holder::GroupAvatar { .. }
            | Holder::ProviderIcon => None,
        }
    }
}

/// A claim made: when, if anything was claimed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Claim {
    at: Option<i64>,
}

impl Claim {
    /// Nothing claimed: always fresh.
    pub fn none() -> Self {
        Self { at: None }
    }

    /// A claim made at `at` (unix seconds).
    pub fn at(at: i64) -> Self {
        Self { at: Some(at) }
    }

    /// Whether a holder may still be written at `now` on the strength of
    /// this claim ([`CLAIM_WRITE_SECS`]).
    pub fn fresh(&self, now: i64) -> bool {
        self.at
            .is_none_or(|at| now.saturating_sub(at) <= CLAIM_WRITE_SECS)
    }
}

/// An `UploadUse` row.
#[derive(Debug, Clone, Deserialize)]
pub struct UseRow {
    pub key: String,
    pub upload_id: String,
    pub holder: String,
    pub claimed_at: i64,
}

fn use_key(upload_id: &str, holder: &str) -> String {
    format!("{upload_id} {holder}")
}

impl Media {
    /// Now, in unix seconds.
    pub(super) fn now(&self) -> i64 {
        self.clock.now().unix_timestamp()
    }

    /// Claim each of `ids` for `holder` (see the module docs). `None` when
    /// one of them is no longer live: the holder must not be written.
    pub async fn claim(
        &self,
        ids: &[String],
        holder: Holder<'_>,
    ) -> Result<Option<Claim>, DbError> {
        if ids.is_empty() {
            return Ok(Some(Claim::none()));
        }
        self.ready().await?;
        let now = self.now();
        let key = holder.key();
        for id in ids {
            self.rows.upsert_use(id, holder, now).await?;
            if !self.bump_live(id).await? {
                self.drop_dead_use(id, &key).await?;
                return Ok(None);
            }
        }
        Ok(Some(Claim::at(now)))
    }

    /// Bump `claims` of upload `upload_id` guarded on it being live.
    /// Whether it was live.
    async fn bump_live(&self, upload_id: &str) -> Result<bool, DbError> {
        for _ in 0..CLAIM_ATTEMPTS {
            let Some(row) = self.rows.upload_row(upload_id).await? else {
                return Ok(false);
            };
            if row.state != rows::LIVE {
                return Ok(false);
            }
            if self
                .rows
                .swap_claims(upload_id, row.claims, Some(rows::LIVE), None)
                .await?
            {
                return Ok(true);
            }
        }
        Err(DbError::Contended(format!("upload {upload_id}: claims")))
    }

    /// Delete the use row a failed claim made, once its upload is gone or
    /// being removed: nothing can hold such an upload, so the row is
    /// garbage, and removal may already have deleted the upload's others.
    async fn drop_dead_use(&self, upload_id: &str, holder: &str) -> Result<(), DbError> {
        let dead = match self.rows.upload_row(upload_id).await? {
            None => true,
            Some(row) => row.state == rows::REMOVING,
        };
        if dead {
            let q = Ql::new("UploadUse.filter(.key == ")
                .str(&use_key(upload_id, holder))
                .raw(").delete()");
            self.rows.db().write_one_object(&q).await?;
        }
        Ok(())
    }

    /// Send the sweeper to recheck every upload `holder` has a use row for
    /// but those in `keep`, at `at` (see `Uploads::release_holder`).
    pub async fn release_holder(
        &self,
        holder: Holder<'_>,
        keep: &[String],
        at: i64,
    ) -> Result<(), DbError> {
        self.ready().await?;
        self.rows.release_holder(holder, keep, at).await
    }

    /// [`Media::release_holder`] for every holder in channel log `scope`.
    pub async fn release_scope(&self, scope: &str, at: i64) -> Result<(), DbError> {
        if scope.is_empty() {
            return Ok(());
        }
        self.ready().await?;
        let mut ids: Vec<String> = self
            .rows
            .uses_where("UploadUse.filter(.scope == ", scope)
            .await?
            .into_iter()
            .map(|u| u.upload_id)
            .collect();
        ids.sort_unstable();
        ids.dedup();
        for id in ids {
            self.rows.release(&id, at).await?;
        }
        Ok(())
    }

    /// Every use row of upload `row`.
    pub(super) async fn uses_of(&self, row: &UploadRow) -> Result<Vec<UseRow>, DbError> {
        self.rows.uses_of(&row.upload_id).await
    }
}

/// The use rows themselves: what needs only the database.
impl MediaRows {
    /// Move the uses held by the avatar of guest `from` to `to`'s: a
    /// guest's upgrade (§4.8.1; docs/decisions/0032). Each is made afresh
    /// under `to`, then the old row goes, then its upload is sent to be
    /// rechecked: a claimed account takes the guest's avatar, so it holds
    /// the upload (and its reservation does until then, `holders.rs`); a
    /// merged guest's avatar is dropped, so the upload is removed. A use
    /// of an upload already gone is only deleted. Idempotent.
    pub async fn move_avatar_uses(&self, from: &str, to: &str, now: i64) -> Result<(), DbError> {
        let old = Holder::Avatar { handle: from }.key();
        let to = Holder::Avatar { handle: to };
        for u in self
            .uses_where("UploadUse.filter(.holder == ", &old)
            .await?
        {
            let live = self
                .upload_row(&u.upload_id)
                .await?
                .is_some_and(|row| row.state != rows::REMOVING);
            if live {
                self.upsert_use(&u.upload_id, to, now).await?;
            }
            let q = Ql::new("UploadUse.filter(.key == ")
                .str(&u.key)
                .raw(").delete()");
            self.db().write_one_object(&q).await?;
            self.release(&u.upload_id, now).await?;
        }
        Ok(())
    }

    /// Create the use row of `upload_id` by `holder`, or refresh its
    /// `claimed_at` if it exists.
    pub(super) async fn upsert_use(
        &self,
        upload_id: &str,
        holder: Holder<'_>,
        now: i64,
    ) -> Result<(), DbError> {
        let key = use_key(upload_id, &holder.key());
        let create = Ql::new("UploadUse.create({ key: ")
            .str(&key)
            .raw(", upload_id: ")
            .str(upload_id)
            .raw(", holder: ")
            .str(&holder.key())
            .raw(", scope: ")
            .str(holder.scope())
            .raw(", claimed_at: ")
            .int(now)
            .raw(" })");
        let create = match holder.names() {
            Some(handle) => create.names(handle),
            None => create,
        };
        match self.db().write_one_object(&create).await {
            Ok(_) => Ok(()),
            Err(DbError::Conflict(_)) => {
                let refresh = Ql::new("UploadUse.filter(.key == ")
                    .str(&key)
                    .raw(").update({ claimed_at: ")
                    .int(now)
                    .raw(" })");
                let written = self.db().write_one_object(&refresh).await?;
                if !written.into_objects().is_empty() {
                    return Ok(());
                }
                // Deleted by the sweeper between the two writes (it was
                // stale): make it afresh, unless another claim just did.
                match self.db().write_one_object(&create).await {
                    Ok(_) | Err(DbError::Conflict(_)) => Ok(()),
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        }
    }

    /// Bring upload `upload_id`'s `sweep_at` forward to `at` (no later than
    /// it already is), bumping `claims` so that a sweep that read the old
    /// value cannot overwrite it. Only a live local upload is swept on
    /// release; the sweeper visits the others by their own `sweep_at`.
    pub(super) async fn release(&self, upload_id: &str, at: i64) -> Result<(), DbError> {
        for _ in 0..CLAIM_ATTEMPTS {
            let Some(row) = self.upload_row(upload_id).await? else {
                return Ok(());
            };
            if row.state != rows::LIVE || !row.local {
                return Ok(());
            }
            let next = match row.sweep_at {
                0 => at,
                current => current.min(at),
            };
            if self
                .swap_claims(upload_id, row.claims, Some(rows::LIVE), Some(next))
                .await?
            {
                return Ok(());
            }
        }
        Err(DbError::Contended(format!("upload {upload_id}: release")))
    }

    /// Every use row whose field (named by `head`, which ends in
    /// `== `) is `value`, read by ranges of `key`.
    pub(super) async fn uses_where(
        &self,
        head: &'static str,
        value: &str,
    ) -> Result<Vec<UseRow>, DbError> {
        let db = self.db();
        key_range::read_all(
            USE_PAGE,
            |u: &UseRow| u.key.as_str(),
            |after, through, limit| async move {
                let q = Ql::new(head).str(value).raw(" && .key > ").str(&after);
                let q = match through {
                    Some(t) => q.raw(" && .key <= ").str(&t),
                    None => q,
                };
                let q = q.raw(").limit(").uint(limit).raw(")");
                Ok(db
                    .fetch::<UseRow>(&q)
                    .await?
                    .into_iter()
                    .map(|r| r.data)
                    .collect())
            },
        )
        .await
    }

    /// Every use row of upload `upload_id`, as the sweeper lists them.
    pub async fn uses_of(&self, upload_id: &str) -> Result<Vec<UseRow>, DbError> {
        self.uses_where("UploadUse.filter(.upload_id == ", upload_id)
            .await
    }

    /// Delete use row `u`, guarded on its `claimed_at` being what the
    /// sweeper read: a claim since then refreshed it, and it stays. The
    /// sweeper's step, public so tests can interleave a claim with it.
    pub async fn drop_use(&self, u: &UseRow) -> Result<(), DbError> {
        let q = Ql::new("UploadUse.filter(.key == ")
            .str(&u.key)
            .raw(" && .claimed_at == ")
            .int(u.claimed_at)
            .raw(").delete()");
        self.db().write_one_object(&q).await.map(|_| ())
    }

    /// Send the sweeper to recheck every upload `holder` has a use row for
    /// but those in `keep`, at `at` (see `Uploads::release_holder`).
    pub(super) async fn release_holder(
        &self,
        holder: Holder<'_>,
        keep: &[String],
        at: i64,
    ) -> Result<(), DbError> {
        let key = holder.key();
        let uses = self
            .uses_where("UploadUse.filter(.holder == ", &key)
            .await?;
        for u in uses.iter().filter(|u| !keep.contains(&u.upload_id)) {
            self.release(&u.upload_id, at).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holders_key_and_scope_their_uses() {
        let m = Holder::Message {
            id: "msg_1",
            scope: "chn_1",
        };
        assert_eq!((m.key().as_str(), m.scope()), ("m msg_1", "chn_1"));
        let r = Holder::Reaction {
            id: "rct_1",
            scope: "chn_1",
        };
        assert_eq!((r.key().as_str(), r.scope()), ("r rct_1", "chn_1"));
        let a = Holder::Avatar { handle: "alice" };
        assert_eq!((a.key().as_str(), a.scope()), ("a alice", ""));
        let g = Holder::GroupAvatar { group_id: "grp_1" };
        assert_eq!(
            (g.key().as_str(), g.scope(), g.names()),
            ("g grp_1", "", None)
        );
        let p = Holder::ProviderIcon;
        assert_eq!(
            (p.key().as_str(), p.scope(), p.names()),
            ("p icon", "", None)
        );
        assert_eq!(use_key("att_1", "m msg_1"), "att_1 m msg_1");
    }

    #[test]
    fn a_claim_is_fresh_only_briefly() {
        assert!(Claim::none().fresh(i64::MAX));
        let c = Claim::at(1_000);
        assert!(c.fresh(1_000));
        assert!(c.fresh(1_000 + CLAIM_WRITE_SECS));
        assert!(!c.fresh(1_000 + CLAIM_WRITE_SECS + 1));
    }
}
