//! The account rows of a guest upgrade (§4.8.1; docs/decisions/0032): the
//! claimed handle's reservation, the guest's freeze, its device keys
//! re-bound, and the account that is left at the end.
//!
//! A claim reserves its new handle as a `User` row with `pending: true`
//! and `claim_of` naming the guest. Like a registration's pending row
//! ([`super::pending`]) it is not an account: every account read skips it.
//! It has no settlement key, so [`AccountStore::resolve_taken`] treats it
//! as taken and never discards it: only the upgrade that made it releases
//! it (refused) or turns it into the account (finished).
//!
//! Every write here is idempotent, so an upgrade resumed after a crash
//! runs them again.

use serde::Deserialize;

use super::pending::Resolution;
use super::store::{AccountStore, CREATE_PASSES, StoreError, status};
use crate::db::{DbError, Ql};
use crate::timefmt;

/// What freezing a guest found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freeze {
    /// The guest is frozen ([`status::UPGRADING`]), by this call or before,
    /// or already re-keying ([`status::REKEYING`]).
    Frozen,
    /// The guest was disabled (revoked): it can no longer be upgraded.
    Disabled,
    /// No guest account has this handle (an upgrade that finished, or none).
    Gone,
}

#[derive(Deserialize)]
struct HolderRow {
    #[serde(default)]
    pending: Option<bool>,
    #[serde(default)]
    claim_of: Option<String>,
}

#[derive(Deserialize)]
struct StatusRow {
    status: String,
}

/// The profile of a guest being claimed: what the claimed account keeps.
#[derive(Deserialize)]
struct GuestRow {
    display_name: String,
    status: String,
    created_at: String,
    #[serde(default)]
    avatar: Option<String>,
    #[serde(default)]
    bio: Option<String>,
    #[serde(default)]
    profile_metadata: Option<String>,
    #[serde(default)]
    profile_updated_at: Option<String>,
}

fn str_or_null(q: Ql, value: Option<&str>) -> Ql {
    match value {
        Some(v) => q.str(v),
        None => q.raw("null"),
    }
}

fn time_or_null(q: Ql, value: Option<&str>) -> Ql {
    match value.and_then(timefmt::unix) {
        Some(t) => q.unix_seconds(t),
        None => q.raw("null"),
    }
}

impl AccountStore {
    /// Reserve `handle` for the claim of the guest `guest`, with the claimed
    /// account's password hash and display name. `HandleTaken` if an
    /// account, a live registration or another claim holds it; a stale or
    /// discarded registration is discarded first. This guest's own
    /// reservation (an earlier attempt of the same claim) is kept.
    pub async fn reserve_claim(
        &self,
        handle: &str,
        display_name: &str,
        password_hash: &str,
        guest: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        let q = Ql::new("User.create({ handle: ")
            .str(handle)
            .raw(", display_name: ")
            .str(display_name)
            .raw(", password_hash: ")
            .str(password_hash)
            .raw(", status: ")
            .str(status::ACTIVE)
            .raw(", created_at: ")
            .unix_seconds(now)
            .raw(", pending: true, claim_of: ")
            .str(guest)
            .raw(" })");
        for _ in 0..CREATE_PASSES {
            match self.db.execute(&q).await {
                Ok(()) => return Ok(()),
                Err(DbError::Conflict(_)) => {
                    if self.reserved_for(handle, guest).await? {
                        return Ok(());
                    }
                    match self.resolve_taken(handle, None, now).await? {
                        Resolution::Free => {}
                        Resolution::Taken | Resolution::Joinable(..) => {
                            return Err(StoreError::HandleTaken);
                        }
                    }
                }
                Err(DbError::Contended(_)) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err(DbError::Contended("claim reservation stayed contended".to_owned()).into())
    }

    /// Whether `handle` is held by the guest `guest`'s claim reservation.
    async fn reserved_for(&self, handle: &str, guest: &str) -> Result<bool, DbError> {
        let q = Ql::new("User.filter(.handle == ").str(handle).raw(")");
        Ok(self
            .db
            .fetch::<HolderRow>(&q)
            .await?
            .into_iter()
            .next()
            .is_some_and(|r| {
                r.data.pending == Some(true) && r.data.claim_of.as_deref() == Some(guest)
            }))
    }

    /// Release `handle` if the guest `guest`'s claim reserved it and it is
    /// still a reservation (a claim refused before re-keying began).
    pub async fn release_claim(&self, handle: &str, guest: &str) -> Result<(), StoreError> {
        let q = Ql::new("User.filter(.handle == ")
            .str(handle)
            .raw(" && .pending == true && .claim_of == ")
            .str(guest)
            .raw(").delete()");
        Ok(self.db.execute(&q).await?)
    }

    /// Freeze the guest `guest` for its upgrade: it can no longer log in
    /// or sign (the caller drops it from the key cache).
    pub async fn freeze_guest(&self, guest: &str) -> Result<Freeze, StoreError> {
        let q = Ql::new("User.filter(.handle == ")
            .str(guest)
            .raw(" && .guest == true && .status == ")
            .str(status::ACTIVE)
            .raw(").update({ status: ")
            .str(status::UPGRADING)
            .raw(" })");
        if !self
            .db
            .write_one_object(&q)
            .await?
            .into_objects()
            .is_empty()
        {
            return Ok(Freeze::Frozen);
        }
        let read = Ql::new("User.filter(.handle == ")
            .str(guest)
            .raw(" && .guest == true)");
        Ok(
            match self.db.fetch::<StatusRow>(&read).await?.into_iter().next() {
                None => Freeze::Gone,
                Some(r) if status::is_upgrading(&r.data.status) => Freeze::Frozen,
                Some(_) => Freeze::Disabled,
            },
        )
    }

    /// Begin re-keying the frozen guest `guest`: a compare-and-set of its
    /// status from [`status::UPGRADING`] to [`status::REKEYING`], after
    /// which no write that stores the guest, or writes into a conversation
    /// with it, commits (`db::guest_guard`; docs/decisions/0040). Whether
    /// the guest is re-keying now (by this call or before); `false` if it
    /// is neither frozen nor re-keying (gone, say).
    pub async fn begin_rekeying(&self, guest: &str) -> Result<bool, StoreError> {
        self.move_status(guest, status::UPGRADING, status::REKEYING)
            .await
    }

    /// Step the guest `guest` back from [`status::REKEYING`] to
    /// [`status::UPGRADING`], for an upgrade yielding to another
    /// (decision 0040, *Why two statuses*). Whether it is frozen now.
    pub async fn step_back_rekeying(&self, guest: &str) -> Result<bool, StoreError> {
        self.move_status(guest, status::REKEYING, status::UPGRADING)
            .await
    }

    /// Move the guest `guest`'s status from `from` to `to` (a guarded
    /// write, retried while contended): whether it holds `to` now.
    async fn move_status(&self, guest: &str, from: &str, to: &str) -> Result<bool, StoreError> {
        let q = Ql::new("User.filter(.handle == ")
            .str(guest)
            .raw(" && .guest == true && .status == ")
            .str(from)
            .raw(").update({ status: ")
            .str(to)
            .raw(" })");
        if !self
            .db
            .write_one_object(&q)
            .await?
            .into_objects()
            .is_empty()
        {
            return Ok(true);
        }
        let read = Ql::new("User.filter(.handle == ")
            .str(guest)
            .raw(" && .guest == true)");
        Ok(self
            .db
            .fetch::<StatusRow>(&read)
            .await?
            .into_iter()
            .next()
            .is_some_and(|r| r.data.status == to))
    }

    /// Undo [`Self::freeze_guest`] for an upgrade refused before re-keying
    /// began. A guest disabled meanwhile stays disabled.
    pub async fn unfreeze_guest(&self, guest: &str) -> Result<(), StoreError> {
        let q = Ql::new("User.filter(.handle == ")
            .str(guest)
            .raw(" && .guest == true && .status == ")
            .str(status::UPGRADING)
            .raw(").update({ status: ")
            .str(status::ACTIVE)
            .raw(" })");
        self.db.write_one_object(&q).await?;
        Ok(())
    }

    /// Re-bind every device key of `from` to `to`, revoked ones included
    /// (their history goes with the account). A key keeps its id, so the
    /// device signs as `to` with the same `keyId` (§4.8.1).
    pub async fn rebind_keys(&self, from: &str, to: &str) -> Result<(), StoreError> {
        let q = Ql::new("DeviceKey.filter(.handle == ")
            .str(from)
            .raw(").update({ handle: ")
            .str(to)
            .raw(" })");
        Ok(self.db.execute(&q).await?)
    }

    /// Finish the claim of `guest` as `handle`: the reservation becomes
    /// the account, keeping the guest's profile (its display name unless
    /// the claim gave one, avatar, bio, profile metadata and creation
    /// time), and the guest row is deleted. A guest disabled while it was
    /// being upgraded leaves the account disabled. Idempotent: once the
    /// guest row is gone the account was already made.
    pub async fn finish_claim(
        &self,
        guest: &str,
        handle: &str,
        display_name: Option<&str>,
    ) -> Result<(), StoreError> {
        let read = Ql::new("User.filter(.handle == ")
            .str(guest)
            .raw(" && .guest == true)");
        let Some(g) = self.db.fetch::<GuestRow>(&read).await?.into_iter().next() else {
            return Ok(());
        };
        let g = g.data;
        let account_status = if g.status == status::DISABLED {
            status::DISABLED
        } else {
            status::ACTIVE
        };
        let q = Ql::new("User.filter(.handle == ")
            .str(handle)
            .raw(" && .claim_of == ")
            .str(guest)
            .raw(").update({ pending: false, status: ")
            .str(account_status)
            .raw(", display_name: ")
            .str(display_name.unwrap_or(&g.display_name))
            .raw(", created_at: ");
        let q = time_or_null(q, Some(&g.created_at)).raw(", avatar: ");
        let q = str_or_null(q, g.avatar.as_deref()).raw(", bio: ");
        let q = str_or_null(q, g.bio.as_deref()).raw(", profile_metadata: ");
        let q = str_or_null(q, g.profile_metadata.as_deref()).raw(", profile_updated_at: ");
        let q = time_or_null(q, g.profile_updated_at.as_deref()).raw(" })");
        if self
            .db
            .write_one_object(&q)
            .await?
            .into_objects()
            .is_empty()
        {
            return Err(DbError::Query(format!(
                "the claim of {guest}: its reservation of {handle} is missing"
            ))
            .into());
        }
        self.delete_upgraded_guest(guest).await
    }

    /// Delete the guest row `guest` once its records are re-keyed (the end
    /// of a merge, and of a claim). Only a guest row is deleted.
    pub async fn delete_upgraded_guest(&self, guest: &str) -> Result<(), StoreError> {
        let q = Ql::new("User.filter(.handle == ")
            .str(guest)
            .raw(" && .guest == true).delete()");
        Ok(self.db.execute(&q).await?)
    }
}
