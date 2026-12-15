//! Guest accounts in the account store (§4.8; docs/decisions/0031).
//!
//! A guest is a `User` row with `guest: true`, bound for good to the group
//! it was created to join (`guest_group`) and expiring at
//! `guest_expires_at`. It has no password: its `password_hash` is empty,
//! which never verifies, so a password login takes the same path as an
//! unknown handle. Its handle is `guest_` plus random hex, a prefix no
//! registration may use ([`super::check_new_handle`]), so a guest create
//! never meets a pending registration and a clash is only another guest's
//! identical random handle, which a fresh one resolves.

use re_ofscp_types::{Actor, Authority};
use serde::Deserialize;

use super::GUEST_PREFIX;
use super::store::{AccountStore, StoreError, User, status};
use crate::db::{DbError, Ql};
use crate::timefmt;

/// Random bytes in a guest handle: 64 bits, 16 hex digits.
const HANDLE_BYTES: usize = 8;

/// Attempts at a guest create before giving up: a clash of two random
/// 64-bit handles, or a create aborted by a concurrent one (`Contended`).
const CREATE_PASSES: usize = 4;

/// What makes an account a guest: the group it is bound to and when it
/// expires (§4.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestBinding {
    /// The group the guest is bound to. `None` when the row records no
    /// binding: every check that needs one then fails closed (§4.8).
    pub group_id: Option<String>,
    /// Unix seconds after which the guest is expired, if it ever is.
    pub expires_at: Option<i64>,
}

impl GuestBinding {
    /// Whether the guest's `expiresAt` has passed at `now`.
    pub fn expired(&self, now: i64) -> bool {
        self.expires_at.is_some_and(|at| at <= now)
    }

    /// Whether the guest is bound to `group_id` and not expired at `now`:
    /// what a guest who is not a member needs to join it (§4.8).
    pub fn may_join(&self, group_id: &str, now: i64) -> bool {
        self.group_id.as_deref() == Some(group_id) && !self.expired(now)
    }
}

/// The guest columns of a `User` row, absent on every non-guest account.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct GuestFields {
    #[serde(default)]
    guest: Option<bool>,
    #[serde(default)]
    guest_group: Option<String>,
    #[serde(default)]
    guest_expires_at: Option<String>,
}

impl GuestFields {
    /// The binding, if the row is a guest. An unreadable expiry reads as
    /// already expired: a guest whose lifetime cannot be read is not let in
    /// (the check fails closed, §4.8).
    pub(crate) fn binding(self) -> Option<GuestBinding> {
        if self.guest != Some(true) {
            return None;
        }
        let expires_at = self
            .guest_expires_at
            .map(|t| timefmt::unix(&t).unwrap_or(i64::MIN));
        Some(GuestBinding {
            group_id: self.guest_group.filter(|g| !g.is_empty()),
            expires_at,
        })
    }
}

#[derive(Deserialize)]
struct HandleRow {
    handle: String,
}

impl AccountStore {
    /// Whether `actor` is a guest account of this provider (`home`): a local
    /// actor whose account is a guest, disabled or not. A remote actor is
    /// never one here, whatever its handle (security requirement 1); nor is
    /// a local handle with no account.
    pub async fn is_local_guest(
        &self,
        actor: &Actor,
        home: &Authority,
    ) -> Result<bool, StoreError> {
        if !actor.is_local_to(home) {
            return Ok(false);
        }
        Ok(self
            .find_user(actor.handle())
            .await?
            .is_some_and(|u| u.is_guest()))
    }

    /// Create an active guest account bound to `group_id`, expiring at
    /// `expires_at`, with a fresh `guest_…` handle.
    pub async fn create_guest(
        &self,
        display_name: &str,
        group_id: &str,
        expires_at: i64,
        now: i64,
    ) -> Result<User, StoreError> {
        for _ in 0..CREATE_PASSES {
            let handle = new_guest_handle()?;
            // A handle once claimed or merged is never given again: its
            // tombstone answers for it, and a write naming it is refused
            // as upgraded (docs/decisions/0040). Checked
            // before the create: a tombstone is only ever written for an
            // existing guest, whose row holds the handle until then.
            if crate::upgrade::tombstone::find(&self.db, &handle)
                .await?
                .is_some()
            {
                continue;
            }
            let q = Ql::new("User.create({ handle: ")
                .str(&handle)
                .raw(", display_name: ")
                .str(display_name)
                .raw(", password_hash: \"\", status: ")
                .str(status::ACTIVE)
                .raw(", created_at: ")
                .unix_seconds(now)
                .raw(", guest: true, guest_group: ")
                .str(group_id)
                .raw(", guest_expires_at: ")
                .unix_seconds(expires_at)
                .raw(" })");
            match self.db.execute(&q).await {
                Ok(()) => {
                    return self.find_user(&handle).await?.ok_or_else(|| {
                        DbError::Decode("a created guest does not read back".to_owned()).into()
                    });
                }
                Err(DbError::Conflict(_) | DbError::Contended(_)) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err(DbError::Contended("guest create stayed contended".to_owned()).into())
    }

    /// The handles of up to `limit` active guests whose `expiresAt` has
    /// passed at `now`: what the sweeper revokes (§4.8).
    pub async fn expired_guests(&self, now: i64, limit: usize) -> Result<Vec<String>, StoreError> {
        let q = Ql::new("User.filter(.guest_expires_at <= ")
            .unix_seconds(now)
            .raw(" && .guest == true && .status == ")
            .str(status::ACTIVE)
            .raw(").limit(")
            .uint(limit as u64)
            .raw(")");
        Ok(self
            .db
            .fetch::<HandleRow>(&q)
            .await?
            .into_iter()
            .map(|r| r.data.handle)
            .collect())
    }

    /// Delete a guest that never joined its group, and its keys: the undo
    /// of a provisioning whose join failed. Only a guest row is deleted.
    pub async fn delete_unjoined_guest(&self, user: &User) -> Result<(), StoreError> {
        if !user.is_guest() {
            return Err(DbError::Query("refusing to delete a non-guest account".to_owned()).into());
        }
        let keys = Ql::new("DeviceKey.filter(.handle == ")
            .str(&user.handle)
            .raw(").delete()");
        self.db.execute(&keys).await?;
        let row = Ql::new("User.filter(.handle == ")
            .str(&user.handle)
            .raw(" && .guest == true).delete()");
        Ok(self.db.execute(&row).await?)
    }
}

/// A fresh guest handle: `guest_` plus 16 random lowercase hex digits,
/// valid under §2.2.1.
fn new_guest_handle() -> Result<String, StoreError> {
    let mut bytes = [0u8; HANDLE_BYTES];
    getrandom::fill(&mut bytes).map_err(|e| DbError::Query(format!("random source: {e}")))?;
    let mut handle = String::with_capacity(GUEST_PREFIX.len() + 2 * HANDLE_BYTES);
    handle.push_str(GUEST_PREFIX);
    for b in bytes {
        handle.push_str(&format!("{b:02x}"));
    }
    Ok(handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_handles_are_prefixed_hex() {
        let h = new_guest_handle().unwrap();
        assert!(h.starts_with(GUEST_PREFIX));
        let tail = &h[GUEST_PREFIX.len()..];
        assert_eq!(tail.len(), 16);
        assert!(
            tail.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert!(ofscp_core::actor::is_valid_handle(&h), "{h}");
    }

    #[test]
    fn binding_reads_only_guest_rows_and_fails_closed() {
        assert_eq!(GuestFields::default().binding(), None);
        let unbound = GuestFields {
            guest: Some(true),
            guest_group: Some(String::new()),
            guest_expires_at: Some("garbage".to_owned()),
        }
        .binding()
        .unwrap();
        assert_eq!(unbound.group_id, None);
        assert!(unbound.expired(0));
        assert!(!unbound.may_join("grp_1", 0));
    }

    #[test]
    fn may_join_needs_the_bound_group_before_expiry() {
        let b = GuestBinding {
            group_id: Some("grp_1".to_owned()),
            expires_at: Some(100),
        };
        assert!(b.may_join("grp_1", 99));
        assert!(!b.may_join("grp_1", 100));
        assert!(!b.may_join("grp_2", 99));
    }
}
