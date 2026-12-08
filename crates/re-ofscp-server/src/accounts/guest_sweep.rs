//! Revoking expired guest accounts (§4.8: once its `expiresAt` has passed
//! the provider SHOULD revoke it; docs/decisions/0031).
//!
//! Until revoked an expired guest still signs: its key verifies and it may
//! act as a member of the groups it belongs to. It cannot join any group
//! again and is not pushed to (§10.3), whether revoked or not. Revoking it
//! is [`Accounts::disable_account`]: its status becomes disabled, its keys
//! are revoked and its WebSocket connections close with `4003`. Its
//! memberships and records stay, as any disabled account's do.

use std::sync::Arc;
use std::time::Duration;

use super::{Accounts, StoreError};
use crate::signing::Clock;

/// How often expired guests are looked for.
pub const GUEST_SWEEP_INTERVAL: Duration = Duration::from_secs(300);

/// Expired guests revoked per pass.
const GUEST_SWEEP_BATCH: usize = 200;

impl Accounts {
    /// Revoke up to a batch of guests whose `expiresAt` has passed at
    /// `now`. Returns how many were revoked.
    pub async fn revoke_expired_guests(&self, now: i64) -> Result<usize, StoreError> {
        let handles = self.store.expired_guests(now, GUEST_SWEEP_BATCH).await?;
        let mut revoked = 0;
        for handle in &handles {
            // Re-read: it may have been disabled, claimed or merged since.
            let Some(user) = self.store.find_user(handle).await? else {
                continue;
            };
            if user.is_active() && user.guest.as_ref().is_some_and(|g| g.expired(now)) {
                self.disable_account(&user, now).await?;
                revoked += 1;
            }
        }
        Ok(revoked)
    }

    /// Run [`Self::revoke_expired_guests`] now and every
    /// [`GUEST_SWEEP_INTERVAL`] until the task is dropped.
    pub async fn sweep_guests_forever(self: Arc<Self>, clock: Arc<dyn Clock>) {
        let mut tick = tokio::time::interval(GUEST_SWEEP_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            match self
                .revoke_expired_guests(clock.now().unix_timestamp())
                .await
            {
                Ok(0) => {}
                Ok(n) => tracing::info!(guests = n, "revoked expired guest accounts"),
                Err(e) => tracing::warn!(error = %e, "revoking expired guest accounts failed"),
            }
        }
    }
}
