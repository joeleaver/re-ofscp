//! Becoming contacts is consent (§6.9 *Accepting and declining*;
//! docs/decisions/0030, *Message requests*): when two users become
//! contacts, each local party's conversation with the other becomes
//! `accepted`, from `request` or `declined`.
//!
//! Only an entry that exists changes: a conversation with no entry has no
//! stored state, and its next DM is decided by the gate as for any other
//! (where an accepted contact is inside every `allow` but `nobody`).

use futures_util::future::BoxFuture;
use ofscp_core::{Actor, DmId};

use super::store::{Consent, Written};
use super::{DmError, Dms, WRITE_ATTEMPTS};
use crate::contacts::BecameContacts;
use crate::db::DbError;

impl Dms {
    /// `owner`'s conversation with `peer`, now their contact, becomes
    /// `accepted` if `owner` is a local user holding an entry for it;
    /// `dm.conversation` goes to `owner` when a listed entry changed.
    /// The same compare-and-set, under the same per-conversation lock, as
    /// every other consent change.
    pub async fn accept_contact(&self, owner: &Actor, peer: &Actor) -> Result<(), DmError> {
        if !owner.is_local_to(&self.home) || owner == peer {
            return Ok(());
        }
        let dm_id = DmId::derive(owner, peer);
        let _turn = self.locks.lock(dm_id.as_str()).await;
        for _ in 0..WRITE_ATTEMPTS {
            let Some(mut entry) = self.store.entry(owner, &dm_id).await? else {
                return Ok(());
            };
            if entry.consent == Consent::Accepted || entry.peer != *peer {
                return Ok(());
            }
            entry.consent = Consent::Accepted;
            if let Written::Done(after) = self.store.write(&entry).await? {
                if after.listed() && after.derives() {
                    self.announce(&after).await;
                }
                return Ok(());
            }
        }
        Err(DmError::Db(DbError::Contended(format!(
            "dm entry of {owner} for {dm_id}: no write after {WRITE_ATTEMPTS} attempts"
        ))))
    }
}

impl BecameContacts for Dms {
    fn became_contacts<'a>(&'a self, a: &'a Actor, b: &'a Actor) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            for (owner, peer) in [(a, b), (b, a)] {
                if let Err(e) = self.accept_contact(owner, peer).await {
                    // The contact stands; the conversation keeps its
                    // state until the owner accepts it, writes to the
                    // peer, or the peer's next DM finds them inside
                    // `allow`.
                    tracing::warn!(owner = %owner, peer = %peer, error = %e,
                        "making a new contact's DM conversation accepted failed");
                }
            }
        })
    }
}
