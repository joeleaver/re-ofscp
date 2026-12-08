//! Becoming contacts is consent (§6.9 *Accepting and declining*;
//! docs/decisions/0030, *Message requests*): when two users become
//! contacts, each local party's conversation with the other becomes
//! `accepted`, from `request` or `declined`.
//!
//! Only an entry that exists changes: a conversation with no entry has no
//! stored state, and its next DM is decided by the gate as for any other
//! (where an accepted contact is inside every `allow` but `nobody`).
//!
//! The change is made when the two become contacts, and checked again by
//! the gate and the conversation list (`Dms::settle_contact`): under
//! `allow: nobody` the stored state alone decides (§6.9), so a hook that
//! failed must not leave a contact's conversation a request.

use futures_util::future::BoxFuture;
use ofscp_core::{Actor, DmId};

use super::store::{Consent, Entry, Written};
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
        self.make_accepted(owner, &dm_id, peer, |_| true).await?;
        Ok(())
    }

    /// `entry` as its owner's contact with its peer makes it (§6.9): the
    /// hook above can fail, or race a consent change, so the gate and the
    /// conversation list check it again. A `request` entry becomes
    /// `accepted` when the two are contacts, and a `declined` one when
    /// they became contacts after it was declined (a decline in the same
    /// second as the acceptance, whose order the contact's time in
    /// seconds cannot tell, stands). A `declined` whose time is not known
    /// (`consent_at` = 0: an entry written before the time was kept)
    /// stands too, since the contact cannot be shown to be later. A guest
    /// merge times the states it decides (`rekey.rs`), so a contact the
    /// merge brought along cannot undo them. The entry as it is then.
    pub(crate) async fn settle_contact(&self, entry: Entry) -> Result<Entry, DmError> {
        if entry.consent == Consent::Accepted || !entry.derives() {
            return Ok(entry);
        }
        let Some(since) = self
            .rel
            .contacts
            .accepted_at(&entry.owner, &entry.peer)
            .await?
        else {
            return Ok(entry);
        };
        let overrides = |e: &Entry| match e.consent {
            Consent::Request => true,
            Consent::Declined => e.consent_at > 0 && since.saturating_mul(1_000_000) > e.consent_at,
            Consent::Accepted => false,
        };
        if !overrides(&entry) {
            return Ok(entry);
        }
        let (owner, peer, dm_id) = (entry.owner.clone(), entry.peer.clone(), entry.dm_id.clone());
        Ok(self
            .make_accepted(&owner, &dm_id, &peer, overrides)
            .await?
            .unwrap_or(entry))
    }

    /// Make `owner`'s entry for `dm_id` with `peer` `accepted`, while
    /// `when` holds of it, compare-and-set; `dm.conversation` goes to
    /// `owner` when a listed entry changed. The entry as it is then, if
    /// there is one.
    pub(super) async fn make_accepted(
        &self,
        owner: &Actor,
        dm_id: &DmId,
        peer: &Actor,
        when: impl Fn(&Entry) -> bool,
    ) -> Result<Option<Entry>, DmError> {
        for _ in 0..WRITE_ATTEMPTS {
            let Some(mut entry) = self.store.entry(owner, dm_id).await? else {
                return Ok(None);
            };
            if entry.consent == Consent::Accepted || entry.peer != *peer || !when(&entry) {
                return Ok(Some(entry));
            }
            entry.set_consent(Consent::Accepted, self.now_micros());
            if let Written::Done(after) = self.store.write(&entry).await? {
                if after.listed() && after.derives() {
                    self.announce(&after).await;
                }
                return Ok(Some(*after));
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
