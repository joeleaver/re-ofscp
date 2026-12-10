//! Who may ring whom (§9.7 *Who may ring*; docs/decisions/0028, *Direct
//! calls*): the DM layer's answer to the call hub's ring check.
//!
//! A ring is checked as a DM delivery is (§7.4 *Sending*): `to`, when
//! named, must be an active local user other than the caller (not a guest,
//! for a remote caller) with whom the caller derives the `dmId`; without
//! `to`, that user is found from the `dmId` as for a DM. Anything else
//! answers as an unknown conversation. Then §6.9's delivery decision
//! (`gate.rs`): a caller whose DM would be delivered as `accepted` may
//! ring; one whose DM would be refused (a block, a declined conversation,
//! `others: refuse`) is `dm_refused`; one whose DM would arrive as a
//! message request, or is past the request limit, is `dm_request_pending`.
//! A refusal caused by a block is the same as any other (§6.8).
//!
//! The check writes nothing a refusal would have to undo: unlike a DM, a
//! ring records no conversation pair (the call's own parties are the
//! participants while it lasts, §9.7 *Who is a participant*).

use ofscp_core::{Actor, DmId};

use super::gate::Verdict;
use super::store::Consent;
use super::{DmError, Dms};
use crate::calls::RingCheck;
use crate::calls::ringing::{RingFuture, RingGate, RingGateError};

impl Dms {
    /// The §9.7 ring check of `caller` in `dm_id`, naming `to`.
    pub async fn ring_check(
        &self,
        caller: &Actor,
        dm_id: &DmId,
        to: Option<&Actor>,
    ) -> Result<RingCheck, DmError> {
        let callee = match to {
            Some(to) if to != caller && DmId::derive(caller, to) == *dm_id => to.clone(),
            Some(_) => return Ok(RingCheck::Unknown),
            None => match self.participant(caller, dm_id).await? {
                Some(other) => other,
                None => return Ok(RingCheck::Unknown),
            },
        };
        if !self.takes_dms(&callee, caller).await? {
            return Ok(RingCheck::Unknown);
        }
        Ok(match self.may_deliver(caller, dm_id, &callee).await? {
            Verdict::Deliver(Consent::Accepted) => RingCheck::Callee(callee),
            Verdict::Deliver(Consent::Request) | Verdict::Pending => RingCheck::Pending,
            // The gate never delivers into a declined conversation.
            Verdict::Deliver(Consent::Declined) | Verdict::Refused => RingCheck::Refused,
        })
    }
}

impl RingGate for Dms {
    fn check<'a>(
        &'a self,
        caller: &'a Actor,
        dm_id: &'a DmId,
        to: Option<&'a Actor>,
    ) -> RingFuture<'a> {
        Box::pin(async move {
            self.ring_check(caller, dm_id, to)
                .await
                .map_err(|e| match e {
                    DmError::RateLimited(l) => RingGateError::RateLimited {
                        retry_after_secs: l.retry_after,
                    },
                    other => RingGateError::Unavailable(other.to_string()),
                })
        })
    }
}
