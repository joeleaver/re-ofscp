//! The DM gate (§6.9 *Delivering a DM*; docs/decisions/0030, *DM
//! consent*): whether a new DM from a sender reaches a local recipient,
//! and as what.

use ofscp_core::wire::SetDmAllow;
use ofscp_core::wire::SetDmOthers;
use re_ofscp_types::Actor;

use super::store::{Consent, Entry};
use crate::privacy::RelError;
use crate::privacy::seams::Relationships;

/// How many messages a sender may deliver while the conversation is a
/// message request (§6.9 rule 5, which requires at least 1).
pub const MAX_REQUEST_MESSAGES: i64 = 3;

/// The gate's answer for one new DM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Deliver it; the conversation is (or becomes) this.
    Deliver(Consent),
    /// `403` `dm_refused` (rules 1, 2 and 4).
    Refused,
    /// `403` `dm_request_pending` (rule 5, past the limit).
    Pending,
}

/// The gate, over the provider's relationships.
pub struct DmGate<'a> {
    rel: &'a Relationships,
}

impl<'a> DmGate<'a> {
    /// The gate consulting `rel`.
    pub fn new(rel: &'a Relationships) -> Self {
        Self { rel }
    }

    /// Decide a new DM from `sender` to the local user `recipient`, whose
    /// entry for the conversation is `entry`, if any, and who has received
    /// `delivered` messages from `sender` in it. The first rule of §6.9
    /// that applies wins; every refusal is the same whichever rule caused
    /// it (§6.8 *What the blocked actor can observe*).
    ///
    /// `delivered` counts every message the sender has in the
    /// recipient's inbox for the conversation. While it is a request, that
    /// is the request count: a conversation once `accepted` or `declined`
    /// never becomes a request again, and rule 5 is reached only for a
    /// conversation that never was accepted (one delivered under `allow`
    /// before `allow` narrowed and whose entry failed to record is counted
    /// too, which errs on the side of refusing).
    pub async fn decide(
        &self,
        recipient: &Actor,
        sender: &Actor,
        entry: Option<&Entry>,
        delivered: i64,
    ) -> Result<Verdict, RelError> {
        // 1. A block.
        if self.rel.blocks.blocked(recipient, sender).await? {
            return Ok(Verdict::Refused);
        }
        // 2. A declined conversation.
        let consent = entry.map(|e| e.consent);
        if consent == Some(Consent::Declined) {
            return Ok(Verdict::Refused);
        }
        // 3. An accepted conversation, or a sender inside `allow`.
        let prefs = self.rel.dm_preferences.preferences(recipient).await?;
        if consent == Some(Consent::Accepted)
            || self.allowed(recipient, sender, prefs.allow).await?
        {
            return Ok(Verdict::Deliver(Consent::Accepted));
        }
        // 4. Everyone else refused.
        if prefs.others == SetDmOthers::Refuse {
            return Ok(Verdict::Refused);
        }
        // 5. A message request, up to the limit.
        if delivered >= MAX_REQUEST_MESSAGES {
            Ok(Verdict::Pending)
        } else {
            Ok(Verdict::Deliver(Consent::Request))
        }
    }

    /// Whether `sender` is inside `recipient`'s `allow` now. An accepted
    /// contact is inside every `allow` but `nobody`.
    async fn allowed(
        &self,
        recipient: &Actor,
        sender: &Actor,
        allow: SetDmAllow,
    ) -> Result<bool, RelError> {
        Ok(match allow {
            SetDmAllow::Nobody => false,
            SetDmAllow::Authenticated => true,
            SetDmAllow::Contacts => self.rel.contacts.are_contacts(recipient, sender).await?,
            SetDmAllow::SharedGroups => {
                self.rel.contacts.are_contacts(recipient, sender).await?
                    || self.rel.groups.share_a_group(recipient, sender).await?
            }
        })
    }
}
