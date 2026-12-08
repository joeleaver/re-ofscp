//! The local channels the discovery feed may show a caller (§11.2, §11.3;
//! security requirement 5; docs/decisions/0030).
//!
//! A channel is surfaced only when its group's tier **and** its own tier
//! are both `discoverable`, and the caller can read it now under the one
//! access rule ([`access::can_read_channel`]): a `view` permission that
//! leaves the caller out hides it, from an anonymous viewer always. Every
//! answer is computed from the rows as they are at the call, never cached.

use std::collections::{BTreeMap, BTreeSet};

use re_ofscp_types::groups::Tier;

use super::access::{self, Standing};
use super::model::StoredChannel;
use super::{Caller, Groups};
use crate::db::DbError;

/// Most discoverable channels considered for one feed.
pub const MAX_DISCOVERABLE: usize = 1000;

impl Groups {
    /// The active channels in active groups, both of tier `discoverable`,
    /// that `caller` can read now. At most [`MAX_DISCOVERABLE`] candidates
    /// are considered.
    pub async fn discoverable_channels(
        &self,
        caller: &Caller,
    ) -> Result<Vec<StoredChannel>, DbError> {
        let candidates = self.store.discoverable_channels(MAX_DISCOVERABLE).await?;
        let ids: Vec<String> = candidates
            .iter()
            .map(|c| c.group_id.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let groups: BTreeMap<String, _> = self
            .store
            .active_groups(&ids)
            .await?
            .into_iter()
            .filter(|g| g.tier == Tier::Discoverable)
            .map(|g| (g.id.clone(), g))
            .collect();
        // The caller's standing per group, looked up only where it can
        // matter: a channel with a `view` permission. Elsewhere both tiers
        // are open to anyone, so an outsider reads it like a member.
        let mut standings: BTreeMap<String, Standing> = BTreeMap::new();
        let mut out = Vec::new();
        for channel in candidates {
            let Some(group) = groups.get(&channel.group_id) else {
                continue;
            };
            let policy = group.policy();
            let cpolicy = channel.policy();
            let restricted = cpolicy
                .permissions
                .as_ref()
                .is_some_and(|p| p.contains_key(access::actions::VIEW));
            let standing = match (restricted, caller) {
                (false, _) | (true, Caller::Anonymous) => Standing::Outsider,
                (true, Caller::Actor(_)) => match standings.get(&group.id) {
                    Some(s) => s.clone(),
                    None => {
                        let s = self.standing(caller, group).await?;
                        standings.insert(group.id.clone(), s.clone());
                        s
                    }
                },
            };
            if access::can_read_channel(&standing, &policy, &cpolicy) {
                out.push(channel);
            }
        }
        Ok(out)
    }
}
