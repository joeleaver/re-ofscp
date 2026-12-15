//! Which scopes a user's read markers are kept in (spec §7.7): every
//! channel they can read now in the groups they belong to, and every
//! direct conversation in their conversation list (§7.4: a message in
//! their inbox, or a conversation pointer; docs/decisions/0036).
//!
//! Anything else is an unknown scope. A `dmId` names a conversation only
//! when it is in the user's list: a participant whose list does not hold
//! it (no message received, no pointer) has no scope there, exactly as a
//! non-participant has none (§7.4 *Non-participants answer as unknown*).
//! A conversation's messages live in its DM log, keyed by its `dmId`
//! where a channel's are keyed by its id, so both kinds share the
//! counting (`messages::ordinals`) and the marker rows.

use ofscp_core::{DmId, LocalId};
use re_ofscp_types::Actor;

use super::{MarkerError, ReadMarkers};
use crate::db::DbError;
use crate::dms::DmError;
use crate::groups::model::StoredChannel;
use crate::messages::DM_PREFIX;

/// One scope of a user's markers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarkerScope {
    /// A channel's id or a `dmId`: also the key of its message log.
    pub id: String,
    /// The channel's group; `None` for a conversation.
    pub group_id: Option<String>,
    /// What a marker's create in it is guarded on besides its owner
    /// (`Ql::guarded_on`): a conversation's other participant, since a
    /// `dmId` names neither (docs/decisions/0040, *Which writes are
    /// guarded*). Empty for a channel, and for a scope only listed.
    pub guarded: Vec<String>,
}

impl MarkerScope {
    /// The scope of `channel`.
    pub fn channel(channel: &StoredChannel) -> Self {
        Self {
            id: channel.id.clone(),
            group_id: Some(channel.group_id.clone()),
            guarded: Vec::new(),
        }
    }

    /// The scope of conversation `dm_id`, as listed.
    pub fn dm(dm_id: &DmId) -> Self {
        Self {
            id: dm_id.to_string(),
            group_id: None,
            guarded: Vec::new(),
        }
    }

    /// The scope of conversation `dm_id` with `peer`, for a marker write.
    pub fn dm_with(dm_id: &DmId, peer: &Actor) -> Self {
        Self {
            guarded: vec![peer.to_string()],
            ..Self::dm(dm_id)
        }
    }
}

impl From<DmError> for MarkerError {
    fn from(e: DmError) -> Self {
        match e {
            DmError::Db(e) => MarkerError::Db(e),
            other => MarkerError::Db(DbError::Query(other.to_string())),
        }
    }
}

impl ReadMarkers {
    /// Every scope `actor` has now: their readable channels, then their
    /// conversations by `dmId`.
    pub(super) async fn all_scopes(&self, actor: &Actor) -> Result<Vec<MarkerScope>, MarkerError> {
        let mut scopes: Vec<MarkerScope> = self
            .groups
            .readable_member_channels(actor)
            .await?
            .iter()
            .map(MarkerScope::channel)
            .collect();
        scopes.extend(self.dms.listed(actor).await?.iter().map(MarkerScope::dm));
        Ok(scopes)
    }

    /// The scope `scope_id` names for `actor`, if it is one of theirs now;
    /// `None` for an unknown scope.
    pub(super) async fn usable_scope(
        &self,
        actor: &Actor,
        scope_id: &str,
    ) -> Result<Option<MarkerScope>, MarkerError> {
        // A channel id never starts with `dm_` (decision 0036), so a
        // malformed `dm_…` id is no scope at all.
        if scope_id.starts_with(DM_PREFIX) {
            let Ok(dm_id) = DmId::parse(scope_id) else {
                return Ok(None);
            };
            return Ok(self
                .dms
                .listed_peer(actor, &dm_id)
                .await?
                .map(|peer| MarkerScope::dm_with(&dm_id, &peer)));
        }
        if LocalId::new(scope_id).is_err() {
            return Ok(None);
        }
        Ok(self
            .groups
            .readable_member_channel(actor, scope_id)
            .await?
            .as_ref()
            .map(MarkerScope::channel))
    }
}
