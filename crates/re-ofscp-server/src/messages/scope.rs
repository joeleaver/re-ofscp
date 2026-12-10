//! Which log a message belongs to: a channel's timeline, or a direct
//! conversation's (docs/decisions/0036, "A conversation is a log scope").
//!
//! Both are logs in the same tables (`ChannelLog`, `Message`,
//! `TimelineEvent`, `Reaction`, `MessageTally`), keyed by the column
//! `channel_id`, which holds a channel id or a `dmId` ([`Scope::log_key`]).
//! A DM's rows have `group_id = ""` ([`DM_GROUP`], [`Scope::group_key`]).
//! A `dmId` (`dm_` and 64 hex digits) is never a channel id (those are
//! `chn_…`), and no group has an empty id, so no channel or group query
//! can meet a DM's rows.

use ofscp_core::{DmId, LocalId};

/// The `group_id` column of a DM log's rows: no group has an empty id.
pub const DM_GROUP: &str = "";

/// The prefix of every `dmId` (§7.4); no channel or other local id the
/// provider issues starts with it.
pub const DM_PREFIX: &str = "dm_";

/// The log a message, reaction or timeline event belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Scope {
    /// A channel's timeline (§7.1).
    Channel {
        /// The channel's group.
        group_id: LocalId,
        /// The channel.
        channel_id: LocalId,
    },
    /// A direct conversation (§7.4), on this provider.
    Dm {
        /// Its conversation id.
        dm_id: DmId,
    },
}

impl Scope {
    /// Channel `channel_id` of group `group_id`: `None` unless both are
    /// local ids (no stored channel or group has any other).
    pub fn channel(group_id: &str, channel_id: &str) -> Option<Self> {
        Some(Scope::Channel {
            group_id: LocalId::new(group_id).ok()?,
            channel_id: LocalId::new(channel_id).ok()?,
        })
    }

    /// Direct conversation `dm_id`.
    pub fn dm(dm_id: DmId) -> Self {
        Scope::Dm { dm_id }
    }

    /// The scope a stored row's `group_id` and `channel_id` columns name:
    /// `None` if they name neither a channel nor a DM.
    pub fn from_keys(group_key: &str, log_key: &str) -> Option<Self> {
        if group_key == DM_GROUP {
            DmId::parse(log_key).ok().map(Scope::dm)
        } else {
            Scope::channel(group_key, log_key)
        }
    }

    /// The `channel_id` column of the log's rows: the channel id, or the
    /// `dmId`. Positions, idempotency keys, tallies and the per-log lock
    /// are all keyed by it.
    pub fn log_key(&self) -> &str {
        match self {
            Scope::Channel { channel_id, .. } => channel_id.as_str(),
            Scope::Dm { dm_id } => dm_id.as_str(),
        }
    }

    /// The `group_id` column of the log's rows: the channel's group, or
    /// [`DM_GROUP`].
    pub fn group_key(&self) -> &str {
        match self {
            Scope::Channel { group_id, .. } => group_id.as_str(),
            Scope::Dm { .. } => DM_GROUP,
        }
    }

    /// The group and channel, for a channel scope.
    pub fn as_channel(&self) -> Option<(&LocalId, &LocalId)> {
        match self {
            Scope::Channel {
                group_id,
                channel_id,
            } => Some((group_id, channel_id)),
            Scope::Dm { .. } => None,
        }
    }

    /// What a `404` says when the log is gone (a deleted channel).
    pub(super) fn missing(&self) -> &'static str {
        match self {
            Scope::Channel { .. } => "no such channel",
            Scope::Dm { .. } => "no such conversation",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dm() -> DmId {
        let id = format!("dm_{}", "ab".repeat(32));
        DmId::parse(&id).unwrap_or_else(|e| panic!("{id}: {e}"))
    }

    #[test]
    fn keys_round_trip() {
        let chan = Scope::channel("grp_1", "chn_1").unwrap();
        assert_eq!((chan.group_key(), chan.log_key()), ("grp_1", "chn_1"));
        assert_eq!(Scope::from_keys("grp_1", "chn_1"), Some(chan.clone()));
        assert!(chan.as_channel().is_some());

        let d = Scope::dm(dm());
        assert_eq!(d.group_key(), DM_GROUP);
        assert_eq!(d.log_key(), dm().as_str());
        assert_eq!(Scope::from_keys(DM_GROUP, dm().as_str()), Some(d.clone()));
        assert!(d.as_channel().is_none());
        assert_ne!(chan.missing(), d.missing());
    }

    #[test]
    fn rows_naming_neither_are_refused() {
        // An empty group with something other than a dmId is no scope.
        assert_eq!(Scope::from_keys(DM_GROUP, "chn_1"), None);
        assert_eq!(Scope::from_keys(DM_GROUP, "dm_short"), None);
        // Neither is a channel with an id that is no local id.
        assert_eq!(Scope::from_keys("grp_1", "a b"), None);
        assert_eq!(Scope::channel("", "chn_1"), None);
        assert_eq!(Scope::channel("grp_1", ""), None);
    }
}
