//! The candidates of the discovery feed (§11.2; docs/decisions/0034): the
//! active channels whose own tier is `discoverable`. Their groups and the
//! viewer's access are judged afterwards (`Groups::discoverable_channels`).
//!
//! `Channel.tier` carries no `@indexed`: at the pinned rhypedb, adding
//! `@indexed` to a populated field indexes only rows written afterwards, so
//! a filter through it would miss every channel created before the deploy.
//! The query filters on both fields in one pass instead; the feed's
//! per-source rate limit bounds how often it runs (decision 0034,
//! "Finding the candidates").

use re_ofscp_types::groups::Tier;

use super::{ChannelRow, GroupStore, status};
use crate::db::{DbError, Ql};
use crate::groups::model::StoredChannel;

impl GroupStore {
    /// Up to `cap` active channels whose tier is `discoverable`, in no
    /// particular order.
    pub async fn discoverable_channels(&self, cap: usize) -> Result<Vec<StoredChannel>, DbError> {
        // Both conditions are in the query, so `.limit` counts only rows
        // that qualify.
        let q = Ql::new("Channel.filter(.tier == ")
            .str(Tier::Discoverable.as_str())
            .raw(" && .status == ")
            .str(status::ACTIVE)
            .raw(").limit(")
            .uint(cap as u64)
            .raw(")");
        self.db
            .fetch::<ChannelRow>(&q)
            .await?
            .into_iter()
            .map(|r| r.data.decode())
            .collect()
    }
}
