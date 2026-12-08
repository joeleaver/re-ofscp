//! The candidates of the discovery feed (§11.2; docs/decisions/0034): the
//! active channels whose own tier is `discoverable`, found through the
//! index on `Channel.tier`. Their groups and the viewer's access are judged
//! afterwards (`Groups::discoverable_channels`).

use re_ofscp_types::groups::Tier;

use super::{GroupStore, StatusChannelRow, status};
use crate::db::{DbError, Ql};
use crate::groups::model::StoredChannel;

impl GroupStore {
    /// Up to `cap` active channels whose tier is `discoverable`, in no
    /// particular order.
    pub async fn discoverable_channels(&self, cap: usize) -> Result<Vec<StoredChannel>, DbError> {
        // A filter on the one indexed field with `.limit` is an index scan
        // of at most `cap` rows; the status is checked here.
        let q = Ql::new("Channel.filter(.tier == ")
            .str(Tier::Discoverable.as_str())
            .raw(").limit(")
            .uint(cap as u64)
            .raw(")");
        self.db
            .fetch::<StatusChannelRow>(&q)
            .await?
            .into_iter()
            .map(|r| r.data)
            .filter(|r| r.status == status::ACTIVE)
            .map(|r| r.row.decode())
            .collect()
    }
}
