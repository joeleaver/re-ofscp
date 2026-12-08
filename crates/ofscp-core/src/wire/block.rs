//! Blocking (spec §6.8): the actors a user blocks. A block is private to
//! the blocking user's home provider and never federated, so these are
//! only the `/api/me/blocks` bodies.

use serde::{Deserialize, Serialize};

use super::{MetadataObject, Timestamp};
use crate::Actor;

/// A `Block` (§6.8): an actor the authenticated user blocks, as
/// `PUT /api/me/blocks/{userRef}` answers it and `GET /api/me/blocks` lists
/// it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Block {
    /// The blocked actor, in canonical form (§2.2).
    pub user: Actor,
    /// When the block was made.
    pub created_at: Timestamp,
    /// Extension data.
    #[serde(default)]
    pub metadata: Vec<MetadataObject>,
}

/// `GET /api/me/blocks` (§6.8): every actor the caller blocks, newest
/// first. Not a page.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlocksResponse {
    /// The blocks, newest first.
    pub blocks: Vec<Block>,
    /// Extension data.
    #[serde(default)]
    pub metadata: Vec<MetadataObject>,
}
