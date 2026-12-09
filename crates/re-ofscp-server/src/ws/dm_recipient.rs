//! Whose inbox a direct conversation's live event is for, when the
//! recorded pair cannot say (§7.4 *Real-time*: the recipient gets each
//! `dm.message` on every connection, subscribed or not).
//!
//! The participants are read from the conversation's `DmPair`. If that
//! read fails (the database is down or slow) or finds no pair, the event
//! would otherwise reach only the `dmId` topic's subscribers, and the
//! recipient's other connections would miss it unaware. But a `dmId` is a
//! hash of its two participants (`DmId::derive`), and an event can only be
//! delivered to an actor connected here; so the recipient is the connected
//! actor that derives `dm_id` with the event's author, if any. Only local
//! actors are tried: a remote recipient is sent the event by its own
//! provider, never by implicit delivery here. That needs no database,
//! costs one SHA-256 per connected local actor (under the registry's lock,
//! copying nothing), and runs only when the read did not answer. A failed
//! read is logged; delivery is complete either way.

use ofscp_core::DmId;
use re_ofscp_types::{Actor, Authority};

use super::registry::Registry;
use crate::db::DbError;

/// The participant other than `author` of `dm_id`, from `pair` (the
/// recorded pair as read) or, when that failed or found none, from the
/// local actors (of `home`) connected to `registry`. `kind` is the
/// event's, for the log.
pub(super) fn recipient(
    registry: &Registry,
    home: &Authority,
    dm_id: &DmId,
    author: &Actor,
    kind: &str,
    pair: Result<Option<[Actor; 2]>, DbError>,
) -> Option<Actor> {
    match pair {
        Ok(Some([a, b])) => other(a, b, author),
        Ok(None) => {
            tracing::debug!(dm_id = %dm_id, kind, "no DM pair recorded; finding the recipient among connected actors");
            among_connected(registry, home, dm_id, author)
        }
        Err(e) => {
            let found = among_connected(registry, home, dm_id, author);
            tracing::warn!(
                dm_id = %dm_id,
                kind,
                error = %e,
                recipient_connected = found.is_some(),
                "reading a DM's pair failed; found its recipient among connected actors"
            );
            found
        }
    }
}

/// Of `a` and `b`, the one that is not `author`; `None` if neither is.
fn other(a: Actor, b: Actor, author: &Actor) -> Option<Actor> {
    if a == *author {
        Some(b)
    } else if b == *author {
        Some(a)
    } else {
        None
    }
}

/// The local actor (of `home`) connected to `registry`, other than
/// `author`, that derives `dm_id` with `author`.
fn among_connected(
    registry: &Registry,
    home: &Authority,
    dm_id: &DmId,
    author: &Actor,
) -> Option<Actor> {
    registry
        .find_connected(|x| x.is_local_to(home) && x != author && DmId::derive(author, x) == *dm_id)
}
