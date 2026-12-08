//! Keeping call participants within what they may still do (§9.3, *Losing
//! access*; §9.6; security requirement 5; 0028, *Access*).
//!
//! Every change the groups module announces re-checks the participants of
//! that group's channel calls, and a periodic sweep re-checks every one as
//! a backstop (as the WebSocket subscriptions are, `ws/access.rs`). A
//! participant that can no longer read the channel, or no longer holds
//! `call:join` there, leaves with `reason: "access"`. A call whose channel
//! is gone (deleted, or its group being deleted) ends.
//!
//! A check that cannot be made is retried; if it still cannot, the
//! participation ends (fail closed), since its access can no longer be
//! vouched for.

use std::collections::HashMap;
use std::sync::{Arc, Weak};
use std::time::Duration;

use ofscp_core::wire::CallScope;
use ofscp_core::{Actor, LocalId};
use tokio::runtime::Handle;
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;

use super::hub::CallHub;
use crate::groups::ops::GroupError;
use crate::groups::{AccessChange, Groups};

/// Attempts at a check before failing closed.
const CHECK_ATTEMPTS: u32 = 3;
/// The pause before the first retry; doubled each time.
const FIRST_BACKOFF: Duration = Duration::from_millis(100);

/// What a re-check found for one participant.
enum Standing {
    /// It may stay.
    Stays,
    /// It loses its participation.
    Loses,
    /// The channel is gone.
    ChannelGone,
}

/// Start re-checking `hub`'s participants on every change `groups`
/// announces from now on, and every `period`, on `runtime`, until either is
/// dropped (the task holds neither alive). The receiver is taken before
/// this returns, so nothing announced after the call is missed.
pub fn start(runtime: &Handle, hub: &Arc<CallHub>, groups: &Arc<Groups>, period: Duration) {
    let changes = groups.subscribe_changes();
    runtime.spawn(follow(Arc::downgrade(hub), changes, period));
}

async fn follow(
    hub: Weak<CallHub>,
    mut changes: broadcast::Receiver<AccessChange>,
    period: Duration,
) {
    let start = tokio::time::Instant::now() + period;
    let mut sweep = tokio::time::interval_at(start, period);
    loop {
        let groups: Vec<LocalId> = tokio::select! {
            change = changes.recv() => match change {
                Ok(change) => LocalId::new(group_of(&change)).into_iter().collect(),
                Err(RecvError::Lagged(missed)) => {
                    tracing::warn!(missed, "group access changes lagged; re-checking every call participant");
                    match hub.upgrade() {
                        Some(hub) => hub.book().lock().groups_with_calls(),
                        None => return,
                    }
                }
                Err(RecvError::Closed) => return,
            },
            _ = sweep.tick() => match hub.upgrade() {
                Some(hub) => hub.book().lock().groups_with_calls(),
                None => return,
            },
        };
        let Some(hub) = hub.upgrade() else {
            return;
        };
        // Before the snapshot below: a join that commits after it sees the
        // epoch moved and asks for its own re-check (`commands.rs`).
        hub.bump_access_epoch();
        for group in groups {
            hub.recheck_group(&group).await;
        }
    }
}

/// The group a change names.
fn group_of(change: &AccessChange) -> &str {
    match change {
        AccessChange::Group { group_id }
        | AccessChange::Channel { group_id, .. }
        | AccessChange::Member { group_id, .. } => group_id,
    }
}

impl CallHub {
    /// Re-check every participant of `group_id`'s channel calls. Each is
    /// read with its session before the check, and only that participation
    /// is ended: one begun while the check awaited (a leave and a fresh
    /// join) read access itself, so this check's answer is not its own.
    pub(super) async fn recheck_group(&self, group_id: &LocalId) {
        let participants = self.book().lock().channel_participants(group_id);
        for (channel_id, actor, session) in participants {
            let found = self.standing(group_id, &channel_id, &actor).await;
            let now = self.now();
            let mut calls = self.book().lock();
            let effects = match found {
                Standing::Stays => continue,
                Standing::ChannelGone => calls.channel_deleted(group_id, &channel_id, now),
                Standing::Loses => {
                    let scope = CallScope::Channel {
                        group_id: group_id.clone(),
                        channel_id: channel_id.clone(),
                    };
                    calls.access_lost(&actor, &scope, &session, now)
                }
            };
            self.apply(effects, &HashMap::new());
            drop(calls);
        }
    }

    /// Whether `actor` may stay in the call of `channel_id`, patiently.
    async fn standing(&self, group_id: &LocalId, channel_id: &LocalId, actor: &Actor) -> Standing {
        let (g, c) = (group_id.as_str(), channel_id.as_str());
        let mut backoff = FIRST_BACKOFF;
        for attempt in 1..=CHECK_ATTEMPTS {
            let checked = async {
                match self.groups.channel_group(c).await? {
                    Some(owner) if owner == g => {}
                    // Gone, or (impossibly) moved to another group.
                    _ => return Ok(Standing::ChannelGone),
                }
                Ok::<_, GroupError>(if self.groups.may_stay_in_call(actor, g, c).await? {
                    Standing::Stays
                } else {
                    Standing::Loses
                })
            };
            match checked.await {
                Ok(standing) => return standing,
                Err(e) if attempt < CHECK_ATTEMPTS => {
                    tracing::debug!(error = %e, attempt, "a call access re-check failed; retrying");
                    tokio::time::sleep(backoff).await;
                    backoff *= 2;
                }
                Err(e) => {
                    tracing::warn!(error = %e, channel = c, actor = %actor, "a call access re-check failed; ending the participation");
                }
            }
        }
        Standing::Loses
    }
}
