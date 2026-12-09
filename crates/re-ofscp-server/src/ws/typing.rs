//! One connection's typing indicators (§7.1 *Typing indicators*, §7.4
//! *Typing*).
//!
//! A `typing.start` holds for [`TYPING_EXPIRY`] unless refreshed by
//! another; the command worker wakes at the earliest deadline and emits
//! `stop` for each that passed. A `typing.stop` emits `stop` only for a
//! channel or conversation that has an active `start`. When the connection
//! ends its worker is dropped, and [`Typing`]'s `Drop` emits `stop` for
//! every indicator still active, so a dropped connection never leaves one
//! stuck. Channels and conversations share these rules; only the event
//! differs (`channel.typing`, `dm.typing`).
//!
//! In a conversation, consent can change while an indicator is active
//! (§6.9). A `stop` the provider sends by itself, on expiry or when the
//! connection ends, is therefore judged as a `typing.start` from the
//! typist would be at that moment ([`super::Hub::dm_typing`]): delivered
//! only where a start would be, and otherwise dropped, as an explicit
//! `typing.stop` is (`message_commands.rs`).

use std::collections::HashMap;
use std::sync::{Arc, Weak};
use std::time::Duration;

use ofscp_core::ws::TypingState;
use ofscp_core::{Actor, DmId, LocalId};
use tokio::time::Instant;

use super::Hub;
use super::dm_topics::DmTypingVerdict;
use crate::messages::Messages;

/// How long a `typing.start` holds without a refresh (§7.1: RECOMMENDED
/// 6 seconds).
pub const TYPING_EXPIRY: Duration = Duration::from_secs(6);

/// Where an indicator is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// A channel, and its group.
    Channel {
        /// The group.
        group_id: LocalId,
        /// The channel.
        channel_id: LocalId,
    },
    /// A direct conversation.
    Dm(DmId),
}

impl Target {
    /// The command's `channelId` this target answers to.
    fn key(&self) -> &str {
        match self {
            Target::Channel { channel_id, .. } => channel_id.as_str(),
            Target::Dm(dm_id) => dm_id.as_str(),
        }
    }
}

/// Fan out `actor`'s indicator at `target` through `messages`.
async fn emit(messages: &Messages, target: &Target, actor: &Actor, state: TypingState) {
    match target {
        Target::Channel {
            group_id,
            channel_id,
        } => messages.typing(group_id, channel_id, actor, state).await,
        Target::Dm(dm_id) => messages.dm_typing(dm_id, actor, state).await,
    }
}

/// Announce the end of `actor`'s indicator at `target` that nobody asked
/// to stop (expiry, disconnect): in a conversation only if a
/// `typing.start` from `actor` would be delivered now (module docs).
async fn auto_stop(messages: &Messages, hub: &Weak<Hub>, target: &Target, actor: &Actor) {
    if let Target::Dm(dm_id) = target {
        let Some(hub) = hub.upgrade() else {
            return;
        };
        match hub.dm_typing(actor, dm_id).await {
            Ok(DmTypingVerdict::Deliver) => {}
            Ok(_) => return,
            Err(e) => {
                // A start would not be delivered either (it is answered
                // `service_unavailable`).
                tracing::warn!(dm_id = %dm_id, error = %e,
                    "a dm.typing stop was dropped: checking the typist failed");
                return;
            }
        }
    }
    emit(messages, target, actor, TypingState::Stop).await;
}

/// Where one connection's actor is typing.
pub struct Typing {
    messages: Arc<Messages>,
    /// The hub, to judge a conversation's automatic `stop` (held weakly:
    /// the hub owns the connection that owns this).
    hub: Weak<Hub>,
    actor: Actor,
    /// Target key → (the target, when the `start` expires).
    active: HashMap<String, (Target, Instant)>,
}

impl Typing {
    /// No indicator yet, for `actor`, fanned out through `messages`, a
    /// conversation's automatic `stop` judged by `hub`.
    pub fn new(messages: Arc<Messages>, hub: Weak<Hub>, actor: Actor) -> Self {
        Self {
            messages,
            hub,
            actor,
            active: HashMap::new(),
        }
    }

    /// Start, or refresh, the indicator at `target`.
    pub async fn start(&mut self, target: Target) {
        emit(&self.messages, &target, &self.actor, TypingState::Start).await;
        let key = target.key().to_owned();
        self.active
            .insert(key, (target, Instant::now() + TYPING_EXPIRY));
    }

    /// Stop the indicator at the channel or conversation `key`, if one is
    /// active: an explicit `typing.stop`, already judged by its caller.
    pub async fn stop(&mut self, key: &str) {
        if let Some((target, _)) = self.active.remove(key) {
            emit(&self.messages, &target, &self.actor, TypingState::Stop).await;
        }
    }

    /// Forget the indicator at `key` without announcing its end: its
    /// `stop` is not to be delivered (§6.9, a refused or requesting
    /// participant's).
    pub fn forget(&mut self, key: &str) {
        self.active.remove(key);
    }

    /// When the next active indicator expires.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.active.values().map(|(_, at)| *at).min()
    }

    /// Stop every indicator whose `start` expired by `now`.
    pub async fn expire(&mut self, now: Instant) {
        let due: Vec<String> = self
            .active
            .iter()
            .filter(|(_, (_, at))| *at <= now)
            .map(|(key, _)| key.clone())
            .collect();
        for key in due {
            if let Some((target, _)) = self.active.remove(&key) {
                auto_stop(&self.messages, &self.hub, &target, &self.actor).await;
            }
        }
    }
}

impl Drop for Typing {
    fn drop(&mut self) {
        if self.active.is_empty() {
            return;
        }
        // The runtime is gone only at shutdown, when no one is listening.
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let (messages, hub, actor) = (self.messages.clone(), self.hub.clone(), self.actor.clone());
        let active = std::mem::take(&mut self.active);
        runtime.spawn(async move {
            for (_, (target, _)) in active {
                auto_stop(&messages, &hub, &target, &actor).await;
            }
        });
    }
}
