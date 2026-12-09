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

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use ofscp_core::ws::TypingState;
use ofscp_core::{Actor, DmId, LocalId};
use tokio::time::Instant;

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

/// Where one connection's actor is typing.
pub struct Typing {
    messages: Arc<Messages>,
    actor: Actor,
    /// Target key → (the target, when the `start` expires).
    active: HashMap<String, (Target, Instant)>,
}

impl Typing {
    /// No indicator yet, for `actor`, fanned out through `messages`.
    pub fn new(messages: Arc<Messages>, actor: Actor) -> Self {
        Self {
            messages,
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
    /// active.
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
            self.stop(&key).await;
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
        let (messages, actor) = (self.messages.clone(), self.actor.clone());
        let active = std::mem::take(&mut self.active);
        runtime.spawn(async move {
            for (_, (target, _)) in active {
                emit(&messages, &target, &actor, TypingState::Stop).await;
            }
        });
    }
}
