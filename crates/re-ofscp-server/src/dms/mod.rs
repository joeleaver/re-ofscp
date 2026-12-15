//! Direct messages (spec §7.4, §8.3; docs/decisions/0036) with blocks and
//! consent (§6.8, §6.9; docs/decisions/0030).
//!
//! A DM is stored only in its recipient's inbox: on this provider, in the
//! DM log of its `dmId` (`messages::Scope::Dm`), which holds the
//! messages this provider's users received, from local and remote senders
//! alike. A local user's conversation list is a `DmEntry` per
//! conversation (`store.rs`), holding the last message received, the
//! conversation pointer and its cached preview, and the consent state.
//!
//! - `participants.rs`: who takes part in a `dmId` (§7.4 *Non-participants
//!   answer as unknown*).
//! - `gate.rs`: whether a new DM is delivered (§6.9).
//! - `send.rs`: `POST /api/federation/dms/{dmId}/messages`.
//! - `pointers.rs`: conversation pointers, accept and decline, and the
//!   conversation list.
//! - `read.rs`: the conversation's history, messages, replies and
//!   reactions.
//! - `edits.rs`: edits, deletes and reactions (§7.4 *Write paths*).
//! - `live.rs`: `dmId` subscriptions, their resume, and typing (§7.4
//!   *Real-time*).
//! - `routes.rs`: the HTTP endpoints.
//! - `rekey.rs`: a guest upgrade's share of the DM rows (§4.8.1).
//! - `relog.rs`: moving a conversation's log, read markers and entries'
//!   records to a re-derived `dmId` (§4.8.1).
//! - `contacts.rs`: becoming contacts makes a conversation `accepted`
//!   (§6.9).
//! - `push.rs`: Web Push of a DM to a recipient with no live connection
//!   (§10.3).
//! - `inline.rs`: reactions embedded in a history page (§7.4).
//!
//! A conversation in a user's list is also a read-marker scope (§7.7,
//! `read_markers/scopes.rs`), through [`Dms::listed`] and
//! [`Dms::is_listed`].

use std::sync::{Arc, OnceLock};

use futures_util::future::BoxFuture;
use ofscp_core::wire::DmConversation;
use ofscp_core::ws::DmConversationEvent;
use ofscp_core::{Actor, Authority, DmId};

use crate::accounts::{AccountStore, StoreError};
use crate::db::{Db, DbError};
use crate::federation::FederationPolicy;
use crate::messages::locks::ChannelLocks;
use crate::messages::{Messages, tally};
use crate::privacy::RelError;
use crate::privacy::seams::Relationships;
use crate::push::Push;
use crate::ratelimit::{Limited, RateLimiter};
use crate::signing::verify::Clock;
use crate::timefmt;
use crate::ws::Hub;
use crate::ws::live::DmPairs;

pub mod contacts;
pub mod edits;
pub mod gate;
pub mod inline;
pub mod live;
pub mod participants;
pub mod pointers;
pub mod push;
pub mod read;
pub mod rekey;
pub mod relog;
pub mod ring;
pub mod routes;
pub mod send;
pub mod store;

use participants::Participants;
use store::{DmStore, Entry, Written};

/// What a write into the conversation of `a` and `b` is guarded on: both
/// participants, canonical. The database guards those that are this
/// provider's guests, so a write into a conversation whose guest is being
/// re-keyed is refused rather than left under the old `dmId`
/// (docs/decisions/0040, *Which writes are guarded*).
pub(crate) fn guarded(a: &Actor, b: &Actor) -> [String; 2] {
    [a.to_string(), b.to_string()]
}

/// Writes (sends, pointers, accept and decline) one actor may make at
/// once, and per minute.
const PER_ACTOR_BURST: u32 = 60;
const PER_ACTOR_PER_MINUTE: u32 = 120;
/// Sends one remote provider's users may make at once, and per minute.
const PER_PROVIDER_BURST: u32 = 600;
const PER_PROVIDER_PER_MINUTE: u32 = 1200;
/// Keys each limiter tracks before refusing new ones (fail closed).
const LIMITER_CAPACITY: usize = 100_000;
/// How often an entry's compare-and-set is tried before giving up.
pub(crate) const WRITE_ATTEMPTS: usize = 8;

/// Why a DM request failed.
#[derive(Debug, thiserror::Error)]
pub enum DmError {
    /// `400`.
    #[error("{0}")]
    Invalid(String),
    /// `404`: no such conversation for the caller, or no such message in
    /// it.
    #[error("{0}")]
    NotFound(&'static str),
    /// `403` `federation_denied`.
    #[error("federation with {0} is not permitted")]
    Denied(Authority),
    /// `503`: the federation policy is not loaded yet.
    #[error("the federation policy is not loaded yet")]
    PolicyUnknown,
    /// `403` `dm_refused`, whichever rule refused it.
    #[error("refused")]
    Refused,
    /// `403` `dm_request_pending`.
    #[error("pending")]
    RequestPending,
    /// `403` `forbidden`.
    #[error("{0}")]
    Forbidden(&'static str),
    /// `429`.
    #[error("too many requests")]
    RateLimited(Limited),
    /// The message layer's answer.
    #[error(transparent)]
    Message(#[from] crate::messages::MessageError),
    /// The database failed.
    #[error(transparent)]
    Db(#[from] DbError),
    /// A relationship lookup failed.
    #[error(transparent)]
    Rel(#[from] RelError),
}

impl From<StoreError> for DmError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Db(e) => DmError::Db(e),
            other => DmError::Db(DbError::Query(other.to_string())),
        }
    }
}

/// The `404` of a conversation the caller is not part of, or does not
/// exist: the same either way (§7.4).
pub const NO_CONVERSATION: &str = "no such conversation";

/// Direct messages.
pub struct Dms {
    home: Authority,
    store: DmStore,
    accounts: AccountStore,
    participants: Participants,
    messages: Arc<Messages>,
    rel: Relationships,
    policy: Arc<FederationPolicy>,
    hub: Arc<Hub>,
    /// Web Push, when this provider offers it (`push.rs`).
    push: OnceLock<Arc<Push>>,
    clock: Arc<dyn Clock>,
    /// One send, pointer or consent change at a time per conversation, so
    /// the gate's request count holds within this process (the entries'
    /// compare-and-set covers the others).
    locks: ChannelLocks,
    per_actor: RateLimiter,
    per_provider: RateLimiter,
}

impl std::fmt::Debug for Dms {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dms")
            .field("home", &self.home)
            .finish_non_exhaustive()
    }
}

/// What [`Dms::new`] is built from.
pub struct Parts {
    /// This provider.
    pub home: Authority,
    /// The database.
    pub db: Arc<Db>,
    /// The accounts.
    pub accounts: AccountStore,
    /// The message logs.
    pub messages: Arc<Messages>,
    /// Blocks, contacts, groups and DM preferences, for the gate.
    pub rel: Relationships,
    /// The federation policy, for conversation pointers.
    pub policy: Arc<FederationPolicy>,
    /// The WebSocket hub, for `dm.conversation`.
    pub hub: Arc<Hub>,
    /// The clock.
    pub clock: Arc<dyn Clock>,
}

impl Dms {
    /// Direct messages from `parts`.
    pub fn new(parts: Parts) -> Self {
        let store = DmStore::new(parts.db);
        Self {
            participants: Participants::new(
                parts.home.clone(),
                store.clone(),
                parts.accounts.clone(),
            ),
            home: parts.home,
            store,
            accounts: parts.accounts,
            messages: parts.messages,
            rel: parts.rel,
            policy: parts.policy,
            hub: parts.hub,
            push: OnceLock::new(),
            clock: parts.clock,
            locks: ChannelLocks::default(),
            per_actor: RateLimiter::new(PER_ACTOR_BURST, PER_ACTOR_PER_MINUTE, LIMITER_CAPACITY),
            per_provider: RateLimiter::new(
                PER_PROVIDER_BURST,
                PER_PROVIDER_PER_MINUTE,
                LIMITER_CAPACITY,
            ),
        }
    }

    /// The rows.
    pub fn store(&self) -> &DmStore {
        &self.store
    }

    /// Now, in unix seconds.
    fn now(&self) -> i64 {
        self.clock.now().unix_timestamp()
    }

    /// Now, in unix microseconds.
    fn now_micros(&self) -> i64 {
        timefmt::unix_micros(self.clock.now())
    }

    /// Take a write token for `actor`, and one for their provider when it
    /// is not this one: both or neither.
    pub fn throttle(&self, actor: &Actor) -> Result<(), DmError> {
        let now = self.now();
        let me = actor.to_string();
        self.per_actor
            .peek(&me, now)
            .map_err(DmError::RateLimited)?;
        let remote = !actor.is_local_to(&self.home);
        if remote {
            self.per_provider
                .check(actor.domain().as_str(), now)
                .map_err(DmError::RateLimited)?;
        }
        // The peek above passed, but another request may have taken the
        // actor's last token since: then give the provider's back, so a
        // refused request costs the provider nothing.
        self.per_actor.check(&me, now).map_err(|l| {
            if remote {
                self.per_provider.refund(actor.domain().as_str(), now);
            }
            DmError::RateLimited(l)
        })
    }

    /// `caller`'s counterparty in `dm_id`, if `caller` is a participant
    /// (`participants.rs`): `429` when finding out needs a derivation
    /// the caller has no token for.
    pub async fn participant(
        &self,
        caller: &Actor,
        dm_id: &DmId,
    ) -> Result<Option<Actor>, DmError> {
        self.participants
            .counterparty(caller, dm_id, self.now())
            .await
    }

    /// The conversation `raw` names with `caller`, and its counterparty:
    /// `404` for a malformed `dmId` and for a non-participant alike.
    pub async fn conversation(&self, caller: &Actor, raw: &str) -> Result<(DmId, Actor), DmError> {
        let dm_id = DmId::parse(raw).map_err(|_| DmError::NotFound(NO_CONVERSATION))?;
        match self.participant(caller, &dm_id).await? {
            Some(other) => Ok((dm_id, other)),
            None => Err(DmError::NotFound(NO_CONVERSATION)),
        }
    }

    /// Whether a new DM from `author` to the local user `to` in `dm_id`
    /// would be delivered now, and as what (`gate.rs`): on `to`'s entry
    /// as their contact with `author` makes it (`contacts.rs`), counting
    /// the messages `author` has in `to`'s inbox there, which every
    /// delivery records as it stores the message (so a delivery whose
    /// entry failed to record still counts).
    pub async fn may_deliver(
        &self,
        author: &Actor,
        dm_id: &DmId,
        to: &Actor,
    ) -> Result<gate::Verdict, DmError> {
        let entry = match self.store.entry(to, dm_id).await? {
            Some(e) if e.peer == *author => Some(self.settle_contact(e).await?),
            _ => None,
        };
        let db = self.messages.store().db();
        let delivered = tally::get(db, dm_id.as_str(), &author.to_string()).await?;
        Ok(gate::DmGate::new(&self.rel)
            .decide(to, author, entry.as_ref(), delivered)
            .await?)
    }

    /// Apply `change` to `owner`'s entry for `dm_id` with `peer` (a new one
    /// in `consent` when there is none), compare-and-set, until it holds.
    /// Answers the entry before and after.
    async fn update_entry(
        &self,
        owner: &Actor,
        dm_id: &DmId,
        peer: &Actor,
        consent: store::Consent,
        change: impl Fn(&mut Entry),
    ) -> Result<(Option<Entry>, Entry), DmError> {
        for _ in 0..WRITE_ATTEMPTS {
            let before = self.store.entry(owner, dm_id).await?;
            let mut next = match &before {
                Some(e) => e.clone(),
                None => Entry::new(owner.clone(), dm_id.clone(), peer.clone(), consent),
            };
            // A pointer's counterparty is fixed by its `dmId` (§7.4); one
            // stored wrongly is corrected to the one that derives it.
            next.peer = peer.clone();
            change(&mut next);
            // When the consent state was set: on a new entry, or a change.
            if before.as_ref().is_none_or(|b| b.consent != next.consent) {
                next.consent_at = self.now_micros();
            }
            if let Written::Done(after) = self.store.write(&next).await? {
                return Ok((before, *after));
            }
        }
        Err(DmError::Db(DbError::Contended(format!(
            "dm entry of {owner} for {dm_id}: no write after {WRITE_ATTEMPTS} attempts"
        ))))
    }

    /// Send `owner` the `dm.conversation` of `entry` (§7.4, §6.9).
    async fn announce(&self, entry: &Entry) {
        match self.view(entry).await {
            Ok(conversation) => {
                let event = DmConversationEvent {
                    conversation: Box::new(conversation),
                };
                match serde_json::to_value(&event) {
                    Ok(data) => self
                        .hub
                        .send_to_actor(&entry.owner, "dm.conversation", data),
                    Err(e) => tracing::error!(error = %e, "encoding dm.conversation failed"),
                }
            }
            Err(e) => {
                tracing::warn!(owner = %entry.owner, dm_id = %entry.dm_id, error = %e,
                    "dm.conversation not sent: reading the conversation failed");
            }
        }
    }

    /// `entry` as its owner's `DmConversation` (§7.4): `lastMessage` is
    /// the newer, by when this provider stored it, of the last message
    /// received and the pointer's cached one; on a tie the received one.
    pub async fn view(&self, entry: &Entry) -> Result<DmConversation, DmError> {
        let received = match &entry.received {
            Some((id, at)) => {
                let scope = crate::messages::Scope::dm(entry.dm_id.clone());
                let found = self
                    .messages
                    .store()
                    .message(scope.log_key(), id.as_str())
                    .await?;
                found.map(|m| (m.to_wire(), *at))
            }
            None => None,
        };
        let last = match (received, &entry.sent) {
            (Some((_, r_at)), Some((s, s_at))) if *s_at > r_at => Some(s.clone()),
            (Some((r, _)), _) => Some(r),
            (None, Some((s, _))) => Some(s.clone()),
            (None, None) => None,
        };
        Ok(DmConversation {
            id: entry.dm_id.clone(),
            participants: [entry.owner.clone(), entry.peer.clone()],
            last_message: last,
            updated_at: timefmt::timestamp_micros(entry.updated_at),
            consent: Some(entry.consent.to_wire()),
            metadata: Vec::new(),
        })
    }
}

impl DmPairs for Dms {
    fn pair<'a>(
        &'a self,
        dm_id: &'a DmId,
    ) -> BoxFuture<'a, Result<Option<[Actor; 2]>, crate::db::DbError>> {
        Box::pin(self.store.pair(dm_id))
    }
}
