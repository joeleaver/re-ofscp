//! The `call.*` WebSocket commands (§9.3, §9.4, §9.5, §9.7), run in order
//! on the connection's command worker (`ws/commands.rs`), so a
//! connection's call commands are handled one at a time (0028,
//! *Ordering*).
//!
//! Every step runs under the call lock, and its events are queued before
//! its acknowledgement. The checks run in the spec's order; the machine
//! makes those it owns, and the rest are made here first (the channel
//! access of §9.3 steps 2 and 3) or in its last check (the rate limit of
//! step 5, and the ICE provider's failure, 0028 *Egress*).

use std::collections::HashMap;

use ofscp_core::wire::{CallScope, CallSession, IceServer, SessionId, SignalPeer};
use ofscp_core::ws::{
    CallJoin, CallRef, CallSignal, CallSignalEvent, CallTarget, CallUpdate, CallUpdated, Event,
};
use ofscp_core::{Actor, LocalId};
use serde::de::DeserializeOwned;
use tokio::time::Instant;

use super::hub::{CallHub, ICE_RETRY_AFTER_SECS, ws_error};
use super::sfu::SfuRefused;
use super::{
    Admission, CallError, Calls, ChannelAccess, FreshIds, JoinKind, JoinRequest, RingCheck,
    SignalRoute, Unavailable,
};
use crate::db::doc::new_id;
use crate::ws::ConnId;
use crate::ws::protocol::{Command, WsError};

/// The call commands this module runs.
pub const CALL_COMMANDS: &[&str] = &[
    "call.join",
    "call.leave",
    "call.update",
    "call.signal",
    "call.decline",
];

/// Seconds a client waits after a check that could not be made.
const UNAVAILABLE_RETRY_SECS: u64 = 1;

/// Who sent a command, and on which connection.
#[derive(Debug, Clone, Copy)]
pub struct Sender<'a> {
    /// The authenticated actor.
    pub actor: &'a Actor,
    /// Its connection.
    pub conn: ConnId,
}

impl CallHub {
    /// Run the call command `cmd` from `from`.
    pub async fn command(&self, from: Sender<'_>, cmd: &Command) {
        let outcome = match cmd.kind.as_str() {
            "call.join" => self.join(from, cmd).await,
            "call.leave" => self.leave(from, cmd),
            "call.update" => self.update(from, cmd),
            "call.signal" => self.signal(from, cmd),
            "call.decline" => self.decline(from, cmd),
            _ => Ok(()),
        };
        if let Err(e) = outcome {
            self.send_error(from.conn, &cmd.id, &e);
        }
    }

    /// `call.join` (§9.3).
    async fn join(&self, from: Sender<'_>, cmd: &Command) -> Result<(), WsError> {
        let join: CallJoin = decode(cmd)?;
        // Read before the access check: if an access change reaches the
        // follower between the check and the commit, the follower's
        // re-check may not see this participant yet, so the join asks for
        // one (§9.3, security requirement 5).
        let epoch = self.access_epoch();
        // Registered before the channel is read: a `callLimit` change that
        // lands after the read is kept for this join (`call_limit.rs`).
        let limit_read = match &join.target {
            CallTarget::Channel {
                group_id,
                channel_id,
            } => Some(self.book().read_limit(group_id, channel_id)),
            CallTarget::Direct { .. } => None,
        };
        let mut admission = match &join.target {
            CallTarget::Channel {
                group_id,
                channel_id,
            } => Admission::Channel {
                group_id: group_id.clone(),
                channel_id: channel_id.clone(),
                access: self
                    .groups
                    .call_join_access(from.actor, group_id.as_str(), channel_id.as_str())
                    .await
                    .map_err(unavailable)?,
            },
            // §9.7: the ring check, unless the joiner is a party of the
            // conversation's call here (then it does not apply). Anyone
            // else is checked whether or not there is a call.
            CallTarget::Direct { dm_id, to } => Admission::Direct {
                dm_id: dm_id.clone(),
                ring: self.ring_check(from.actor, dm_id, to.as_ref()).await?,
            },
        };
        let ids = fresh_ids()?;
        // Minted before the lock (it may be a network call), and only for a
        // join that can be admitted; the last check below refuses the join
        // if minting failed, after every check the spec orders.
        let admissible = matches!(
            admission,
            Admission::Channel {
                access: ChannelAccess::Allowed { .. },
                ..
            } | Admission::Direct {
                ring: RingCheck::Unchecked | RingCheck::Callee(_),
                ..
            }
        );
        // A mint costs the ICE provider a request, so the actor's token is
        // taken before it: a rate-limited actor mints nothing, and a join
        // refused after minting has still spent its token. The outcome is
        // reported in the last check, in the spec's order (0028, *Rate
        // limits*).
        let early_token = admissible.then(|| self.actor_limits.take(from.actor, Instant::now()));
        // A join that would ring needs a ring token too (§9.9). It is
        // looked at, not taken, before the mint, so a caller out of rings
        // mints nothing; it is taken in the last check, once the join is
        // known to ring (0028, *Rate limits*).
        let ring_peek = match &admission {
            Admission::Direct {
                ring: RingCheck::Callee(_),
                ..
            } => Some(self.peek_ring(from.actor)),
            _ => None,
        };
        let mut minted = Unkept::new(self);
        if let (Some(Ok(())), None | Some(Ok(()))) = (&early_token, &ring_peek) {
            match self.mint(&ids.session).await {
                Ok(servers) => minted.arm(servers),
                Err(e) => tracing::warn!(error = %e, "minting a call session's iceServers failed"),
            }
        }
        let resume = join.resume.clone();
        // The credentials of the session a resume names, if it is live.
        let kept = resume
            .as_ref()
            .and_then(|s| Some((s.clone(), self.servers_of(s)?)));
        // If the call the ring check was skipped for has ended since, check
        // now (once: a check made is right whether or not a call has
        // started since, which the machine then joins instead).
        let mut calls = loop {
            if let Some(calls) = self.lock_checked(from.actor, &admission) {
                break calls;
            }
            if let (CallTarget::Direct { dm_id, to }, Admission::Direct { ring, .. }) =
                (&join.target, &mut admission)
            {
                *ring = self.ring_check_now(from.actor, dm_id, to.as_ref()).await?;
            }
        };
        let now = self.now();
        if let (
            Some(read),
            Admission::Channel {
                access: ChannelAccess::Allowed { call_limit, .. },
                ..
            },
        ) = (&limit_read, &mut admission)
        {
            *call_limit = read.resolve(*call_limit);
        }
        let req = JoinRequest {
            actor: from.actor.clone(),
            conn: from.conn,
            admission,
            flags: (&join).into(),
            resume,
        };
        let has_minted = minted.is_armed();
        let (fresh_call, fresh_session) = (ids.call.clone(), ids.session.clone());
        let joined = calls.join(req, ids, now, |plan| {
            early_token
                .unwrap_or_else(|| self.actor_limits.take(from.actor, Instant::now()))
                .map_err(|retry_after_secs| CallError::TooManyRequests { retry_after_secs })?;
            // §9.9: a join that would ring takes the caller's ring token
            // too; one found missing before the mint is refused as such.
            if let JoinKind::Ring { .. } = plan.kind {
                if let Some(Err(e)) = ring_peek {
                    return Err(e);
                }
                self.take_ring(from.actor)?;
            }
            let resumes_kept = plan.kind == JoinKind::Resume && kept.is_some();
            if !(resumes_kept || has_minted) {
                return Err(CallError::ServiceUnavailable {
                    retry_after_secs: ICE_RETRY_AFTER_SECS,
                    cause: Unavailable::Relay,
                });
            }
            // Last: an admission reserves the joiner's share (0028,
            // *Egress*, "Where these refusals sit").
            self.admit_receiver(plan, &fresh_call, &fresh_session)
        });
        let joined = match joined {
            Ok(joined) => joined,
            Err(e) => {
                drop(calls);
                // `minted` revokes what it holds as it drops.
                return Err(ws_error(e, join_refusal(e)));
            }
        };
        // A resume keeps its session and the credentials it already holds;
        // the ones minted for a fresh session go back (`minted` revokes
        // them as it drops).
        let ice_servers = match kept.filter(|(s, _)| *s == joined.session) {
            Some((_, kept)) => kept,
            None => {
                let servers = minted.disarm();
                self.keep_servers(joined.session.clone(), servers.clone());
                servers
            }
        };
        self.apply(joined.effects, &HashMap::new());
        let stale = self.access_epoch() != epoch;
        let group = match &joined.call.scope {
            CallScope::Channel { group_id, .. } => Some(group_id.clone()),
            CallScope::Direct { .. } => None,
        };
        if let Some(ws) = self.ws() {
            let ack = Event::CallJoined(CallSession {
                call: joined.call,
                session: joined.session,
                ice_servers,
            });
            self.send(&ws, from.conn, &ack, Some(&cmd.id));
        }
        drop(calls);
        if let (true, Some(group)) = (stale, group) {
            self.recheck_later(group);
        }
        Ok(())
    }

    /// The book's lock for `actor`'s join with `admission`, unless it is a
    /// direct call's whose ring check was skipped for a call `actor` is no
    /// longer a party of, since it ended (`None`: make the check first).
    fn lock_checked(
        &self,
        actor: &Actor,
        admission: &Admission,
    ) -> Option<std::sync::MutexGuard<'_, Calls>> {
        let calls = self.book().lock();
        match admission {
            Admission::Direct {
                dm_id,
                ring: RingCheck::Unchecked,
            } if !calls.is_direct_party(dm_id, actor) => None,
            _ => Some(calls),
        }
    }

    /// `call.leave` (§9.3).
    fn leave(&self, from: Sender<'_>, cmd: &Command) -> Result<(), WsError> {
        let CallRef { call } = decode(cmd)?;
        let now = self.now();
        let mut calls = self.book().lock();
        let effects = calls
            .leave(from.actor, from.conn, &call, now)
            .map_err(|e| ws_error(e, "you are not in that call on this connection"))?;
        self.apply(effects, &HashMap::new());
        self.ack(from.conn, &Event::CallLeft(CallRef { call }), cmd);
        drop(calls);
        Ok(())
    }

    /// `call.update` (§9.5). The per-actor rate limit is checked once the
    /// command parses, before the call: §9.9 names the limit but not its
    /// place among §9.5's refusals, and counting a refused update keeps a
    /// client from flooding refusals too.
    fn update(&self, from: Sender<'_>, cmd: &Command) -> Result<(), WsError> {
        let update: CallUpdate = decode(cmd)?;
        self.limit(from.actor)?;
        let mut calls = self.book().lock();
        let updated = calls
            .update(from.actor, from.conn, &update)
            .map_err(|e| ws_error(e, update_refusal(e)))?;
        self.apply(updated.effects, &HashMap::new());
        let ack = Event::CallUpdated(CallUpdated {
            call: update.call,
            participant: updated.participant,
        });
        self.ack(from.conn, &ack, cmd);
        drop(calls);
        Ok(())
    }

    /// `call.decline` (§9.7), rate limited as `call.update` is.
    fn decline(&self, from: Sender<'_>, cmd: &Command) -> Result<(), WsError> {
        let CallRef { call } = decode(cmd)?;
        self.limit(from.actor)?;
        let now = self.now();
        let mut calls = self.book().lock();
        let effects = calls
            .decline(from.actor, &call, now)
            .map_err(|e| ws_error(e, "no call is ringing you with that id"))?;
        self.apply(effects, &HashMap::new());
        self.ack(from.conn, &Event::CallDeclined(CallRef { call }), cmd);
        drop(calls);
        Ok(())
    }

    /// `call.signal` (§9.4): relayed to the one connection its addressee is
    /// bound to, unacknowledged. The size and rate limits were applied when
    /// the frame was read (`conn.rs`, [`super::limits`]).
    fn signal(&self, from: Sender<'_>, cmd: &Command) -> Result<(), WsError> {
        let signal: CallSignal = decode(cmd)?;
        let calls = self.book().lock();
        let route = calls
            .route_signal(from.actor, from.conn, &signal.call, &signal.to)
            .map_err(|e| ws_error(e, "no such call or participant for this connection"))?;
        match route {
            SignalRoute::Peer {
                conn,
                from: session,
                from_user,
            } => {
                if let Some(ws) = self.ws() {
                    let event = Event::CallSignal(CallSignalEvent {
                        call: signal.call,
                        from: SignalPeer::Session(session),
                        from_user: Some(from_user),
                        signal: signal.signal,
                    });
                    self.send(&ws, conn, &event, None);
                }
            }
            // To the forwarding unit, under the lock: the sender enters its
            // roster with its state as it stands, before any later step
            // can change it (0028, *How it forwards*). The policy offers
            // `sfu` only when there is a forwarding unit, so `None` is a
            // call no unit serves: answered as for no such peer.
            SignalRoute::Sfu { from } => match self.sfu() {
                Some(sfu) => {
                    sfu.signal(&signal.call, &from, signal.signal)
                        .map_err(|e| match e {
                            SfuRefused::Busy => ws_error(
                                CallError::ServiceUnavailable {
                                    retry_after_secs: UNAVAILABLE_RETRY_SECS,
                                    cause: Unavailable::Busy,
                                },
                                "the forwarding unit is busy; send it again",
                            ),
                            // §9.4: `bad_request` for a malformed message;
                            // 0028, *Limits and abuse*.
                            SfuRefused::Offer(e) => WsError::bad_request(e.to_string()),
                        })?
                }
                None => return Err(WsError::not_found("this call has no forwarding unit")),
            },
            // The addressee is suspended: dropped (§9.4).
            SignalRoute::Dropped => {}
        }
        drop(calls);
        Ok(())
    }

    /// Take a token from `actor`'s join, update and decline bucket.
    fn limit(&self, actor: &Actor) -> Result<(), WsError> {
        self.actor_limits
            .take(actor, Instant::now())
            .map_err(|retry_after_secs| {
                ws_error(
                    CallError::TooManyRequests { retry_after_secs },
                    "too many call commands; slow down",
                )
            })
    }

    /// Send the acknowledgement `event` of `cmd` to `conn`.
    fn ack(&self, conn: ConnId, event: &Event, cmd: &Command) {
        if let Some(ws) = self.ws() {
            self.send(&ws, conn, event, Some(&cmd.id));
        }
    }
}

/// `cmd`'s data as `T`, or `bad_request` (§7.1).
fn decode<T: DeserializeOwned>(cmd: &Command) -> Result<T, WsError> {
    serde_json::from_value(cmd.data.clone())
        .map_err(|e| WsError::bad_request(format!("{}: {e}", cmd.kind)))
}

/// Fresh ids for a step that may start a call or create a participation.
pub(super) fn fresh_ids() -> Result<FreshIds, WsError> {
    let id = |prefix| new_id(prefix).map_err(unavailable);
    let call = LocalId::new(&id("call_")?).map_err(|_| internal())?;
    let session = SessionId::new(&id("cps_")?).map_err(|_| internal())?;
    Ok(FreshIds { call, session })
}

fn internal() -> WsError {
    WsError::internal("an id could not be minted")
}

/// A check that could not be made answers `service_unavailable`.
fn unavailable(e: impl std::fmt::Display) -> WsError {
    tracing::warn!(error = %e, "a call access check could not be made");
    WsError::service_unavailable("the provider is unavailable; retry", UNAVAILABLE_RETRY_SECS)
}

/// The message of a refused join.
fn join_refusal(e: CallError) -> &'static str {
    match e {
        CallError::BadRequest => "that channel is not a call channel, or the join is malformed",
        CallError::NotFound => "no such channel or conversation",
        CallError::Forbidden => "you may not join this channel's call",
        // The same words as a refused DM, whichever rule refused it
        // (§6.8 *What the blocked actor can observe*).
        CallError::DmRefused => "refused by the recipient",
        CallError::DmRequestPending => "a message request is pending",
        CallError::CallFull => "the call is full",
        CallError::TooManyRequests { .. } => "too many call commands; slow down",
        CallError::ServiceUnavailable { cause, .. } => match cause {
            Unavailable::Relay => "the call's relay servers are unavailable; retry",
            Unavailable::Busy | Unavailable::Starting => "the provider is unavailable; retry",
            Unavailable::Egress => "the provider's call capacity is in use; retry later",
            Unavailable::MonthlyCeiling => {
                "the provider's monthly call capacity is used up; new joins are refused until \
                 next month (UTC)"
            }
        },
        CallError::VideoLimit | CallError::Conflict => "the join was refused",
    }
}

/// The message of a refused update.
fn update_refusal(e: CallError) -> &'static str {
    match e {
        CallError::BadRequest => "deafened needs muted",
        CallError::NotFound => "you are not in that call on this connection",
        CallError::VideoLimit => "the call is at its video-track limit",
        _ => "the update was refused",
    }
}

/// Credentials minted for a join and not yet kept: revoked when dropped,
/// so a join refused, superseded by a resume, or cancelled with its
/// connection (the worker aborted mid-join) leaves none live (§9.9).
struct Unkept<'a> {
    hub: &'a CallHub,
    servers: Option<Vec<IceServer>>,
}

impl<'a> Unkept<'a> {
    fn new(hub: &'a CallHub) -> Self {
        Self { hub, servers: None }
    }

    fn arm(&mut self, servers: Vec<IceServer>) {
        self.servers = Some(servers);
    }

    fn is_armed(&self) -> bool {
        self.servers.is_some()
    }

    /// Hand the credentials over to be kept; none, if nothing was minted.
    fn disarm(&mut self) -> Vec<IceServer> {
        self.servers.take().unwrap_or_default()
    }
}

impl Drop for Unkept<'_> {
    fn drop(&mut self) {
        if let Some(servers) = self.servers.take() {
            self.hub.revoke(servers);
        }
    }
}
