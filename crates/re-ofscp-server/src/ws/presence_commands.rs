//! The presence commands of an authenticated connection (spec §7.5), run
//! in order on its command worker (docs/decisions/0037).
//!
//! * `presence.subscribe`: the users this provider serves are subscribed
//!   and acknowledged with `presence.subscribed`, each then sent a
//!   `presence.update` snapshot; every other listed user (another
//!   provider's, or an unknown, disabled or invalid local handle: exactly
//!   the subjects `GET /api/users/{userRef}/presence` answers `404`) is
//!   refused in one `not_found` error naming them in `details.users`.
//!   The presence subscription cap counts only accepted users, all or
//!   none; past it the one answer is `subscription_limit`.
//! * `presence.unsubscribe`: dropped, and acknowledged with
//!   `presence.unsubscribed`.
//! * `presence.set`: `PUT /api/me/presence` over the WebSocket, through
//!   the same [`crate::profiles::Profiles::set_presence`]. §7.5 defines no
//!   acknowledgement for it: success is silent (the actor's own
//!   connections see the change if they subscribe to themselves), and a
//!   refusal is an `error` carrying the command's id.

use std::collections::HashSet;

use futures_util::StreamExt as _;
use ofscp_core::ws::PresenceUsersAck;
use re_ofscp_types::Actor;
use re_ofscp_types::profile::PresenceUpdate;
use serde::Deserialize;
use serde_json::json;

use super::commands::Session;
use super::protocol::{self, Command, MAX_ID_LEN, WsError};
use super::registry::OverCap;
use crate::profiles::SetPresenceError;
use crate::profiles::user_ref::resolve_actor;

/// The commands this module runs.
pub const PRESENCE_COMMANDS: &[&str] =
    &["presence.subscribe", "presence.unsubscribe", "presence.set"];

/// Snapshots computed at once for one `presence.subscribe`.
const SNAPSHOT_CONCURRENCY: usize = 8;

/// The data of `presence.subscribe` and `presence.unsubscribe`. Entries
/// are read as strings, not actors, so that one malformed entry is
/// refused on its own (`not_found`, §7.5) rather than failing the command.
#[derive(Deserialize)]
struct Users {
    users: Vec<String>,
}

/// The users a command lists, or the `bad_request` for a malformed list.
fn users(cmd: &Command) -> Result<Vec<String>, WsError> {
    let parsed = serde_json::from_value::<Users>(cmd.data.clone()).map_err(|_| {
        WsError::bad_request(format!("{} needs users, an array of actors", cmd.kind))
    })?;
    if parsed.users.is_empty() {
        return Err(WsError::bad_request("users must not be empty"));
    }
    Ok(parsed.users)
}

/// The listed users, each as the actor it names (§2.2) with its first
/// entry as listed, deduplicated in order; and, as listed, the entries
/// that name no actor.
fn resolve(
    listed: Vec<String>,
    home: &re_ofscp_types::Authority,
) -> (Vec<(Actor, String)>, Vec<String>) {
    let mut seen = HashSet::new();
    let mut actors = Vec::new();
    let mut malformed = Vec::new();
    for entry in listed {
        match resolve_actor(&entry, home).filter(|_| entry.len() <= MAX_ID_LEN) {
            Some(actor) => {
                if seen.insert(actor.clone()) {
                    actors.push((actor, entry));
                }
            }
            None => malformed.push(entry),
        }
    }
    (actors, malformed)
}

impl Session {
    /// Answer a `presence.subscribe` that would pass the cap.
    fn presence_over_cap(&self, correlation: &str) {
        let cap = self.hub.registry.limits().max_presence_subscriptions;
        let e = WsError::subscription_limit(format!(
            "at most {cap} presence subscriptions per connection"
        ));
        self.error(correlation, &e);
    }

    /// Run one of the [`PRESENCE_COMMANDS`].
    pub(super) async fn presence_command(&self, cmd: &Command) {
        match cmd.kind.as_str() {
            "presence.subscribe" => self.presence_subscribe(cmd).await,
            "presence.unsubscribe" => self.presence_unsubscribe(cmd),
            "presence.set" => self.presence_set(cmd).await,
            _ => {}
        }
    }

    async fn presence_subscribe(&self, cmd: &Command) {
        let hub = &self.hub;
        let Some(profiles) = hub.profiles() else {
            return;
        };
        let listed = match users(cmd) {
            Ok(u) => u,
            Err(e) => return self.error(&cmd.id, &e),
        };
        let (actors, mut refused) = resolve(listed, &hub.local);
        // More distinct users than the whole cap could not fit even if all
        // were accepted: the answer is the limit, before any lookup (as
        // for channels, lost-conn/ofscp#29).
        if actors.len() > hub.registry.limits().max_presence_subscriptions {
            return self.presence_over_cap(&cmd.id);
        }
        let mut accepted = Vec::with_capacity(actors.len());
        let mut unavailable = Vec::new();
        // The subjects §6.1 serves: hosted here, and active. A refusal
        // names an entry as listed, so the client can match it.
        for (actor, entry) in actors {
            if !actor.is_local_to(&hub.local) {
                refused.push(entry);
                continue;
            }
            match profiles.hosted_subject(actor.handle()).await {
                Ok(Some(_)) => accepted.push(actor),
                Ok(None) => refused.push(entry),
                Err(e) => {
                    tracing::warn!(conn = %self.id, subject = %actor, error = %e, "presence subject lookup failed");
                    unavailable.push(entry);
                }
            }
        }
        if !accepted.is_empty() {
            let now = hub.now();
            let ack = || {
                let data = serde_json::to_value(PresenceUsersAck {
                    users: accepted.clone(),
                })
                .unwrap_or_else(|_| json!({"users": []}));
                protocol::event("presence.subscribed", Some(&cmd.id), data, now).into()
            };
            match hub.registry.subscribe_presence(self.id, &accepted, ack) {
                Some(Ok(())) => {}
                // Nothing subscribed; the one answer is the limit.
                Some(Err(OverCap)) => return self.presence_over_cap(&cmd.id),
                // The connection is gone.
                None => return,
            }
            self.snapshots(&accepted, &mut unavailable).await;
        }
        if !refused.is_empty() {
            let e = WsError::not_found("no such user on this provider")
                .with_detail("users", json!(refused));
            self.error(&cmd.id, &e);
        }
        if !unavailable.is_empty() {
            let e = WsError::service_unavailable("presence could not be read; retry shortly", 5)
                .with_detail("users", json!(unavailable));
            self.error(&cmd.id, &e);
        }
    }

    /// Send the initial `presence.update` of each of `subjects`; those
    /// that could not be read are added to `unavailable` (they stay
    /// subscribed: their next change reaches the client).
    async fn snapshots(&self, subjects: &[Actor], unavailable: &mut Vec<String>) {
        let failed = std::sync::Mutex::new(Vec::new());
        futures_util::stream::iter(subjects.to_vec())
            .for_each_concurrent(SNAPSHOT_CONCURRENCY, |subject| {
                let failed = &failed;
                async move {
                    if let Err(e) = self
                        .hub
                        .presence_snapshot(self.id, &self.actor, &subject)
                        .await
                    {
                        tracing::warn!(conn = %self.id, subject = %subject, error = %e, "presence snapshot failed");
                        failed
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push(subject.to_string());
                    }
                }
            })
            .await;
        unavailable.extend(
            failed
                .into_inner()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
    }

    /// `presence.unsubscribe`: drop the subscriptions and acknowledge with
    /// `presence.unsubscribed` naming every listed user that names an
    /// actor, subscribed or not, so it is idempotent. An entry that names
    /// no actor cannot be subscribed, and is left out.
    fn presence_unsubscribe(&self, cmd: &Command) {
        let hub = &self.hub;
        let listed = match users(cmd) {
            Ok(u) => u,
            Err(e) => return self.error(&cmd.id, &e),
        };
        let actors: Vec<Actor> = resolve(listed, &hub.local)
            .0
            .into_iter()
            .map(|(actor, _)| actor)
            .collect();
        hub.registry.unsubscribe_presence(self.id, &actors);
        let data = serde_json::to_value(PresenceUsersAck { users: actors })
            .unwrap_or_else(|_| json!({"users": []}));
        self.send(protocol::event(
            "presence.unsubscribed",
            Some(&cmd.id),
            data,
            hub.now(),
        ));
    }

    /// `presence.set`: replace the actor's presence, as `PUT
    /// /api/me/presence` does. A remote actor has no presence here (it is
    /// a local-account operation, §6.4): `forbidden`.
    async fn presence_set(&self, cmd: &Command) {
        let hub = &self.hub;
        let Some(profiles) = hub.profiles() else {
            return;
        };
        if !self.actor.is_local_to(&hub.local) {
            let e = WsError::forbidden("presence.set is for this provider's own users");
            return self.error(&cmd.id, &e);
        }
        let update = match serde_json::from_value::<PresenceUpdate>(cmd.data.clone()) {
            Ok(u) => u,
            Err(e) => {
                let e = WsError::bad_request(format!(
                    "presence.set data does not match its schema (availability is online, away or dnd): {e}"
                ));
                return self.error(&cmd.id, &e);
            }
        };
        match profiles.set_presence(&self.actor, &update, hub.now()).await {
            Ok(_) => {}
            Err(SetPresenceError::Invalid(e)) => {
                self.error(&cmd.id, &WsError::bad_request(e.0));
            }
            Err(SetPresenceError::Db(e)) => {
                tracing::error!(conn = %self.id, error = %e, "presence.set failed");
                let e = WsError::service_unavailable("presence could not be saved; retry", 1);
                self.error(&cmd.id, &e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn users_resolve_to_distinct_actors_and_the_rest_are_kept_as_listed() {
        let home = re_ofscp_types::Authority::parse_canonical("a.com").unwrap();
        let listed = [
            "jane",
            "jane@a.com",
            "https://a.com/api/users/jane",
            "bob@b.com",
            "no such",
            "",
        ];
        let (actors, malformed) = resolve(listed.map(str::to_owned).to_vec(), &home);
        let names: Vec<(String, String)> = actors
            .iter()
            .map(|(a, entry)| (a.to_string(), entry.clone()))
            .collect();
        assert_eq!(
            names,
            [
                ("jane@a.com".to_owned(), "jane".to_owned()),
                ("bob@b.com".to_owned(), "bob@b.com".to_owned())
            ]
        );
        assert_eq!(malformed, ["no such", ""]);
        let long = format!("jane@{}.com", "a".repeat(MAX_ID_LEN));
        assert_eq!(resolve(vec![long.clone()], &home).1, [long]);
    }
}
