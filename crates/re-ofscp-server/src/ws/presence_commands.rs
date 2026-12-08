//! The presence commands of an authenticated connection (spec §7.5), run
//! in order on its command worker (docs/decisions/0037).
//!
//! * `presence.subscribe`: the users this provider serves are subscribed
//!   and acknowledged with `presence.subscribed`, each then sent a
//!   `presence.update` snapshot; every other listed user (another
//!   provider's, or an unknown, disabled or invalid local handle: exactly
//!   the subjects `GET /api/users/{userRef}/presence` answers `404`) is
//!   refused in one `not_found` error naming them, as listed, in
//!   `details.users`. An entry that is not a `UserRef` (`handle@domain`)
//!   fails the schema: `bad_request`. The presence subscription cap
//!   (lost-conn/ofscp#66) counts only accepted users not already
//!   subscribed, each actor once, all or none; past it the one answer is
//!   `subscription_limit`.
//! * `presence.unsubscribe`: dropped, and acknowledged with
//!   `presence.unsubscribed`.
//! * `presence.set`: `PUT /api/me/presence` over the WebSocket, through
//!   the same [`crate::profiles::Profiles::set_presence`]. §7.5 defines no
//!   acknowledgement for it: success is silent (the actor's own
//!   connections see the change if they subscribe to themselves), and a
//!   refusal is an `error` carrying the command's id.

use std::collections::HashSet;
use std::sync::Arc;

use futures_util::StreamExt as _;
use ofscp_core::ws::PresenceUsersAck;
use re_ofscp_types::profile::PresenceUpdate;
use re_ofscp_types::{Actor, is_valid_handle};
use serde::Deserialize;
use serde_json::json;

use super::commands::Session;
use super::protocol::{self, Command, MAX_ID_LEN, WsError};
use super::registry::OverCap;
use crate::profiles::{Profiles, SetPresenceError};

/// The commands this module runs.
pub const PRESENCE_COMMANDS: &[&str] =
    &["presence.subscribe", "presence.unsubscribe", "presence.set"];

/// Snapshots computed at once for one `presence.subscribe`.
const SNAPSHOT_CONCURRENCY: usize = 8;

/// The data of `presence.subscribe` and `presence.unsubscribe`. Entries
/// are read as strings, then each checked against the `UserRef` schema
/// ([`is_user_ref`]), so a malformed entry gets the schema's
/// `bad_request` (§7.1) with a message naming it.
#[derive(Deserialize)]
struct Users {
    users: Vec<String>,
}

/// The users a command lists, or the `bad_request` for a list that does
/// not match its schema (§7.1 *WebSocket message types*): not an array of
/// strings, empty, or holding an entry that is not a `UserRef`
/// (`handle@domain`, `defs/identity.json`).
fn users(cmd: &Command) -> Result<Vec<String>, WsError> {
    let parsed = serde_json::from_value::<Users>(cmd.data.clone()).map_err(|_| {
        WsError::bad_request(format!("{} needs users, an array of actors", cmd.kind))
    })?;
    if parsed.users.is_empty() {
        return Err(WsError::bad_request("users must not be empty"));
    }
    if let Some(i) = parsed.users.iter().position(|u| !is_user_ref(u)) {
        return Err(WsError::bad_request(format!(
            "users[{i}] is not an actor handle@domain"
        )));
    }
    Ok(parsed.users)
}

/// Whether `entry` matches the `UserRef` schema pattern,
/// `^[a-z0-9_-]{3,32}@[a-z0-9.-]+(:[0-9]{1,5})?$`. It is looser than a
/// canonical actor (§2.2): `bob@b.com.` and `bob@b.com:443` match it.
fn is_user_ref(entry: &str) -> bool {
    let Some((handle, domain)) = entry.split_once('@') else {
        return false;
    };
    let (host, port) = match domain.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (domain, None),
    };
    let host_ok = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
    let port_ok =
        port.is_none_or(|p| (1..=5).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()));
    is_valid_handle(handle) && host_ok && port_ok
}

/// How many distinct entries `listed` holds, compared exactly, with no
/// canonicalization: what the early refusal of an oversized
/// `presence.subscribe` counts (§7.5, lost-conn/ofscp#66).
fn distinct_entries(listed: &[String]) -> usize {
    listed.iter().collect::<HashSet<_>>().len()
}

/// The listed users, each converted to its canonical actor (§2.2) with
/// its first entry as listed, deduplicated in order (two spellings of one
/// actor are one user); and, as listed, the entries that match the schema
/// but name no actor (a host that is not a valid DNS name, a bad port).
fn resolve(listed: Vec<String>) -> (Vec<(Actor, String)>, Vec<String>) {
    let mut seen = HashSet::new();
    let mut actors = Vec::new();
    let mut malformed = Vec::new();
    for entry in listed {
        match Actor::canonicalize(&entry)
            .ok()
            .filter(|_| entry.len() <= MAX_ID_LEN)
        {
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

    /// The profiles presence is read from, or `None` having answered `cmd`
    /// `service_unavailable` (they are gone: the provider is shutting
    /// down). Every command gets an answer (§7.1).
    fn presence_profiles(&self, cmd: &Command) -> Option<Arc<Profiles>> {
        let profiles = self.hub.profiles();
        if profiles.is_none() {
            let e = WsError::service_unavailable("presence is not available; retry shortly", 5);
            self.error(&cmd.id, &e);
        }
        profiles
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
        let listed = match users(cmd) {
            Ok(u) => u,
            Err(e) => return self.error(&cmd.id, &e),
        };
        // More distinct entries than the whole cap: the answer is the
        // limit, before resolving anyone (§7.5 *Oversized
        // `presence.subscribe`*, lost-conn/ofscp#66). Entries are compared
        // as strings, so two spellings of one actor count twice here.
        if distinct_entries(&listed) > hub.registry.limits().max_presence_subscriptions {
            return self.presence_over_cap(&cmd.id);
        }
        let Some(profiles) = self.presence_profiles(cmd) else {
            return;
        };
        let (actors, mut refused) = resolve(listed);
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
                Ok(Some(_)) => accepted.push((actor, entry)),
                Ok(None) => refused.push(entry),
                Err(e) => {
                    tracing::warn!(conn = %self.id, subject = %actor, error = %e, "presence subject lookup failed");
                    unavailable.push(entry);
                }
            }
        }
        if !accepted.is_empty() {
            let subjects: Vec<Actor> = accepted.iter().map(|(a, _)| a.clone()).collect();
            let now = hub.now();
            let ack = || {
                let data = serde_json::to_value(PresenceUsersAck {
                    users: subjects.clone(),
                })
                .unwrap_or_else(|_| json!({"users": []}));
                protocol::event("presence.subscribed", Some(&cmd.id), data, now).into()
            };
            // All or nothing: only accepted users not already subscribed
            // count (§7.5 *Presence subscription cap*).
            match hub.registry.subscribe_presence(self.id, &subjects, ack) {
                Some(Ok(())) => {}
                // Nothing subscribed; the one answer is the limit, with no
                // `not_found` for the refused.
                Some(Err(OverCap)) => return self.presence_over_cap(&cmd.id),
                // The connection is gone.
                None => return,
            }
            self.snapshots(&profiles, &accepted, &mut unavailable).await;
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

    /// Send the initial `presence.update` of each of `subjects` (each with
    /// its entry as listed); the entries of those that could not be read
    /// are added to `unavailable`, as listed (they stay subscribed: their
    /// next change reaches the client).
    async fn snapshots(
        &self,
        profiles: &Profiles,
        subjects: &[(Actor, String)],
        unavailable: &mut Vec<String>,
    ) {
        let failed = std::sync::Mutex::new(Vec::new());
        futures_util::stream::iter(subjects)
            .for_each_concurrent(SNAPSHOT_CONCURRENCY, |(subject, entry)| {
                let failed = &failed;
                async move {
                    if let Err(e) = self
                        .hub
                        .presence_snapshot(profiles, self.id, &self.actor, subject)
                        .await
                    {
                        tracing::warn!(conn = %self.id, subject = %subject, error = %e, "presence snapshot failed");
                        failed
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push(entry.clone());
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
        let actors: Vec<Actor> = resolve(listed)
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
        if !self.actor.is_local_to(&hub.local) {
            let e = WsError::forbidden("presence.set is for this provider's own users");
            return self.error(&cmd.id, &e);
        }
        let Some(profiles) = self.presence_profiles(cmd) else {
            return;
        };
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
    fn users_resolve_to_distinct_canonical_actors_and_the_rest_are_kept_as_listed() {
        let listed = [
            "jane@a.com",
            "jane@a.com.",
            "jane@a.com:443",
            "bob@b.com",
            "bob@a..com",
            "bob@a.com:0443",
        ];
        let (actors, malformed) = resolve(listed.map(str::to_owned).to_vec());
        let names: Vec<(String, String)> = actors
            .iter()
            .map(|(a, entry)| (a.to_string(), entry.clone()))
            .collect();
        assert_eq!(
            names,
            [
                ("jane@a.com".to_owned(), "jane@a.com".to_owned()),
                ("bob@b.com".to_owned(), "bob@b.com".to_owned())
            ]
        );
        assert_eq!(malformed, ["bob@a..com", "bob@a.com:0443"]);
        let long = format!("jane@{}.com", "a".repeat(MAX_ID_LEN));
        assert_eq!(resolve(vec![long.clone()]).1, [long]);
    }

    #[test]
    fn entries_are_checked_against_the_user_ref_pattern() {
        for ok in [
            "jane@a.com",
            "jane@a.com.",
            "jane@a.com:443",
            "j_n-1@a-b.c:8443",
            "bob@a..com",
        ] {
            assert!(is_user_ref(ok), "{ok}");
        }
        for bad in [
            "jane",
            "https://a.com/api/users/jane",
            "jane@A.COM",
            "Jane@a.com",
            "jo@a.com",
            "jane@",
            "jane@a.com:",
            "jane@a.com:123456",
            "jane@a.com:44:3",
            "jane@a@b.com",
            "not a handle",
            "",
        ] {
            assert!(!is_user_ref(bad), "{bad}");
        }
    }

    #[test]
    fn the_early_count_compares_entries_exactly() {
        let listed = ["bob@b.com", "bob@b.com.", "bob@b.com", "bob@b.com:443"];
        assert_eq!(distinct_entries(&listed.map(str::to_owned)), 3);
    }
}
