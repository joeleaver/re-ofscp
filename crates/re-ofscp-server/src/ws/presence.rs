//! Real-time presence (spec §7.5): the `presence.update` fan-out, the
//! snapshot after `presence.subscribe`, and the connection-derived
//! online/offline (docs/decisions/0037).
//!
//! What a viewer sees is always computed by [`Profiles::presence_view`]
//! and [`Profiles::shown_to`], the code the REST presence endpoint (§6.4)
//! runs, so the two surfaces give one viewer the same value.
//!
//! **Ordering.** Every computation of a subject's presence, fan-out or
//! snapshot, takes that subject's *turn* and delivers before giving it
//! up, and reads the subject's state only once it holds the turn. Every
//! change is committed before the fan-out it triggers is requested. So
//! each connection receives one subject's updates in the order they were
//! computed, and the last one it receives reflects the subject's latest
//! state.
//!
//! **Coalescing.** A fan-out requested while another for the same subject
//! is still waiting for its turn adds nothing: the waiting one has not read
//! the state yet, so it will see this change too. At most one fan-out per
//! subject waits and one runs, and at most [`FANOUT_CONCURRENCY`] run at
//! once across subjects.
//!
//! **When.** A subject's presence is fanned out when it may have changed
//! for some viewer: `presence.set` and `PUT /api/me/presence`, a
//! successful `authenticate`, the end of the subject's last connection
//! (with `lastSeen` stored), `PUT /api/me/privacy`, a membership change
//! of the subject or of a viewer, a group deletion included (the
//! `sharedGroups` tier, through [`HubPresence`] as a membership listener),
//! the subject's account being disabled, and the periodic re-check
//! ([`Hub::recheck_forever`]). A subscriber whose view did not change is
//! sent nothing ([`super::registry::Registry::deliver_presence`]). A
//! subject that is no longer an active local user ends its subscriptions,
//! each viewer last seeing the uniform offline presence.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::time::Duration;

use ofscp_core::ws::PresenceChanged;
use re_ofscp_types::Actor;
use re_ofscp_types::profile::Presence;
use tokio::sync::Semaphore;

use super::Hub;
use super::protocol;
use super::registry::{ConnId, ShownPresence};
use crate::accounts::{Revocation, RevocationListener};
use crate::groups::MembershipListener;
use crate::privacy::Viewer;
use crate::profiles::{PresenceWatch, ProfileError, Profiles, hidden_presence};

/// The `presence.update` event type.
pub const PRESENCE_UPDATE: &str = "presence.update";

/// Fan-outs computed at once, across subjects.
pub const FANOUT_CONCURRENCY: usize = 16;

/// The waits before each retry of a fan-out whose presence or policy
/// could not be read. After the last, the viewers it could not evaluate
/// are sent the uniform offline presence (fail closed).
const FANOUT_BACKOFF: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(2)];

/// One subject's turn, and whether a fan-out for it is waiting.
#[derive(Debug, Default)]
struct Slot {
    turn: tokio::sync::Mutex<()>,
    queued: AtomicBool,
}

/// The presence state of a [`Hub`].
#[derive(Debug)]
pub(super) struct PresenceState {
    /// Where presence is read; attached once the profiles are built
    /// ([`Hub::attach_profiles`]). Weak: the profiles hold the hub (as
    /// their liveness and watcher).
    profiles: OnceLock<Weak<Profiles>>,
    /// The subjects being computed or waiting, each with its turn.
    slots: Mutex<HashMap<Actor, Arc<Slot>>>,
    /// Bounds the fan-outs computed at once.
    permits: Semaphore,
}

impl Default for PresenceState {
    fn default() -> Self {
        Self {
            profiles: OnceLock::new(),
            slots: Mutex::new(HashMap::new()),
            permits: Semaphore::new(FANOUT_CONCURRENCY),
        }
    }
}

impl PresenceState {
    /// `subject`'s slot, made if there is none.
    fn slot(&self, subject: &Actor) -> Arc<Slot> {
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        slots.entry(subject.clone()).or_default().clone()
    }

    /// Give back a slot from [`PresenceState::slot`], forgetting it once
    /// no one else holds it (clones are only made under the map's lock, so
    /// the count is exact there).
    fn give_back(&self, subject: &Actor, slot: Arc<Slot>) {
        drop(slot);
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        if slots
            .get(subject)
            .is_some_and(|s| Arc::strong_count(s) == 1)
        {
            slots.remove(subject);
        }
    }
}

/// Tells the hub when what a subject shows may have changed, for as long
/// as the hub lives:
///
/// * from the profiles ([`Profiles::set_presence`],
///   [`Profiles::privacy_changed`], [`Profiles::last_connection_ended`]);
/// * from the groups, as a [`MembershipListener`]: any membership change,
///   including every member of a deleted group, re-sends the member's own
///   presence and every presence they subscribe to (the `sharedGroups`
///   tier, §6.1);
/// * from the accounts, as a [`RevocationListener`]: a disabled account
///   (every key revoked) is no longer a subject, so its subscribers are
///   sent the hidden presence and their subscriptions to it end.
#[derive(Debug)]
pub struct HubPresence(pub Weak<Hub>);

impl PresenceWatch for HubPresence {
    fn presence_changed(&self, subject: &Actor) {
        if let Some(hub) = self.0.upgrade() {
            hub.presence_changed(subject);
        }
    }
}

impl MembershipListener for HubPresence {
    fn membership_changed(&self, _group_id: &str, actor: &Actor) {
        if let Some(hub) = self.0.upgrade() {
            hub.presence_viewer_changed(actor);
        }
    }
}

impl RevocationListener for HubPresence {
    fn revoked(&self, r: &Revocation) {
        // One key revoked changes nothing presence shows: the connections
        // it closes take the actor offline through their own close.
        if r.key_id.is_some() {
            return;
        }
        if let Some(hub) = self.0.upgrade()
            && let Ok(actor) = Actor::new(&r.handle, hub.local.clone())
        {
            hub.presence_changed(&actor);
        }
    }
}

impl Hub {
    /// Read presence from `profiles` from now on. Presence commands are
    /// answered as unsupported until this is done; it is done once.
    pub fn attach_profiles(&self, profiles: &Arc<Profiles>) {
        if self
            .presence
            .profiles
            .set(Arc::downgrade(profiles))
            .is_err()
        {
            tracing::warn!("presence is already attached to profiles; ignoring another");
        }
    }

    /// The profiles presence is read from, if attached and alive.
    pub(super) fn profiles(&self) -> Option<Arc<Profiles>> {
        self.presence.profiles.get().and_then(Weak::upgrade)
    }

    /// Whether the presence commands are supported.
    pub(super) fn presence_supported(&self) -> bool {
        self.presence.profiles.get().is_some()
    }

    /// `subject`'s presence may have changed for some viewer: fan it out
    /// in the background (see the module docs for ordering and
    /// coalescing). Only users this provider hosts have presence here.
    pub fn presence_changed(self: &Arc<Self>, subject: &Actor) {
        if !subject.is_local_to(&self.local) || !self.presence_supported() {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            tracing::error!(subject = %subject, "presence change outside a runtime; not fanned out");
            return;
        };
        let slot = self.presence.slot(subject);
        if slot.queued.swap(true, Ordering::SeqCst) {
            // One is waiting for its turn and will read this change.
            self.presence.give_back(subject, slot);
            return;
        }
        let hub = self.clone();
        let subject = subject.clone();
        runtime.spawn(async move {
            {
                let _turn = slot.turn.lock().await;
                // From here a new change needs a new fan-out: this one may
                // read the state before it.
                slot.queued.store(false, Ordering::SeqCst);
                hub.fan_out(&subject).await;
            }
            hub.presence.give_back(&subject, slot);
        });
    }

    /// Who `actor` shares groups with may have changed (a membership of
    /// theirs began, ended or changed, or a group of theirs was deleted):
    /// re-send their own presence and every presence they subscribe to
    /// (the `sharedGroups` tier, §6.1).
    pub(super) fn presence_viewer_changed(self: &Arc<Self>, actor: &Actor) {
        let mut subjects = self.registry.presence_subjects_of(actor);
        subjects.push(actor.clone());
        for subject in &subjects {
            self.presence_changed(subject);
        }
    }

    /// Re-send every subscribed subject's presence: the periodic backstop
    /// for visibility changes nobody reports.
    pub(super) fn presence_recheck_all(self: &Arc<Self>) {
        for subject in &self.registry.presence_subjects() {
            self.presence_changed(subject);
        }
    }

    /// Local `actor`'s last connection just ended: store `lastSeen` and
    /// fan out (in the background, so the connection's task ends now).
    pub(super) fn last_connection_ended(self: &Arc<Self>, actor: Actor) {
        let Some(profiles) = self.profiles() else {
            return;
        };
        let now = self.now();
        let spawned = tokio::runtime::Handle::try_current().map(|runtime| {
            runtime.spawn(async move {
                if let Err(e) = profiles.last_connection_ended(&actor, now).await {
                    tracing::warn!(actor = %actor, error = %e, "storing lastSeen failed");
                }
            })
        });
        if spawned.is_err() {
            tracing::error!("connection ended outside a runtime; lastSeen not stored");
        }
    }

    /// Fan `subject`'s presence out to its subscribers (holding its turn).
    async fn fan_out(&self, subject: &Actor) {
        let subscribers = self.registry.presence_subscribers(subject);
        if subscribers.is_empty() {
            return;
        }
        let Some(profiles) = self.profiles() else {
            return;
        };
        let Ok(_permit) = self.presence.permits.acquire().await else {
            return;
        };
        let conns: Vec<ConnId> = subscribers.iter().map(|(id, _)| *id).collect();
        let viewers: Vec<Actor> = subscribers
            .into_iter()
            .map(|(_, viewer)| viewer)
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        let mut result = self.show(&profiles, subject, &viewers).await;
        for wait in FANOUT_BACKOFF {
            if result.is_ok() {
                break;
            }
            tokio::time::sleep(wait).await;
            result = self.show(&profiles, subject, &viewers).await;
        }
        match result {
            Ok(Some(shown)) => self.registry.deliver_presence(subject, &shown, None),
            Ok(None) => {
                // No longer a subject (disabled, or gone): as REST now
                // answers `404`, the subscriptions end, each viewer last
                // seeing the uniform offline presence. A subscription made
                // since `conns` was read ends with its own snapshot.
                let shown = self.hidden_to(subject, &viewers);
                self.registry.deliver_presence(subject, &shown, None);
                self.registry.end_presence(subject, &conns);
            }
            Err(e) => {
                tracing::warn!(subject = %subject, error = %e, "presence could not be evaluated; sending it hidden");
                let shown = self.hidden_to(subject, &viewers);
                self.registry.deliver_presence(subject, &shown, None);
            }
        }
    }

    /// The uniform offline presence of `subject`, for each of `viewers`.
    fn hidden_to(&self, subject: &Actor, viewers: &[Actor]) -> HashMap<Actor, ShownPresence> {
        let hidden = hidden_presence();
        let now = self.now();
        viewers
            .iter()
            .map(|v| (v.clone(), render(subject, &hidden, now)))
            .collect()
    }

    /// Send connection `conn` (of `viewer`) its snapshot of `subject`'s
    /// presence (§7.5: right after `presence.subscribed`), in its turn,
    /// reading it from `profiles`. A subject disabled since it was
    /// accepted is sent the uniform offline presence and the subscription
    /// ends, as a fan-out would have ended it.
    pub(super) async fn presence_snapshot(
        &self,
        profiles: &Profiles,
        conn: ConnId,
        viewer: &Actor,
        subject: &Actor,
    ) -> Result<(), ProfileError> {
        let slot = self.presence.slot(subject);
        let result = {
            let _turn = slot.turn.lock().await;
            let viewers = std::slice::from_ref(viewer);
            self.show(profiles, subject, viewers)
                .await
                .map(|shown| match shown {
                    Some(shown) => self.registry.deliver_presence(subject, &shown, Some(conn)),
                    None => {
                        let shown = self.hidden_to(subject, viewers);
                        self.registry.deliver_presence(subject, &shown, Some(conn));
                        self.registry.end_presence(subject, &[conn]);
                    }
                })
        };
        self.presence.give_back(subject, slot);
        result
    }

    /// What each of `viewers` sees of `subject`'s presence now; `None`
    /// when `subject` is no longer an active local user.
    async fn show(
        &self,
        profiles: &Profiles,
        subject: &Actor,
        viewers: &[Actor],
    ) -> Result<Option<HashMap<Actor, ShownPresence>>, ProfileError> {
        let Some(view) = profiles.presence_view(subject.handle()).await? else {
            return Ok(None);
        };
        let now = self.now();
        let mut shown = HashMap::with_capacity(viewers.len());
        for viewer in viewers {
            let presence = profiles
                .shown_to(&view, &Viewer::Actor(viewer.clone()))
                .await?;
            shown.insert(viewer.clone(), render(subject, &presence, now));
        }
        Ok(Some(shown))
    }
}

/// `presence` of `subject`, as compared and as sent.
fn render(subject: &Actor, presence: &Presence, now: i64) -> ShownPresence {
    let data = PresenceChanged {
        user: subject.clone(),
        presence: presence.clone(),
    };
    // Plain data with string keys: serializing it cannot fail. Should it
    // ever, the event carries the uniform offline presence instead.
    let value = serde_json::to_value(&data).unwrap_or_else(|_| {
        serde_json::json!({"user": subject, "presence": {"availability": "offline", "metadata": []}})
    });
    let compared = value["presence"].to_string();
    ShownPresence {
        presence: compared.into(),
        event: protocol::event(PRESENCE_UPDATE, None, value, now).into(),
    }
}
