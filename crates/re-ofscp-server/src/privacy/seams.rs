//! What the visibility policy, and the DM gate built on it, need to know
//! from other parts of the provider: group memberships (§5.7), contacts
//! (§6.7), blocks and DM preferences (docs/decisions/0030) and connection
//! liveness (§7.5). Each is a trait object in [`Relationships`], so the
//! module that owns the state plugs in its implementation with one line in
//! `AppStateBuilder::build`.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use re_ofscp_types::Actor;

use super::Viewer;
use super::dm_prefs::DmPreferences;

/// A relationship lookup failed (the database, typically). Callers fail
/// closed: the data stays hidden and the request gets `500`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("relationship lookup failed: {0}")]
pub struct RelError(pub String);

/// Boxed future returned by the relationship seams.
pub type RelFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, RelError>> + Send + 'a>>;

/// Group memberships on this provider, for the `sharedGroups` tier (§6.1)
/// and the membership listing (§6.5).
///
/// Only groups this provider hosts are known here (their members may be
/// local or remote). A subject's memberships in groups hosted elsewhere are
/// stored by those providers and are not listed or matched here.
pub trait GroupMemberships: Send + Sync {
    /// Whether `a` and `b` are both current members of at least one group
    /// this provider hosts.
    fn share_a_group<'a>(&'a self, a: &'a Actor, b: &'a Actor) -> RelFuture<'a, bool>;

    /// The object URIs (§2.2) of the groups hosted here that `subject`
    /// belongs to and that `viewer` may see: a group whose existence the
    /// viewer may not learn (a private group they are not in) is left out.
    fn groups_visible_to<'a>(
        &'a self,
        subject: &'a Actor,
        viewer: &'a Viewer,
    ) -> RelFuture<'a, Vec<String>>;
}

/// Mutual, accepted contacts (§6.7), for the `contacts` tier (§6.1).
pub trait Contacts: Send + Sync {
    /// Whether `a` and `b` hold a mutual accepted contact relationship.
    fn are_contacts<'a>(&'a self, a: &'a Actor, b: &'a Actor) -> RelFuture<'a, bool>;

    /// When `a` and `b` became accepted contacts (unix seconds), if they
    /// are: the DM gate's check that a conversation's stored consent
    /// reflects it (§6.9, `dms::Dms::settle_contact`).
    fn accepted_at<'a>(&'a self, a: &'a Actor, b: &'a Actor) -> RelFuture<'a, Option<i64>>;
}

/// The actors local users have blocked (docs/decisions/0030, *Blocking*).
/// A block is the owner's alone: it is never federated, and only this
/// provider, which holds the owner's data, enforces it.
pub trait Blocks: Send + Sync {
    /// Whether `owner` has blocked `actor`.
    fn blocked<'a>(&'a self, owner: &'a Actor, actor: &'a Actor) -> RelFuture<'a, bool>;

    /// Those of `owners` who have blocked `actor`, in one lookup.
    fn owners_blocking<'a>(
        &'a self,
        actor: &'a Actor,
        owners: &'a [Actor],
    ) -> RelFuture<'a, Vec<Actor>>;
}

/// Local users' DM preferences (docs/decisions/0030, *DM consent*), for
/// the DM gate.
pub trait DmPreferencesSource: Send + Sync {
    /// `owner`'s preferences: the defaults when they never set any.
    fn preferences<'a>(&'a self, owner: &'a Actor) -> RelFuture<'a, DmPreferences>;
}

/// Live real-time connections (§7.1), from which presence derives
/// online/offline (§7.5).
pub trait Liveness: Send + Sync {
    /// Whether `actor` has at least one live, authenticated connection.
    fn is_connected(&self, actor: &Actor) -> bool;
}

/// The relationships the visibility policy consults.
#[derive(Clone)]
pub struct Relationships {
    /// Group memberships.
    pub groups: Arc<dyn GroupMemberships>,
    /// Contacts.
    pub contacts: Arc<dyn Contacts>,
    /// Blocks: a blocked viewer is treated as if in the subject's deny
    /// list (docs/decisions/0030).
    pub blocks: Arc<dyn Blocks>,
    /// DM preferences, for the DM gate (decision 0036).
    pub dm_preferences: Arc<dyn DmPreferencesSource>,
}

impl Default for Relationships {
    /// No groups hosted, no contacts or blocks stored, and everyone on
    /// the default DM preferences. The app replaces each seam with its own
    /// state (`AppStateBuilder::build`).
    fn default() -> Self {
        Self {
            groups: Arc::new(NoGroupsHosted),
            contacts: Arc::new(NoContacts),
            blocks: Arc::new(NoBlocks),
            dm_preferences: Arc::new(DefaultDmPreferences),
        }
    }
}

/// [`GroupMemberships`] for a provider that hosts no groups: nobody shares
/// one and nobody belongs to one. The app answers from its own groups
/// (`groups::Groups`); this is the default of a bare [`Relationships`].
#[derive(Debug, Clone, Copy, Default)]
pub struct NoGroupsHosted;

impl GroupMemberships for NoGroupsHosted {
    fn share_a_group<'a>(&'a self, _: &'a Actor, _: &'a Actor) -> RelFuture<'a, bool> {
        Box::pin(async { Ok(false) })
    }

    fn groups_visible_to<'a>(&'a self, _: &'a Actor, _: &'a Viewer) -> RelFuture<'a, Vec<String>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

/// [`Contacts`] for a state that stores no contacts: nobody is anyone's
/// contact. The app answers from its own contacts (`contacts::ContactBook`);
/// this is the default of a bare [`Relationships`].
#[derive(Debug, Clone, Copy, Default)]
pub struct NoContacts;

impl Contacts for NoContacts {
    fn are_contacts<'a>(&'a self, _: &'a Actor, _: &'a Actor) -> RelFuture<'a, bool> {
        Box::pin(async { Ok(false) })
    }

    fn accepted_at<'a>(&'a self, _: &'a Actor, _: &'a Actor) -> RelFuture<'a, Option<i64>> {
        Box::pin(async { Ok(None) })
    }
}

/// [`Blocks`] for a state that stores no blocks: nobody has blocked
/// anyone. The app answers from its own blocks (`blocks::BlockList`).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoBlocks;

impl Blocks for NoBlocks {
    fn blocked<'a>(&'a self, _: &'a Actor, _: &'a Actor) -> RelFuture<'a, bool> {
        Box::pin(async { Ok(false) })
    }

    fn owners_blocking<'a>(&'a self, _: &'a Actor, _: &'a [Actor]) -> RelFuture<'a, Vec<Actor>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

/// [`DmPreferencesSource`] for a state that stores none: everyone has the
/// defaults. The app answers from its own (`blocks::DmSettings`).
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultDmPreferences;

impl DmPreferencesSource for DefaultDmPreferences {
    fn preferences<'a>(&'a self, _: &'a Actor) -> RelFuture<'a, DmPreferences> {
        Box::pin(async { Ok(DmPreferences::default()) })
    }
}

/// [`Liveness`] that sees no connections: everyone's presence reads
/// `offline` (§7.5). A provider's own default is its WebSocket hub (§7.1);
/// this is for states built without real-time connections in mind.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoConnections;

impl Liveness for NoConnections {
    fn is_connected(&self, _: &Actor) -> bool {
        false
    }
}
