//! Contacts (spec §6.7; docs/decisions/0030): mutually consented
//! relationships between two users, which back the `contacts` visibility
//! tier (§6.1).
//!
//! - [`decide`]: the state machine, a pure function.
//! - [`store`]: the `ContactPair` rows, one per pair.
//! - [`request`]: reading bodies (`400`s).
//! - [`routes`]: `GET`/`POST /api/me/contacts`,
//!   `POST /api/me/contacts/{userRef}/accept`,
//!   `DELETE /api/me/contacts/{userRef}` and
//!   `POST /api/federation/contacts`.
//!
//! The local endpoints and the federation route both act through
//! [`ContactBook::apply`], for the caller or for `from`. Behaviour beyond
//! the v0.1 text (crossed requests, no downgrade, the federation route's
//! answers) is what the OFSCP oracle accepted for the spec as questions
//! Q108–Q111 ("spec Q108–Q111" below). The provider never sends a contact
//! request itself: §6.7 makes the client mirror its changes, so nothing
//! here contacts another provider.

pub mod decide;
pub mod request;
pub mod routes;
pub mod store;

use std::sync::{Arc, OnceLock, Weak};

use futures_util::future::BoxFuture;
use ofscp_core::wire::{Contact, ContactDirection, ContactState};
use re_ofscp_types::{Actor, Authority};

use crate::accounts::{AccountStore, StoreError};
use crate::db::DbError;
use crate::federation::{Decision, FederationPolicy};
use crate::privacy::RelError;
use crate::privacy::seams::{Blocks, Contacts, RelFuture};
use crate::ratelimit::{Limited, RateLimiter};
use crate::timefmt;
use decide::{Action, Counterparty, Step, View, decide};
use store::{Created, PairStore, StoredPair};

/// Most rows (pending or accepted, both directions) one actor may have on
/// this provider. A request past it is `409` for the asker and `403`
/// `contact_refused` when it is the asked party, a local user, who is
/// full.
pub const MAX_CONTACTS: usize = 5_000;
/// Most outgoing pending requests one actor may have here (`409` past it).
pub const MAX_OUTGOING_PENDING: usize = 200;
/// Most incoming pending requests one local user may have; a request past
/// it is `403` `contact_refused`.
pub const MAX_INCOMING_PENDING: usize = 1_000;
/// How often an operation decides again when the row changed under it,
/// before answering `409`.
const ATTEMPTS: usize = 8;

/// Whether a new request's own row is among the rows a limit counts:
/// `Without` before it is written, `With` after.
#[derive(Clone, Copy)]
enum Counted {
    Without,
    With,
}

impl Counted {
    /// The rows still to add to a count for it to include the new request.
    fn pending(self) -> usize {
        match self {
            Counted::Without => 1,
            Counted::With => 0,
        }
    }
}

/// Requests (and accepts) one actor may make at once, and per minute.
const PER_ACTOR_BURST: u32 = 30;
const PER_ACTOR_PER_MINUTE: u32 = 60;
/// Federation contact events one remote provider's users may send at once,
/// and per minute, in all.
const PER_PROVIDER_BURST: u32 = 300;
const PER_PROVIDER_PER_MINUTE: u32 = 600;
/// Keys each limiter tracks before refusing new ones (fail closed).
const LIMITER_CAPACITY: usize = 100_000;

/// Why a contact operation failed.
#[derive(Debug, thiserror::Error)]
pub enum ContactError {
    /// The request is malformed (`400`).
    #[error("{0}")]
    Invalid(String),
    /// Not allowed for this caller (`403` `forbidden`).
    #[error("{0}")]
    Forbidden(&'static str),
    /// Federation with the other party's provider is not permitted (`403`
    /// `federation_denied`).
    #[error("federation with {0} is not permitted")]
    Denied(Authority),
    /// The federation policy is not loaded yet (`503`).
    #[error("the federation policy is not loaded yet")]
    PolicyUnknown,
    /// The asked user blocked the asker, or holds as many requests or
    /// contacts as this provider allows (`403` `contact_refused`).
    #[error("this user does not accept your contact request")]
    Refused,
    /// No such local user, or nothing to accept (`404`).
    #[error("{0}")]
    NotFound(&'static str),
    /// The asker blocked the user they ask (`409`).
    #[error("you have blocked this user; unblock them first")]
    Blocking,
    /// The asker holds as many requests or contacts as allowed (`409`).
    #[error("{0}")]
    Limit(&'static str),
    /// The row kept changing under the write (`409`).
    #[error("the contact kept changing; retry")]
    Contended,
    /// Too many requests (`429`).
    #[error("too many contact requests")]
    RateLimited(Limited),
    /// An actor holds more rows than [`MAX_CONTACTS`] (`500`): requests
    /// refuse the writes that would do it, so the list is refused rather
    /// than shown with some left out.
    #[error("{0} holds more contacts than this provider allows")]
    TooMany(Actor),
    /// The database failed (`500`).
    #[error(transparent)]
    Db(#[from] DbError),
    /// A block lookup failed (`500`).
    #[error(transparent)]
    Rel(#[from] RelError),
}

impl From<StoreError> for ContactError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Db(e) => Self::Db(e),
            e @ StoreError::HandleTaken => Self::Db(DbError::Query(e.to_string())),
        }
    }
}

/// A change to a pair that keeps a row: what the local `POST` endpoints
/// and the federation `request` and `accept` do. (A removal deletes.)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// Ask, or accept a crossed request.
    Request,
    /// Accept an incoming request.
    Accept,
}

/// What happens when two users become contacts, beyond the pair's row:
/// each local party's DM conversation with the other becomes `accepted`
/// (§6.9; implemented by `dms::Dms`). It runs after the row is written,
/// and reports its own failures: the acceptance stands either way.
pub trait BecameContacts: Send + Sync {
    /// `a` and `b` have just become contacts.
    fn became_contacts<'a>(&'a self, a: &'a Actor, b: &'a Actor) -> BoxFuture<'a, ()>;
}

/// Contacts.
pub struct ContactBook {
    store: PairStore,
    home: Authority,
    accounts: AccountStore,
    blocks: Arc<dyn Blocks>,
    policy: Arc<FederationPolicy>,
    per_actor: RateLimiter,
    per_provider: RateLimiter,
    /// Told of every acceptance; attached once the DMs exist.
    on_accepted: OnceLock<Weak<dyn BecameContacts>>,
}

impl std::fmt::Debug for ContactBook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContactBook")
            .field("home", &self.home)
            .finish_non_exhaustive()
    }
}

impl ContactBook {
    /// Contacts kept in `store`, for `home`'s users (`accounts`), refusing
    /// blocked askers (`blocks`) and denied providers (`policy`).
    pub fn new(
        store: PairStore,
        home: Authority,
        accounts: AccountStore,
        blocks: Arc<dyn Blocks>,
        policy: Arc<FederationPolicy>,
    ) -> Self {
        Self {
            store,
            home,
            accounts,
            blocks,
            policy,
            per_actor: RateLimiter::new(PER_ACTOR_BURST, PER_ACTOR_PER_MINUTE, LIMITER_CAPACITY),
            per_provider: RateLimiter::new(
                PER_PROVIDER_BURST,
                PER_PROVIDER_PER_MINUTE,
                LIMITER_CAPACITY,
            ),
            on_accepted: OnceLock::new(),
        }
    }

    /// Tell `hook` of every pair that becomes accepted from now on.
    pub fn attach(&self, hook: &Arc<dyn BecameContacts>) {
        if self.on_accepted.set(Arc::downgrade(hook)).is_err() {
            tracing::warn!("contact acceptance is already attached; ignoring another");
        }
    }

    /// `a` and `b` have just become contacts: tell the hook.
    async fn became_contacts(&self, a: &Actor, b: &Actor) {
        if let Some(hook) = self.on_accepted.get().and_then(Weak::upgrade) {
            hook.became_contacts(a, b).await;
        }
    }

    /// Take a request token for `actor` at `now`, and one for their
    /// provider when it is not this one: both or neither.
    pub fn throttle(&self, actor: &Actor, now: i64) -> Result<(), ContactError> {
        let me = actor.to_string();
        let provider = (!actor.is_local_to(&self.home)).then(|| actor.domain().to_string());
        self.per_actor
            .peek(&me, now)
            .map_err(ContactError::RateLimited)?;
        if let Some(p) = &provider {
            self.per_provider
                .check(p, now)
                .map_err(ContactError::RateLimited)?;
        }
        self.per_actor
            .check(&me, now)
            .map_err(ContactError::RateLimited)
    }

    /// `GET /api/me/contacts`: every row of `actor`, both directions, as
    /// `actor` sees them, oldest first.
    pub async fn list(&self, actor: &Actor) -> Result<Vec<Contact>, ContactError> {
        let mut rows = self.store.of(actor, MAX_CONTACTS + 1).await?;
        if rows.len() > MAX_CONTACTS {
            return Err(ContactError::TooMany(actor.clone()));
        }
        rows.sort_by(|x, y| {
            let at = |p: &StoredPair| timefmt::unix(&p.created_at).unwrap_or(i64::MAX);
            at(x).cmp(&at(y)).then_with(|| x.key.cmp(&y.key))
        });
        // A damaged row (an unknown `state`, a bad timestamp) fails the
        // list with a logged `500`, as the block list does, rather than
        // being left out of it.
        let me = actor.to_string();
        rows.iter().map(|p| to_wire(p, &me)).collect()
    }

    /// Whether `actor` is an active local user who may have contacts with
    /// `other`: a guest is never federated (§4.8), so to a remote `other`
    /// a local guest is no user at all.
    async fn reachable(&self, actor: &Actor, other: &Actor) -> Result<bool, ContactError> {
        if !actor.is_local_to(&self.home) {
            return Ok(false);
        }
        let remote_other = !other.is_local_to(&self.home);
        Ok(self
            .accounts
            .find_user(actor.handle())
            .await?
            .is_some_and(|u| u.is_active() && !(remote_other && u.is_guest())))
    }

    /// Whether `actor` is a local guest and `other` remote: to `other`,
    /// `actor` is no user of this provider at all (§4.8).
    async fn hidden_guest(&self, actor: &Actor, other: &Actor) -> Result<bool, ContactError> {
        if other.is_local_to(&self.home) {
            return Ok(false);
        }
        Ok(self.accounts.is_local_guest(actor, &self.home).await?)
    }

    /// Whether this provider may take up a relationship with `other`
    /// (§8 *Authorization*): local users always; a remote one only while
    /// federation with their provider is permitted.
    fn permitted(&self, other: &Actor) -> Result<(), ContactError> {
        if other.is_local_to(&self.home) {
            return Ok(());
        }
        match self.policy.decide(other.domain()) {
            Decision::Permitted => Ok(()),
            Decision::Denied => Err(ContactError::Denied(other.domain().clone())),
            Decision::Unknown => Err(ContactError::PolicyUnknown),
        }
    }

    /// `POST /api/me/contacts` (`Request`) or `…/{userRef}/accept`
    /// (`Accept`) by local `caller` about `user`, at `now`. The caller's
    /// `400` checks are the route's; this answers the rest in decision
    /// 0030's order.
    pub async fn local(
        &self,
        caller: &Actor,
        user: &Actor,
        action: Change,
        now: i64,
    ) -> Result<(StoredPair, bool), ContactError> {
        if user == caller {
            return Err(ContactError::Invalid(
                "you cannot be your own contact".to_owned(),
            ));
        }
        if !user.is_local_to(&self.home) && self.accounts.is_local_guest(caller, &self.home).await?
        {
            return Err(ContactError::Forbidden("guest accounts are not federated"));
        }
        self.permitted(user)?;
        if user.is_local_to(&self.home) && !self.reachable(user, caller).await? {
            return Err(ContactError::NotFound("no such user"));
        }
        self.apply(caller, user, action, now).await
    }

    /// `POST /api/federation/contacts` from `signer`: `event` as the §6.7
    /// order of checks answers it, from step 3 (steps 1 and 2,
    /// authentication and the body, are the route's). The pair's row
    /// afterwards and whether this created it, or `None` after a removal.
    pub async fn federated(
        &self,
        signer: &Actor,
        event: &request::Event,
        now: i64,
    ) -> Result<Option<(StoredPair, bool)>, ContactError> {
        // §6.7 MUST: the signer is `from`.
        if *signer != event.from {
            return Err(ContactError::Forbidden(
                "the request must be signed by `from`",
            ));
        }
        // §6.7 order of checks: the pair (step 4), then the recipient
        // (step 5).
        if event.from == event.to {
            return Err(ContactError::Invalid(
                "`from` and `to` must be different users".to_owned(),
            ));
        }
        // `to` must be an active local user; a local guest is not one to a
        // remote `from` (§4.8: guests are never federated), so every
        // action naming one is refused as for a user hosted elsewhere,
        // changing nothing. A `remove` naming any other local handle is
        // applied first, whatever the account's state (step 5): a user can
        // always end a relationship, and a disabled account's entry would
        // otherwise come back when it is re-enabled. The answer is the
        // same `404` in every case, so it does not tell which applies.
        if event.action == Action::Remove
            && event.to.is_local_to(&self.home)
            && !self.hidden_guest(&event.to, &event.from).await?
        {
            self.store.delete(&event.from, &event.to).await?;
        }
        if !self.reachable(&event.to, &event.from).await? {
            return Err(ContactError::NotFound(
                "`to` is not a user of this provider",
            ));
        }
        // The signer's provider passed the policy at the signature layer;
        // a local `from` needs none. A local `from` asking a local `to` is
        // exactly the local endpoint (spec Q108–Q111).
        let change = match event.action {
            Action::Request => Change::Request,
            Action::Accept => Change::Accept,
            // Deleted above: `to` is local, since it is reachable.
            Action::Remove => return Ok(None),
        };
        self.apply(&event.from, &event.to, change, now)
            .await
            .map(Some)
    }

    /// `DELETE /api/me/contacts/{userRef}` by `caller`: whatever the row
    /// holds, and whatever the federation policy, so a user can always
    /// clean up. Idempotent.
    pub async fn remove(&self, caller: &Actor, user: &Actor) -> Result<(), ContactError> {
        Ok(self.store.delete(caller, user).await?)
    }

    /// Do `change` for `actor` on the pair with `other`, at `now`: decide
    /// on the row as read, persist with a compare-and-set, and decide
    /// again if the row changed meanwhile. The row afterwards, and whether
    /// this created it.
    async fn apply(
        &self,
        actor: &Actor,
        other: &Actor,
        change: Change,
        now: i64,
    ) -> Result<(StoredPair, bool), ContactError> {
        let action = match change {
            Change::Request => Action::Request,
            Change::Accept => Action::Accept,
        };
        // Only a new request meets the *Blocks* step (§6.7 step 6, §6.8
        // item 1). A crossed or repeated request and an accept skip it: a
        // block deleted the pair's row, so while it lasts every request is
        // new and an accept finds nothing (`404`), as without a block. A
        // row they meet in a race is one the blocker deletes: the blocker
        // writes the block before deleting the row, so a row created
        // before that delete is removed by it (accepted or not, and again
        // on every repeated `PUT`), and one created after it is created
        // here, by a request whose own later check sees the block and
        // deletes it (`settle_new`). An accept or a repeated request
        // creates no row.
        let me = actor.to_string();
        let counterparty = if other.is_local_to(&self.home) {
            Counterparty::Hosted
        } else {
            Counterparty::Remote
        };
        for _ in 0..ATTEMPTS {
            let row = self.store.get(actor, other).await?;
            let view = row.as_ref().and_then(|p| p.view(&me));
            match (decide(action, view, counterparty), row) {
                (Step::Create, _) => {
                    self.refuse_new(actor, other, Counted::Without).await?;
                    match self.store.create(actor, other, now).await? {
                        Created::Written(row) => {
                            return Ok(match self.settle_new(&row, actor, other).await? {
                                None => (*row, true),
                                // Taken back too late: the other party had
                                // already accepted it (a crossed request).
                                Some(accepted) => (accepted, false),
                            });
                        }
                        // Another request made the row first: decide again.
                        Created::Taken => {}
                    }
                }
                (Step::Keep, Some(row)) => return Ok((row, false)),
                (Step::Accept, Some(row)) => {
                    if let Some(row) = self.store.accept(&row, now).await? {
                        // The one place a pair becomes accepted: a local
                        // or federated accept, a crossed request, and a
                        // reported acceptance all come here.
                        self.became_contacts(actor, other).await;
                        return Ok((row, false));
                    }
                    // The row changed meanwhile: decide again.
                }
                (Step::NotFound, _) => {
                    return Err(ContactError::NotFound("no request to accept"));
                }
                // `Keep` and `Accept` are decided only about a row, and
                // `Delete` only for a removal, which is no `Change`.
                (Step::Keep | Step::Accept | Step::Delete, _) => {
                    return Err(ContactError::Contended);
                }
            }
        }
        Err(ContactError::Contended)
    }

    /// What refuses a new request from `asker` to `asked`, in the order
    /// that keeps a block unobservable (§6.8 *What the blocked actor can
    /// observe*):
    ///
    /// 1. `409` when `asker` blocks `asked` (§6.7 step 6);
    /// 2. `409` when `asker` is over their own limits (`own_limit`);
    /// 3. `403 contact_refused` when `asked` blocks `asker`.
    ///
    /// Everything that answers `asker` for their own state comes before
    /// the refusal they must not tell apart: were their own limit counted
    /// after the block, an asker at that limit would get `403` only when
    /// blocked and `409` otherwise. The step's other refusal, `asked`'s
    /// incoming-request limit, is counted after the row is written
    /// (`their_limit`), and answered exactly as a block is. Only local
    /// users hold blocks here, so a remote `asked` never refuses: their
    /// own provider applies their blocks.
    async fn refuse_new(
        &self,
        asker: &Actor,
        asked: &Actor,
        counted: Counted,
    ) -> Result<(), ContactError> {
        if self.blocks.blocked(asker, asked).await? {
            return Err(ContactError::Blocking);
        }
        if let Some(e) = self.own_limit(asker, counted).await? {
            return Err(e);
        }
        if self.blocks.blocked(asked, asker).await? {
            return Err(ContactError::Refused);
        }
        Ok(())
    }

    /// After creating `row` (asker `asker`, asked `asked`), check what a
    /// concurrent operation may have changed since the checks before it,
    /// and take the row back if it may not stand:
    ///
    /// - a block made meanwhile in either direction (the blocker creates
    ///   the block first, then deletes the pair's row, so one of the two
    ///   always sees the other: decision 0030, *Blocking*);
    /// - a limit, counted with this row included. Every creator counts
    ///   after its own create and takes its row back when over, so
    ///   concurrent requests can be refused together but never leave more
    ///   rows than a limit allows.
    ///
    /// `None` when the row stands as created; `Some` with the accepted row
    /// when the other party accepted it before it could be taken back.
    async fn settle_new(
        &self,
        row: &StoredPair,
        asker: &Actor,
        asked: &Actor,
    ) -> Result<Option<StoredPair>, ContactError> {
        match self.refuse_new(asker, asked, Counted::With).await {
            // No row may stand while a block does, whatever it holds by
            // now (accepted meanwhile, too): delete it as the blocker
            // does. Only this request's own row: a later row of the pair,
            // made after the blocker deleted this one and then unblocked,
            // is not this request's to remove.
            Err(e @ (ContactError::Refused | ContactError::Blocking)) => {
                self.store.delete_instance(row).await?;
                return Err(e);
            }
            // The asker's own limit is answered before `asked`'s block,
            // but that block still forbids the row: delete it as above
            // rather than leave an acceptance standing.
            // If the block can't be read, the row is still taken back.
            Err(e @ ContactError::Limit(_)) => {
                return match self.blocks.blocked(asked, asker).await {
                    Ok(true) => {
                        self.store.delete_instance(row).await?;
                        Err(e)
                    }
                    Ok(false) => self.take_back(row, e).await.map(Some),
                    Err(db) => self.take_back(row, db.into()).await.map(Some),
                };
            }
            Err(e) => return self.take_back(row, e).await.map(Some),
            Ok(()) => {}
        }
        match self.their_limit(asked).await {
            Ok(None) => Ok(None),
            Ok(Some(e)) | Err(e) => self.take_back(row, e).await.map(Some),
        }
    }

    /// Take back `row`, a request this operation created, and fail with
    /// `e`: the delete applies only while the row is still that pending
    /// request. If the other party accepted it meanwhile (their own
    /// crossed request or accept), the acceptance stands and is the
    /// answer: they were told it is accepted, so it must be. That holds
    /// for a limit too, even though the kept row may leave `MAX_CONTACTS`
    /// one over (decision 0030, "Enforcing the caps"). Only an `e` that
    /// leaves the outcome unknown (the database failed) is still
    /// returned, with the accepted row left in place.
    async fn take_back(
        &self,
        row: &StoredPair,
        e: ContactError,
    ) -> Result<StoredPair, ContactError> {
        self.store.delete_pending(row).await?;
        match self.store.reread(row).await? {
            Some(now) if now.state == store::state::ACCEPTED => match e {
                ContactError::Db(_) | ContactError::Rel(_) => Err(e),
                _ => Ok(now),
            },
            _ => Err(e),
        }
    }

    /// The asker's own limit a new request from `asker` exceeds, if any
    /// (`409`): `counted` says whether that request's row is already
    /// written, and so among the rows counted.
    async fn own_limit(
        &self,
        asker: &Actor,
        counted: Counted,
    ) -> Result<Option<ContactError>, ContactError> {
        let new = counted.pending();
        if self.store.of(asker, MAX_CONTACTS + 1).await?.len() + new > MAX_CONTACTS {
            return Ok(Some(ContactError::Limit(
                "you hold the most contacts and requests this provider allows",
            )));
        }
        if self.store.outgoing(asker, MAX_OUTGOING_PENDING + 1).await? + new > MAX_OUTGOING_PENDING
        {
            return Ok(Some(ContactError::Limit(
                "you have the most outstanding contact requests this provider allows",
            )));
        }
        Ok(None)
    }

    /// The asked party's limit a new request to `asked` exceeds, counting
    /// it, if any (`403 contact_refused`, as a block). It applies only
    /// when `asked` is a local user: a remote provider enforces its own
    /// users' limits, and counting a remote user's rows here would let
    /// local users lock each other out of asking them.
    async fn their_limit(&self, asked: &Actor) -> Result<Option<ContactError>, ContactError> {
        if !asked.is_local_to(&self.home) {
            return Ok(None);
        }
        if self.store.of(asked, MAX_CONTACTS + 1).await?.len() > MAX_CONTACTS
            || self.store.incoming(asked, MAX_INCOMING_PENDING + 1).await? > MAX_INCOMING_PENDING
        {
            return Ok(Some(ContactError::Refused));
        }
        Ok(None)
    }

    /// `row` as `viewer`, one of its two parties, sees it (§6.7 `Contact`).
    pub fn view_of(&self, row: &StoredPair, viewer: &Actor) -> Result<Contact, ContactError> {
        to_wire(row, &viewer.to_string())
    }
}

impl Contacts for ContactBook {
    /// The `contacts` tier (§6.1): true only when the pair's row is
    /// accepted. A remote viewer passes once the local side is accepted,
    /// which §6.7 reaches only after the reverse `accept`.
    fn are_contacts<'a>(&'a self, a: &'a Actor, b: &'a Actor) -> RelFuture<'a, bool> {
        Box::pin(async move {
            let row = self
                .store
                .get(a, b)
                .await
                .map_err(|e| RelError(e.to_string()))?;
            Ok(row.is_some_and(|p| p.view(&a.to_string()) == Some(View::Accepted)))
        })
    }

    /// The accepted row's `updated_at`, which only the accept sets (a
    /// guest upgrade's re-key keeps it).
    fn accepted_at<'a>(&'a self, a: &'a Actor, b: &'a Actor) -> RelFuture<'a, Option<i64>> {
        Box::pin(async move {
            let row = self
                .store
                .get(a, b)
                .await
                .map_err(|e| RelError(e.to_string()))?;
            let Some(p) = row.filter(|p| p.view(&a.to_string()) == Some(View::Accepted)) else {
                return Ok(None);
            };
            timefmt::unix(&p.updated_at)
                .map(Some)
                .ok_or_else(|| RelError(format!("contact {}: bad updated_at", p.key)))
        })
    }
}

/// `row` as `me` sees it (§6.7 `Contact`).
fn to_wire(row: &StoredPair, me: &str) -> Result<Contact, ContactError> {
    let bad = |what: &str| DbError::Decode(format!("contact {}: bad {what}", row.key));
    let other = row.other(me).ok_or_else(|| bad("party"))?;
    let (state, direction) = match row.view(me).ok_or_else(|| bad("state"))? {
        View::Accepted => (ContactState::Accepted, None),
        View::Outgoing => (ContactState::Pending, Some(ContactDirection::Outgoing)),
        View::Incoming => (ContactState::Pending, Some(ContactDirection::Incoming)),
    };
    let at = |t: &str, what| timefmt::parse_timestamp(t).ok_or_else(|| bad(what));
    Ok(Contact {
        user: Actor::parse_canonical(other).map_err(|_| bad("user"))?,
        state,
        direction,
        created_at: at(&row.created_at, "created_at")?,
        updated_at: at(&row.updated_at, "updated_at")?,
        metadata: Vec::new(),
    })
}
