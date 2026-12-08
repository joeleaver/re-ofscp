//! A request taken back for a cap while the other party accepts it
//! (docs/decisions/0030 *Enforcing the caps*), on a real rhypedb-server. The
//! asker's contact book reads the database through a proxy that holds the
//! take-back's delete, so the crossed acceptance lands between the count
//! and the take-back: the interleaving is forced, not raced.
//!
//! The asker's own caps are checked before the row is written too, so a
//! request goes over them only when another row of theirs lands between
//! that check and the create: the proxy holds the create while one does.

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use common::contacts::{accept, actor, ask, block, entry, remove, seed, states};
use common::gated::Gated;
use common::groups::{Env, Party, env_with_remotes, local};
use common::harness::SIGNED_AT;
use common::joins::done;
use re_ofscp_server::accounts::AccountStore;
use re_ofscp_server::contacts::store::{PairStore, StoredPair, state};
use re_ofscp_server::contacts::{
    Change, ContactBook, ContactError, MAX_INCOMING_PENDING, MAX_OUTGOING_PENDING,
};
use tokio::task::JoinHandle;

/// The take-back's delete: the only delete a request sends.
const TAKE_BACK: &str = ".delete()";
/// A request's create of its row.
const CREATE: &str = "ContactPair.create(";

type Asking = JoinHandle<Result<(StoredPair, bool), ContactError>>;

/// The provider's contact book, reading the database through `gated`.
fn book(env: &Env, gated: &Gated) -> Arc<ContactBook> {
    Arc::new(ContactBook::new(
        PairStore::new(gated.db.clone()),
        env.state.config.domain.clone(),
        AccountStore::new(gated.db.clone()),
        env.state.blocks.clone(),
        env.state.federation.policy().clone(),
    ))
}

/// `asker` asks `asked` through `book`, in the background.
fn request(book: Arc<ContactBook>, asker: &Party, asked: &Party) -> Asking {
    let (asker, asked) = (asker.id(), asked.id());
    let now = SIGNED_AT.unix_timestamp();
    tokio::spawn(async move { book.local(&asker, &asked, Change::Request, now).await })
}

/// Alice asks bob from one under her outgoing cap, and another request of
/// hers lands after her check and before her create, so her own row puts
/// her over it. Returns with the take-back that follows held.
async fn over_her_own_cap(env: &Env, alice: &Party, bob: &Party) -> (Gated, Asking) {
    let me = actor("alice@providera.com");
    seed(env, MAX_OUTGOING_PENDING - 1, |i| {
        (me.clone(), actor(&format!("user{i}@b.example")))
    })
    .await;
    let mut gated = Gated::new(env, CREATE).await;
    let asking = request(book(env, &gated), alice, bob);
    let create = gated.held().await;
    seed(env, 1, |_| (me.clone(), actor("raced@b.example"))).await;
    gated.hold(Some(TAKE_BACK));
    drop(create);
    (gated, asking)
}

/// Alice's request (`asking`) went over a cap and is being taken back,
/// its delete held by `gated`, when bob's crossed request accepts it.
/// Bob is told `accepted`, so alice's request is answered with the
/// accepted row too, and the row stands.
async fn accepted_while_taken_back(
    env: &Env,
    alice: &Party,
    bob: &Party,
    mut gated: Gated,
    asking: Asking,
) {
    let take_back = gated.held().await;
    let (s, b) = ask(env, bob, "alice@providera.com").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["state"], "accepted", "{b}");
    gated.hold(None);
    drop(take_back);
    let (row, created) = done(asking).await.unwrap();
    assert_eq!((row.state.as_str(), created), (state::ACCEPTED, false));
    let accepted = entry("bob@providera.com", "accepted", "-");
    assert!(states(env, alice).await.contains(&accepted));
    let accepted = entry("alice@providera.com", "accepted", "-");
    assert!(states(env, bob).await.contains(&accepted));
}

#[tokio::test]
async fn over_the_askers_cap_and_accepted_meanwhile() {
    let env = env_with_remotes(&[]).await;
    let (alice, bob) = (local(&env, "alice").await, local(&env, "bob").await);
    let (gated, asking) = over_her_own_cap(&env, &alice, &bob).await;
    accepted_while_taken_back(&env, &alice, &bob, gated, asking).await;
}

#[tokio::test]
async fn to_a_full_user_and_accepted_meanwhile() {
    let env = env_with_remotes(&[]).await;
    let (alice, bob) = (local(&env, "alice").await, local(&env, "bob").await);
    let them = actor("bob@providera.com");
    seed(&env, MAX_INCOMING_PENDING, |i| {
        (actor(&format!("user{i}@b.example")), them.clone())
    })
    .await;
    let gated = Gated::new(&env, TAKE_BACK).await;
    let asking = request(book(&env, &gated), &alice, &bob);
    accepted_while_taken_back(&env, &alice, &bob, gated, asking).await;
}

/// Declined rather than accepted meanwhile: the refusal stands, and no
/// row is left.
#[tokio::test]
async fn over_a_cap_and_declined_meanwhile() {
    let env = env_with_remotes(&[]).await;
    let (alice, bob) = (local(&env, "alice").await, local(&env, "bob").await);
    let (mut gated, asking) = over_her_own_cap(&env, &alice, &bob).await;
    let take_back = gated.held().await;
    assert_eq!(remove(&env, &bob, "alice").await, StatusCode::NO_CONTENT);
    gated.hold(None);
    drop(take_back);
    let refused = done(asking).await;
    assert!(
        matches!(refused, Err(ContactError::Limit(_))),
        "{refused:?}"
    );
    assert!(states(&env, &bob).await.is_empty());
}

/// The asker's own rows, counted for their limits (`PairStore::of`): once
/// before the create and again after it, with the new row included.
const COUNT: &str = "ContactPair.filter(.a == ";

/// Cut every query `gated` holds until `asking` is done: a read is retried
/// once over a fresh connection, so a count fails only when both are.
async fn cut_until_done(
    gated: &mut Gated,
    asking: Asking,
) -> Result<(StoredPair, bool), ContactError> {
    while let Some(held) = gated.try_held(Duration::from_secs(2)).await {
        held.cut();
    }
    done(asking).await
}

/// Alice asks bob, and the counts after her create are held: her row is
/// written, and the queries that would settle it wait.
async fn counting_after_the_create(env: &Env, alice: &Party, bob: &Party) -> (Gated, Asking) {
    let mut gated = Gated::new(env, CREATE).await;
    let asking = request(book(env, &gated), alice, bob);
    let create = gated.held().await;
    gated.hold(Some(COUNT));
    drop(create);
    (gated, asking)
}

/// The count after the create fails (the database is unreachable): the
/// request is taken back and fails with the database's error, leaving no
/// row (docs/decisions/0030 *Enforcing the caps*).
#[tokio::test]
async fn a_failed_count_takes_the_request_back() {
    let env = env_with_remotes(&[]).await;
    let (alice, bob) = (local(&env, "alice").await, local(&env, "bob").await);
    let (mut gated, asking) = counting_after_the_create(&env, &alice, &bob).await;
    let failed = cut_until_done(&mut gated, asking).await;
    assert!(matches!(failed, Err(ContactError::Db(_))), "{failed:?}");
    assert!(states(&env, &alice).await.is_empty());
    assert!(states(&env, &bob).await.is_empty());
}

/// The count fails after bob's crossed request accepted the row: the
/// take-back finds it accepted and leaves it, and the answer is still the
/// database's error, since the request's own outcome is unknown to it.
#[tokio::test]
async fn a_failed_count_leaves_a_row_accepted_meanwhile() {
    let env = env_with_remotes(&[]).await;
    let (alice, bob) = (local(&env, "alice").await, local(&env, "bob").await);
    let (mut gated, asking) = counting_after_the_create(&env, &alice, &bob).await;
    let count = gated.held().await;
    let (s, b) = ask(&env, &bob, "alice@providera.com").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["state"], "accepted", "{b}");
    count.cut();
    let failed = cut_until_done(&mut gated, asking).await;
    assert!(matches!(failed, Err(ContactError::Db(_))), "{failed:?}");
    let accepted = [entry("bob@providera.com", "accepted", "-")];
    assert_eq!(states(&env, &alice).await, accepted);
}

/// Over her own cap, the take-back's own delete fails: the request fails
/// with the database's error, not the cap's, since whether its row still
/// stands is unknown (here it does, still pending).
#[tokio::test]
async fn a_failed_take_back_answers_the_database_error() {
    let env = env_with_remotes(&[]).await;
    let (alice, bob) = (local(&env, "alice").await, local(&env, "bob").await);
    let (mut gated, asking) = over_her_own_cap(&env, &alice, &bob).await;
    let failed = cut_until_done(&mut gated, asking).await;
    assert!(matches!(failed, Err(ContactError::Db(_))), "{failed:?}");
    let pending = entry("alice@providera.com", "pending", "incoming");
    assert_eq!(states(&env, &bob).await, [pending]);
}

/// Over her own cap while bob blocks her, and accepted meanwhile: bob's
/// accept skips the *Blocks* step (it finds a row, made after his block's
/// delete), but no row may stand while a block does. The row is deleted,
/// not merely taken back while pending, and alice is refused.
#[tokio::test]
async fn over_her_own_cap_while_blocked_and_accepted_meanwhile() {
    let env = env_with_remotes(&[]).await;
    let (alice, bob) = (local(&env, "alice").await, local(&env, "bob").await);
    let me = actor("alice@providera.com");
    seed(&env, MAX_OUTGOING_PENDING - 1, |i| {
        (me.clone(), actor(&format!("user{i}@b.example")))
    })
    .await;
    let mut gated = Gated::new(&env, CREATE).await;
    let asking = request(book(&env, &gated), &alice, &bob);
    let create = gated.held().await;
    seed(&env, 1, |_| (me.clone(), actor("raced@b.example"))).await;
    let (s, b) = block(&env, &bob, "alice@providera.com").await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    gated.hold(Some(TAKE_BACK));
    drop(create);
    let delete = gated.held().await;
    let (s, b) = accept(&env, &bob, "alice@providera.com").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    gated.hold(None);
    drop(delete);
    let refused = done(asking).await;
    assert!(
        matches!(refused, Err(ContactError::Limit(_))),
        "{refused:?}"
    );
    assert!(states(&env, &bob).await.is_empty());
}
