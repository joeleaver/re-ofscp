//! A request taken back for a cap while the other party accepts it
//! (docs/decisions/0030 *Enforcing the caps*), on a real rhypedb-server. The
//! asker's contact book reads the database through a proxy that holds the
//! take-back's delete, so the crossed acceptance lands between the count
//! and the take-back: the interleaving is forced, not raced.

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::contacts::{actor, ask, entry, remove, seed, states};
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
fn request(
    book: Arc<ContactBook>,
    asker: &Party,
    asked: &Party,
) -> JoinHandle<Result<(StoredPair, bool), ContactError>> {
    let (asker, asked) = (asker.id(), asked.id());
    let now = SIGNED_AT.unix_timestamp();
    tokio::spawn(async move { book.local(&asker, &asked, Change::Request, now).await })
}

/// Alice's request goes over a cap and is being taken back when bob's
/// crossed request accepts it. Bob is told `accepted`, so alice's request
/// is answered with the accepted row too, and the row stands.
async fn accepted_while_taken_back(env: &Env, alice: &Party, bob: &Party) {
    let mut gated = Gated::new(env, TAKE_BACK).await;
    let asking = request(book(env, &gated), alice, bob);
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
    let me = actor("alice@providera.com");
    seed(&env, MAX_OUTGOING_PENDING, |i| {
        (me.clone(), actor(&format!("user{i}@b.example")))
    })
    .await;
    accepted_while_taken_back(&env, &alice, &bob).await;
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
    accepted_while_taken_back(&env, &alice, &bob).await;
}

/// Declined rather than accepted meanwhile: the refusal stands, and no
/// row is left.
#[tokio::test]
async fn over_a_cap_and_declined_meanwhile() {
    let env = env_with_remotes(&[]).await;
    let (alice, bob) = (local(&env, "alice").await, local(&env, "bob").await);
    let me = actor("alice@providera.com");
    seed(&env, MAX_OUTGOING_PENDING, |i| {
        (me.clone(), actor(&format!("user{i}@b.example")))
    })
    .await;
    let mut gated = Gated::new(&env, TAKE_BACK).await;
    let asking = request(book(&env, &gated), &alice, &bob);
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
