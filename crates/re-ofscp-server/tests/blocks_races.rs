//! A block racing contact requests and an unblock (§6.8 item 1;
//! docs/decisions/0030 *Blocking*), on a real rhypedb-server. The racing
//! operation reads the database through a proxy that holds one of its
//! queries while the other side runs through the provider, so each
//! interleaving is forced, not raced.
//!
//! What must hold: no contact row survives a block that stands, and no
//! delete a block made (or a request made in answer to one) removes a row
//! of the pair made after an unblock.

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::contacts::{actor, ask, block, entry, remove, seed_blocks, states, unblock};
use common::gated::Gated;
use common::groups::{Env, Party, env_with_remotes, local};
use common::harness::SIGNED_AT;
use common::joins::done;
use re_ofscp_server::accounts::AccountStore;
use re_ofscp_server::blocks::store::BlockStore;
use re_ofscp_server::blocks::{BlockError, BlockList, MAX_BLOCKS};
use re_ofscp_server::contacts::store::{PairStore, StoredPair};
use re_ofscp_server::contacts::{Change, ContactBook, ContactError};
use tokio::task::JoinHandle;

/// The read of the pair's row (`PairStore::get`).
const PAIR_READ: &str = "ContactPair.filter(.key == ";
/// A delete of one pair row by id (`PairStore::delete_instance`).
const PAIR_DELETE: &str = "ContactPair.get(";
/// A request's create of its row.
const PAIR_CREATE: &str = "ContactPair.create(";
/// A read of an owner's blocks (`BlockStore::list`, `list_all`).
const OWNER_BLOCKS: &str = "Block.filter(.owner == ";

const ALICE: &str = "alice@providera.com";
const BOB: &str = "bob@providera.com";

/// The provider's block list, reading the database through `gated`.
fn blocks(gated: &Gated) -> Arc<BlockList> {
    Arc::new(BlockList::new(
        BlockStore::new(gated.db.clone()),
        PairStore::new(gated.db.clone()),
    ))
}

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

/// Alice and bob, with bob's pending request to alice.
async fn asked(env: &Env) -> (Party, Party) {
    let (alice, bob) = (local(env, "alice").await, local(env, "bob").await);
    assert_eq!(ask(env, &bob, ALICE).await.0, StatusCode::CREATED);
    (alice, bob)
}

/// Alice unblocks bob, bob withdraws his old request if it still stands,
/// and asks again: a new row of the pair, made after the unblock.
async fn unblock_and_ask_again(env: &Env, alice: &Party, bob: &Party) {
    assert_eq!(unblock(env, alice, "bob").await, StatusCode::NO_CONTENT);
    assert_eq!(remove(env, bob, "alice").await, StatusCode::NO_CONTENT);
    assert_eq!(ask(env, bob, ALICE).await.0, StatusCode::CREATED);
}

/// Alice blocks bob, through `gated`, in the background.
fn blocking(gated: &Gated, alice: &Party, bob: &Party) -> JoinHandle<bool> {
    let list = blocks(gated);
    let (alice, bob) = (alice.id(), bob.id());
    let now = SIGNED_AT.unix_timestamp();
    tokio::spawn(async move { list.block(&alice, &bob, now).await.unwrap().1 })
}

/// The block's delete of the row it read lands after alice unblocked and
/// bob asked again: it names the old row by id, so the new one stands.
#[tokio::test]
async fn a_late_delete_by_the_blocker_spares_a_row_made_after_the_unblock() {
    let env = env_with_remotes(&[]).await;
    let (alice, bob) = asked(&env).await;
    let mut gated = Gated::new(&env, PAIR_DELETE).await;
    let made = blocking(&gated, &alice, &bob);
    let delete = gated.held().await;

    unblock_and_ask_again(&env, &alice, &bob).await;
    gated.hold(None);
    drop(delete);
    assert!(done(made).await, "the block was new");
    let pending = [entry(BOB, "pending", "incoming")];
    assert_eq!(states(&env, &alice).await, pending);
}

/// The block's read of the pair lands after alice unblocked and bob asked
/// again: the block no longer stands when it is read again, so the block
/// deletes nothing, and the new row stands.
#[tokio::test]
async fn a_late_read_by_the_blocker_spares_a_row_made_after_the_unblock() {
    let env = env_with_remotes(&[]).await;
    let (alice, bob) = asked(&env).await;
    let mut gated = Gated::new(&env, PAIR_READ).await;
    let made = blocking(&gated, &alice, &bob);
    let read = gated.held().await;

    unblock_and_ask_again(&env, &alice, &bob).await;
    gated.hold(None);
    drop(read);
    assert!(done(made).await, "the block was new");
    let pending = [entry(BOB, "pending", "incoming")];
    assert_eq!(states(&env, &alice).await, pending);
}

/// The ordinary race: bob's request passes its block check, alice's block
/// is written (and finds no row to delete), then bob's row is created. The
/// request's own check after its create sees the block and deletes the
/// row: `403`, and no row survives the block.
#[tokio::test]
async fn a_request_that_raced_a_block_takes_its_row_back() {
    let env = env_with_remotes(&[]).await;
    let (alice, bob) = (local(&env, "alice").await, local(&env, "bob").await);
    let mut gated = Gated::new(&env, PAIR_CREATE).await;
    let asking = request(book(&env, &gated), &bob, &alice);
    let create = gated.held().await;

    assert_eq!(block(&env, &alice, "bob").await.0, StatusCode::CREATED);
    gated.hold(None);
    drop(create);
    let refused = done(asking).await;
    assert!(matches!(refused, Err(ContactError::Refused)), "{refused:?}");
    assert!(states(&env, &alice).await.is_empty());
    assert!(states(&env, &bob).await.is_empty());
}

/// As above, but the request's delete of its row lands after alice
/// unblocked and asked bob herself: it names its own row by id, so
/// alice's new request stands.
#[tokio::test]
async fn a_late_take_back_by_a_raced_request_spares_a_later_row() {
    let env = env_with_remotes(&[]).await;
    let (alice, bob) = (local(&env, "alice").await, local(&env, "bob").await);
    let mut gated = Gated::new(&env, PAIR_CREATE).await;
    let asking = request(book(&env, &gated), &bob, &alice);
    let create = gated.held().await;
    assert_eq!(block(&env, &alice, "bob").await.0, StatusCode::CREATED);
    gated.hold(Some(PAIR_DELETE));
    drop(create);
    let delete = gated.held().await;

    // Bob's row stands meanwhile; alice declines it, unblocks and asks.
    assert_eq!(unblock(&env, &alice, "bob").await, StatusCode::NO_CONTENT);
    assert_eq!(remove(&env, &alice, "bob").await, StatusCode::NO_CONTENT);
    assert_eq!(ask(&env, &alice, BOB).await.0, StatusCode::CREATED);
    gated.hold(None);
    drop(delete);
    let refused = done(asking).await;
    assert!(matches!(refused, Err(ContactError::Refused)), "{refused:?}");
    let pending = [entry(ALICE, "pending", "incoming")];
    assert_eq!(states(&env, &bob).await, pending);
}

/// A block the limit refuses is never in force (docs/decisions/0038):
/// alice holds [`MAX_BLOCKS`] blocks, and her block of bob is held at its
/// read of her blocks. Meanwhile no block of bob stands, so his contact
/// request is not refused for one; then the block is refused, and still
/// none stands.
#[tokio::test]
async fn a_block_the_limit_refuses_is_never_in_force() {
    let env = env_with_remotes(&[]).await;
    let (alice, bob) = (local(&env, "alice").await, local(&env, "bob").await);
    seed_blocks(&env, &alice.id(), MAX_BLOCKS, |i| {
        actor(&format!("user{i}@b.example"))
    })
    .await;
    let mut gated = Gated::new(&env, OWNER_BLOCKS).await;
    let list = blocks(&gated);
    let (owner, blocked) = (alice.id(), bob.id());
    let now = SIGNED_AT.unix_timestamp();
    let refused = tokio::spawn(async move { list.block(&owner, &blocked, now).await });
    let read = gated.held().await;

    let (s, body) = ask(&env, &bob, ALICE).await;
    assert_eq!(
        s,
        StatusCode::CREATED,
        "refused for a block not made: {body}"
    );
    gated.hold(None);
    drop(read);
    let refused = done(refused).await;
    assert!(matches!(refused, Err(BlockError::Limit)), "{refused:?}");
    let store = BlockStore::new(env.state.db.clone());
    assert_eq!(store.get(&alice.id(), &bob.id()).await.unwrap(), None);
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
