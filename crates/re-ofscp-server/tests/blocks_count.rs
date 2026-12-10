//! The block limit kept on a per-account count (docs/decisions/0038), on
//! a real rhypedb-server: concurrent blocks at the limit, unblocks giving
//! places back, an account that blocked before counts existed, and a place
//! leaked by a block that never wrote its row.

mod common;

use std::sync::Arc;

use common::contacts::{actor, seed_blocks};
use common::groups::{Env, env_with_remotes, local};
use common::harness::SIGNED_AT;
use futures_util::future::join_all;
use re_ofscp_server::blocks::count::{BlockCounts, GRACE_SECS, Reserve};
use re_ofscp_server::blocks::store::{BlockStore, UNBLOCKING};
use re_ofscp_server::blocks::{BlockError, BlockList, MARK_ABANDONED_SECS, MAX_BLOCKS};
use re_ofscp_types::Actor;

fn counts(env: &Env) -> BlockCounts {
    let store = BlockStore::new(env.state.db.clone());
    BlockCounts::new(env.state.db.clone(), store)
}

fn list(env: &Env) -> Arc<BlockList> {
    env.state.blocks.clone()
}

/// `owner`'s blocks as stored, and its count.
async fn held(env: &Env, owner: &Actor) -> (usize, i64) {
    let store = BlockStore::new(env.state.db.clone());
    let rows = store.list_all(owner).await.unwrap().len();
    let count = counts(env).get(owner).await.unwrap().unwrap().count;
    (rows, count)
}

/// An account that blocked before counts existed holds one short of the
/// limit; eight blocks race for the last place. Exactly one is made, the
/// rest are refused, and the count is the rows.
#[tokio::test]
async fn concurrent_blocks_at_the_limit_leave_room_for_one() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await.id();
    seed_blocks(&env, &alice, MAX_BLOCKS - 1, |i| {
        actor(&format!("user{i}@b.example"))
    })
    .await;
    let now = SIGNED_AT.unix_timestamp();
    let racing = (0..8).map(|i| {
        let (list, alice) = (list(&env), alice.clone());
        tokio::spawn(async move {
            let late = actor(&format!("late{i}@c.example"));
            list.block(&alice, &late, now).await
        })
    });
    let outcomes: Vec<_> = join_all(racing)
        .await
        .into_iter()
        .map(|j| j.unwrap())
        .collect();
    let made = outcomes
        .iter()
        .filter(|o| matches!(o, Ok((_, true))))
        .count();
    let refused = outcomes
        .iter()
        .filter(|o| matches!(o, Err(BlockError::Limit)))
        .count();
    assert_eq!((made, refused), (1, 7), "{outcomes:?}");
    assert_eq!(held(&env, &alice).await, (MAX_BLOCKS, MAX_BLOCKS as i64));
}

/// At the limit a block is refused; an unblock gives its place back, once
/// however often it is repeated, and the next block takes it.
#[tokio::test]
async fn an_unblock_gives_its_place_back_once() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await.id();
    seed_blocks(&env, &alice, MAX_BLOCKS, |i| {
        actor(&format!("user{i}@b.example"))
    })
    .await;
    let now = SIGNED_AT.unix_timestamp();
    let list = list(&env);
    let new = actor("new@c.example");
    let refused = list.block(&alice, &new, now).await;
    assert!(matches!(refused, Err(BlockError::Limit)), "{refused:?}");

    let gone = actor("user7@b.example");
    let unblocks = (0..4).map(|_| list.unblock(&alice, &gone, now));
    for u in join_all(unblocks).await {
        u.unwrap();
    }
    assert_eq!(
        held(&env, &alice).await,
        (MAX_BLOCKS - 1, MAX_BLOCKS as i64 - 1)
    );
    assert!(list.block(&alice, &new, now).await.unwrap().1);
    let newer = actor("newer@c.example");
    let refused = list.block(&alice, &newer, now).await;
    assert!(matches!(refused, Err(BlockError::Limit)), "{refused:?}");
    assert_eq!(held(&env, &alice).await, (MAX_BLOCKS, MAX_BLOCKS as i64));
}

/// A block that reserved its place and never wrote its row (a crash
/// between the two) leaves the count one over. At the limit that refuses
/// a block the rows have room for, until the count and rows have stood
/// unchanged for the grace; then the count is corrected and the block
/// made.
#[tokio::test]
async fn a_leaked_place_is_corrected_after_the_grace() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await.id();
    seed_blocks(&env, &alice, MAX_BLOCKS - 1, |i| {
        actor(&format!("user{i}@b.example"))
    })
    .await;
    let now = SIGNED_AT.unix_timestamp();
    let leaked = counts(&env).reserve(&alice, MAX_BLOCKS, now).await.unwrap();
    assert_eq!(leaked, Reserve::Reserved);
    assert_eq!(
        held(&env, &alice).await,
        (MAX_BLOCKS - 1, MAX_BLOCKS as i64)
    );

    let list = list(&env);
    let new = actor("new@c.example");
    for at in [now, now + 1, now + GRACE_SECS - 1] {
        let refused = list.block(&alice, &new, at).await;
        assert!(
            matches!(refused, Err(BlockError::Limit)),
            "at {at}: {refused:?}"
        );
    }
    assert!(list.block(&alice, &new, now + GRACE_SECS).await.unwrap().1);
    assert_eq!(held(&env, &alice).await, (MAX_BLOCKS, MAX_BLOCKS as i64));
}

/// A count that moves within the grace is not corrected: the look is
/// begun again, so a reservation in flight is never taken for a leak.
#[tokio::test]
async fn a_count_that_moved_is_looked_at_again() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await.id();
    seed_blocks(&env, &alice, MAX_BLOCKS - 1, |i| {
        actor(&format!("user{i}@b.example"))
    })
    .await;
    let now = SIGNED_AT.unix_timestamp();
    let c = counts(&env);
    assert_eq!(
        c.reserve(&alice, MAX_BLOCKS, now).await.unwrap(),
        Reserve::Reserved
    );
    let list = list(&env);
    let new = actor("new@c.example");
    // A first look, then the count moves (a place given back and taken).
    assert!(list.block(&alice, &new, now).await.is_err());
    c.release(&alice).await.unwrap();
    let again = c.reserve(&alice, MAX_BLOCKS, now + 1).await.unwrap();
    assert_eq!(again, Reserve::Reserved);
    // A grace after the first look, but not after the count moved.
    let at = now + GRACE_SECS;
    assert!(matches!(
        list.block(&alice, &new, at).await,
        Err(BlockError::Limit)
    ));
    assert!(list.block(&alice, &new, at + GRACE_SECS).await.unwrap().1);
}

/// A block that meets a row an unblock has marked, before that unblock
/// deletes it, answers 409 and leaves the row standing; once the unblock
/// has deleted it and given its place back, the retry makes the block,
/// and the count is the rows.
#[tokio::test]
async fn a_block_that_meets_an_unblock_half_done_asks_for_a_retry() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await.id();
    let bob = actor("bob@b.example");
    let now = SIGNED_AT.unix_timestamp();
    let (list, store, counts) = (
        list(&env),
        BlockStore::new(env.state.db.clone()),
        counts(&env),
    );
    list.block(&alice, &bob, now).await.unwrap();

    // An unblock marks the row, and stops there for now.
    let row = store.get(&alice, &bob).await.unwrap().unwrap();
    let marked = store.mark_unblocking(&row, now).await.unwrap().unwrap();

    let raced = list.block(&alice, &bob, now + 1).await;
    assert!(matches!(raced, Err(BlockError::Contended)), "{raced:?}");
    assert_eq!(store.get(&alice, &bob).await.unwrap(), Some(marked.clone()));

    // The unblock's delete and give-back land; the retry is made.
    store.delete_exact(&marked).await.unwrap();
    counts.release(&alice).await.unwrap();
    let (block, made) = list.block(&alice, &bob, now + 1).await.unwrap();
    assert_eq!(block.user, bob);
    assert!(made);
    assert_eq!(held(&env, &alice).await, (1, 1));
}

/// An unblock that marked a row and then failed (its delete never landed)
/// leaves the row marked. At the limit, a block of the same actor long
/// after takes the row back: the actor stays blocked throughout, the
/// count is the rows, and the stuck unblock's late delete misses.
#[tokio::test]
async fn a_block_takes_back_a_row_an_abandoned_unblock_marked() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await.id();
    seed_blocks(&env, &alice, MAX_BLOCKS, |i| {
        actor(&format!("user{i}@b.example"))
    })
    .await;
    let now = SIGNED_AT.unix_timestamp();
    let (list, store, counts) = (
        list(&env),
        BlockStore::new(env.state.db.clone()),
        counts(&env),
    );
    let again = actor("user7@b.example");
    counts.ensure(&alice).await.unwrap();
    let row = store.get(&alice, &again).await.unwrap().unwrap();
    let marked = store.mark_unblocking(&row, now).await.unwrap().unwrap();

    let soon = list
        .block(&alice, &again, now + MARK_ABANDONED_SECS - 1)
        .await;
    assert!(matches!(soon, Err(BlockError::Contended)), "{soon:?}");

    let (block, made) = list
        .block(&alice, &again, now + MARK_ABANDONED_SECS)
        .await
        .unwrap();
    assert_eq!(block.user, again);
    assert!(!made, "the block stood all along");
    let taken = store.get(&alice, &again).await.unwrap().unwrap();
    assert!(!taken.rev.starts_with(UNBLOCKING), "{taken:?}");

    store.delete_exact(&marked).await.unwrap();
    assert!(store.get(&alice, &again).await.unwrap().is_some());
    assert_eq!(held(&env, &alice).await, (MAX_BLOCKS, MAX_BLOCKS as i64));
}

/// An account that blocked before counts existed: an unblock of someone it
/// does not block writes nothing and makes no count (so it never lists the
/// account's rows); the first unblock that finds a block makes the count
/// from the rows and then gives that block's place back.
#[tokio::test]
async fn a_no_op_unblock_makes_no_count() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await.id();
    seed_blocks(&env, &alice, 3, |i| actor(&format!("user{i}@b.example"))).await;
    let now = SIGNED_AT.unix_timestamp();
    let list = list(&env);

    list.unblock(&alice, &actor("stranger@c.example"), now)
        .await
        .unwrap();
    assert!(counts(&env).get(&alice).await.unwrap().is_none());

    list.unblock(&alice, &actor("user1@b.example"), now)
        .await
        .unwrap();
    assert_eq!(held(&env, &alice).await, (2, 2));
}
