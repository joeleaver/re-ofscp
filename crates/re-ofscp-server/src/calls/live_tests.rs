//! The `callLimit` race between a join (or move) and a `PATCH`, driven
//! step by step through the book (`live.rs`, `call_limit.rs`): the shell
//! registers, reads the channel, awaits, and resolves under the lock; here
//! each of those steps runs in the interleaving under test.

use super::live::CallBook;
use super::test_support::*;
use super::{Admission, ChannelAccess, JoinRequest, Joined};

fn book() -> CallBook {
    CallBook::new(machine().policy().clone())
}

/// The shell's join step: resolve what was read, under the lock, then join.
fn join(book: &CallBook, read: &super::live::LimitRead<'_>, mut req: JoinRequest) -> Joined {
    let mut calls = book.lock();
    if let Admission::Channel {
        access: ChannelAccess::Allowed { call_limit, .. },
        ..
    } = &mut req.admission
    {
        *call_limit = read.resolve(*call_limit);
    }
    let ids = Ids::default().next();
    calls.join(req, ids, t(0), |_| Ok(())).unwrap()
}

#[test]
fn a_join_that_read_before_a_patch_starts_the_call_with_the_new_limit() {
    let book = book();
    let read = book.read_limit(&id(GROUP), &id(VOICE));
    // The join read revision 1 (limit 5); the PATCH then writes revision 2
    // (limit 2) and reports it while the channel has no call yet.
    let stale = channel_req("jane@a.com", 1, VOICE, allowed_at(Some(5), false, 1));
    book.set_call_limit(GROUP, VOICE, limit_at(Some(2), 2));
    let joined = join(&book, &read, stale);
    assert_eq!(joined.call.limits.max_participants, 2);
    drop(read);
    assert_eq!(book.channels_being_read(), 0);
}

#[test]
fn a_join_that_read_before_a_patch_keeps_the_live_calls_new_limit() {
    let book = book();
    let first = book.read_limit(&id(GROUP), &id(VOICE));
    let req = channel_req("jane@a.com", 1, VOICE, allowed_at(Some(5), false, 1));
    join(&book, &first, req);
    drop(first);
    let read = book.read_limit(&id(GROUP), &id(VOICE));
    let stale = channel_req("bob@a.com", 2, VOICE, allowed_at(Some(5), false, 1));
    book.set_call_limit(GROUP, VOICE, limit_at(Some(3), 2));
    let joined = join(&book, &read, stale);
    assert_eq!(joined.call.limits.max_participants, 3);
}

#[test]
fn a_patch_reported_before_the_read_began_is_not_kept() {
    let book = book();
    // Reported with nobody reading: the write is already in the database
    // for any later read, so nothing is kept.
    book.set_call_limit(GROUP, VOICE, limit_at(Some(2), 2));
    assert_eq!(book.channels_being_read(), 0);
    let read = book.read_limit(&id(GROUP), &id(VOICE));
    let fresh = channel_req("jane@a.com", 1, VOICE, allowed_at(Some(2), false, 2));
    assert_eq!(join(&book, &read, fresh).call.limits.max_participants, 2);
}

#[test]
fn an_abandoned_read_leaves_nothing_behind() {
    let book = book();
    let a = book.read_limit(&id(GROUP), &id(VOICE));
    let b = book.read_limit(&id(GROUP), &id(LOUNGE));
    book.set_call_limit(GROUP, VOICE, limit_at(Some(2), 2));
    assert_eq!(book.channels_being_read(), 2);
    drop(a);
    drop(b);
    assert_eq!(book.channels_being_read(), 0);
}
