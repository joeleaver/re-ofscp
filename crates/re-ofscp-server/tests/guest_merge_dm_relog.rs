//! Moving a direct conversation's log (`messages::relog`; §4.8.1, §7.4;
//! docs/decisions/0036, *Guests*) resumed after a crash at each of its
//! states: a move stopped where a crash would leave it
//! (`Messages::relog_until`) and run again ends exactly as one that ran
//! through. A row that lands under a `rekeyed` log is merged by the next
//! move, which rebuilds the log in a new generation.

mod common;

use common::groups::{Env, Party, env_with_remotes, local};
use common::harness::SIGNED_AT;
use re_ofscp_server::db::{DbError, Ql};
use re_ofscp_server::messages::pager::Mark;
use re_ofscp_server::messages::{Created, Draft, RelogStop, Relogged, Scope, log, validate};
use re_ofscp_server::query::QueryParams;
use re_ofscp_types::wire::{MessageCreate, TimelineItem};
use serde::Deserialize;
use serde_json::json;

/// A target `a`, a guest `g` and their counterparty `b`: the guest's
/// conversation with `b` (`old`) is moved into the target's (`new`).
struct Logs {
    env: Env,
    a: Party,
    g: Party,
    b: Party,
    old: Scope,
    new: Scope,
}

/// The fixture's messages, in merged order.
struct Written {
    merged: Vec<String>,
}

#[derive(Deserialize)]
struct Any {
    #[allow(dead_code)]
    channel_id: String,
}

impl Logs {
    async fn new() -> Self {
        let env = env_with_remotes(&[]).await;
        let a = local(&env, "carol").await;
        let g = local(&env, "gus").await;
        let b = local(&env, "bob").await;
        let old = Scope::dm(ofscp_core::dm_id(&g.id(), &b.id()));
        let new = Scope::dm(ofscp_core::dm_id(&a.id(), &b.id()));
        Self {
            env,
            a,
            g,
            b,
            old,
            new,
        }
    }

    fn at(&self, secs: i64) {
        self.env
            .clock
            .set(SIGNED_AT + time::Duration::seconds(secs));
    }

    fn key(scope: &Scope) -> &str {
        scope.log_key()
    }

    /// The conversation's other participant, whom the move is guarded on.
    fn others(&self) -> [String; 1] {
        [self.b.actor.clone()]
    }

    async fn write(&self, scope: &Scope, author: &Party, text: &str) -> String {
        let body = json!({"content": {"mime": "text/plain", "text": text}});
        let head = validate::head(&body).unwrap();
        let req: MessageCreate = serde_json::from_value(body).unwrap();
        let doc = validate::new_doc(&head.kind, &req, Vec::new()).unwrap();
        let actor = author.id();
        let draft = Draft {
            actor: &actor,
            kind: &head.kind,
            client_message_id: None,
            parent: None,
            doc: &doc,
        };
        match self
            .env
            .state
            .messages
            .in_scope(scope)
            .create(&draft, None)
            .await
            .unwrap()
        {
            Created::New(m) => m.id.to_string(),
            other => panic!("{other:?}"),
        }
    }

    /// Both logs, interleaved in time, with an edit on the guest's side:
    /// merged, the timeline is a1 g1 (as edited) b1 b2 a2: the edit takes
    /// no position of its own (§7.4, lost-conn/ofscp#79).
    async fn fill(&self) -> Written {
        self.at(1);
        let a1 = self.write(&self.new, &self.a, "a1").await;
        self.at(2);
        let g1 = self.write(&self.old, &self.g, "g1").await;
        self.at(3);
        let b1 = self.write(&self.new, &self.b, "b1").await;
        self.at(4);
        let b2 = self.write(&self.old, &self.b, "b2").await;
        self.at(5);
        let edit = json!({"content": {"mime": "text/plain", "text": "g1, edited"}});
        let messages = &self.env.state.messages;
        messages
            .in_scope(&self.old)
            .edit(&self.g.id(), &g1, edit, None)
            .await
            .unwrap();
        self.at(6);
        let a2 = self.write(&self.new, &self.a, "a2").await;
        Written {
            merged: vec![a1, g1, b1, b2, a2],
        }
    }

    /// The ids of `scope`'s history, oldest first, and the page's
    /// `prevCursor`.
    async fn history(&self, scope: &Scope) -> (Vec<String>, Option<String>) {
        let page = self
            .env
            .state
            .messages
            .in_scope(scope)
            .history(&QueryParams::parse(Some("limit=100")))
            .await
            .unwrap();
        let mut ids: Vec<String> = page
            .items
            .iter()
            .map(|i| match i {
                TimelineItem::Message(m) => m.id.to_string(),
                other => panic!("{other:?}"),
            })
            .collect();
        ids.reverse();
        (ids, page.page.prev_cursor)
    }

    async fn state(&self, scope: &Scope) -> Option<String> {
        log::raw_state(&self.env.state.db, Self::key(scope))
            .await
            .unwrap()
            .map(|(s, _)| s)
    }

    /// How many messages and timeline events are still keyed by `scope`.
    async fn rows_under(&self, scope: &Scope) -> usize {
        let mut n = 0;
        for head in [
            "Message.filter(.channel_id == ",
            "TimelineEvent.filter(.channel_id == ",
        ] {
            let q = Ql::new(head).str(Self::key(scope)).raw(")");
            n += self.env.state.db.fetch::<Any>(&q).await.unwrap().len();
        }
        n
    }

    /// Run the move again, as the upgrade's next pass does, and settle it.
    async fn resume(&self) {
        let messages = &self.env.state.messages;
        let (old, new) = (Self::key(&self.old), Self::key(&self.new));
        assert_eq!(
            messages.relog(old, new, &self.others()).await.unwrap(),
            Relogged::Settling
        );
        messages.relogged(old).await.unwrap();
    }

    /// The move ended as one that ran through: one timeline in time
    /// order, in generation `generation`, numbered, open to writes, and
    /// nothing left under the old `dmId`.
    async fn check_merged(&self, w: &Written, generation: i64) {
        let db = &self.env.state.db;
        let (ids, prev) = self.history(&self.new).await;
        assert_eq!(ids, w.merged);
        assert_eq!(
            log::read(db, Self::key(&self.new)).await.unwrap(),
            log::LogState::Open {
                last: 5,
                generation
            }
        );
        // Its cursors carry the new generation.
        let newest = Mark { seq: 5, generation };
        assert_eq!(prev, Some(newest.cursor()));
        // A resume in this generation replays the last two messages; one
        // of the generation before does not place.
        let dm = self.env.state.messages.in_scope(&self.new);
        let since = Mark { seq: 3, generation };
        let replayed = dm.replay_after(since).await.unwrap().unwrap();
        assert_eq!(replayed.iter().map(|r| r.pos).collect::<Vec<_>>(), [4, 5]);
        let stale = Mark {
            seq: 3,
            generation: generation - 1,
        };
        assert_eq!(dm.replay_after(stale).await.unwrap(), None);
        // Numbered afresh, in merged order.
        let last = dm.message(&w.merged[4]).await.unwrap();
        assert_eq!(last.n, Some(5));
        assert_eq!(self.state(&self.old).await.as_deref(), Some("rekeyed"));
        assert_eq!(self.rows_under(&self.old).await, 0);
        // New messages follow the merged ones.
        self.at(20);
        let next = self.write(&self.new, &self.b, "after").await;
        assert_eq!(dm.message(&next).await.unwrap().seq, 6);
    }
}

/// A move stopped at `stop` leaves the logs in `old_state` and
/// `new_state`, and run again ends as one that ran through.
async fn resumes_after(stop: RelogStop, old_state: &str, new_state: &str) {
    let l = Logs::new().await;
    let w = l.fill().await;
    let messages = &l.env.state.messages;
    let (old, new) = (Logs::key(&l.old), Logs::key(&l.new));
    messages
        .relog_until(old, new, &l.others(), stop)
        .await
        .unwrap();
    assert_eq!(
        l.state(&l.old).await.as_deref(),
        Some(old_state),
        "{stop:?}"
    );
    assert_eq!(
        l.state(&l.new).await.as_deref(),
        Some(new_state),
        "{stop:?}"
    );
    l.resume().await;
    l.check_merged(&w, 1).await;
}

#[tokio::test]
async fn a_move_that_runs_through_merges_in_a_new_generation() {
    let l = Logs::new().await;
    let w = l.fill().await;
    l.resume().await;
    l.check_merged(&w, 1).await;
    // Once `rekeyed`, with nothing left behind, a resumed move does
    // nothing, and the generation stays.
    let messages = &l.env.state.messages;
    let (old, new) = (Logs::key(&l.old), Logs::key(&l.new));
    assert_eq!(
        messages.relog(old, new, &l.others()).await.unwrap(),
        Relogged::Nothing
    );
    let read = log::read(&l.env.state.db, new).await.unwrap();
    assert_eq!(read.generation(), 1);
}

#[tokio::test]
async fn a_move_resumes_from_moving() {
    resumes_after(RelogStop::Fenced, "moving", "moving").await;
    resumes_after(RelogStop::TargetHeld, "moving", "moving").await;
}

#[tokio::test]
async fn a_move_resumes_from_merging() {
    resumes_after(RelogStop::Merging, "moving", "merging").await;
    resumes_after(RelogStop::Placed(3), "moving", "merging").await;
}

#[tokio::test]
async fn a_move_resumes_from_settling() {
    resumes_after(RelogStop::Settling, "settling", "open").await;
}

#[tokio::test]
async fn a_late_row_on_a_rekeyed_log_is_merged_in_a_new_generation() {
    let l = Logs::new().await;
    let w = l.fill().await;
    l.resume().await;
    l.check_merged(&w, 1).await;
    // A row lands under the old `dmId` late, at a position the old log
    // handed out before it was fenced: b2, at its old position 2.
    let (old, new) = (Logs::key(&l.old), Logs::key(&l.new));
    let b2 = &w.merged[3];
    let q = Ql::new("Message.filter(.message_id == ")
        .str(b2)
        .raw(").update({ channel_id: ")
        .str(old)
        .raw(", pos: ")
        .str(&format!("{old}:2"))
        .raw(", seq: 2 })");
    l.env.state.db.write_one_object(&q).await.unwrap();
    assert_eq!(l.rows_under(&l.old).await, 1);
    // A cursor issued now, in generation 1.
    let (_, before) = l.history(&l.new).await;
    let before = Mark::parse(&before.unwrap()).unwrap();
    assert_eq!(before.generation, 1);

    // The next move re-merges it, through the `rekeyed` log, and the
    // rebuilt log's cursors are of generation 2.
    let messages = &l.env.state.messages;
    assert_eq!(
        messages.relog(old, new, &l.others()).await.unwrap(),
        Relogged::Settling
    );
    messages.relogged(old).await.unwrap();
    let (ids, prev) = l.history(&l.new).await;
    assert_eq!(ids[..5], w.merged[..]);
    assert_eq!(Mark::parse(&prev.unwrap()).unwrap().generation, 2);
    assert_eq!(l.rows_under(&l.old).await, 0);
    assert_eq!(l.state(&l.old).await.as_deref(), Some("rekeyed"));
    let dm = messages.in_scope(&l.new);
    assert_eq!(dm.replay_after(before).await.unwrap(), None);
    assert!(
        dm.replay_after(Mark {
            generation: 2,
            ..before
        })
        .await
        .unwrap()
        .is_some()
    );
}

#[tokio::test]
async fn a_step_four_that_finds_the_move_moved_on_is_contended() {
    let l = Logs::new().await;
    l.fill().await;
    let messages = &l.env.state.messages;
    let (old, new) = (Logs::key(&l.old), Logs::key(&l.new));
    messages
        .relog_until(old, new, &l.others(), RelogStop::Fenced)
        .await
        .unwrap();
    // The old log is `moving`, not `settling`: nothing to mark.
    let e = messages.relogged(old).await.unwrap_err();
    assert!(matches!(e, DbError::Contended(_)), "{e:?}");
    assert_eq!(l.state(&l.old).await.as_deref(), Some("moving"));
}

#[tokio::test]
async fn a_drop_whose_compare_and_set_fails_purges_nothing() {
    let l = Logs::new().await;
    l.fill().await;
    let messages = &l.env.state.messages;
    let (old, new) = (Logs::key(&l.old), Logs::key(&l.new));
    messages
        .relog_until(old, new, &l.others(), RelogStop::Fenced)
        .await
        .unwrap();
    let rows = l.rows_under(&l.old).await;
    assert!(rows > 0);
    // Read as `settling`, but another process has since moved it on.
    let stale = Some(("settling".to_owned(), 0));
    let e = messages.drop_log_seen(old, stale).await.unwrap_err();
    assert!(matches!(e, DbError::Contended(_)), "{e:?}");
    assert_eq!(l.state(&l.old).await.as_deref(), Some("moving"));
    assert_eq!(l.rows_under(&l.old).await, rows);
}

/// Two processes running the same upgrade: the one whose step 4 finds the
/// old log already `rekeyed` has nothing left to do, and succeeds.
#[tokio::test]
async fn a_step_four_that_finds_the_log_rekeyed_succeeds() {
    let l = Logs::new().await;
    l.fill().await;
    let messages = &l.env.state.messages;
    let (old, new) = (Logs::key(&l.old), Logs::key(&l.new));
    assert_eq!(
        messages.relog(old, new, &l.others()).await.unwrap(),
        Relogged::Settling
    );
    messages.relogged(old).await.unwrap();
    // The loser's compare-and-set from `settling` fails.
    messages.relogged(old).await.unwrap();
    assert_eq!(l.state(&l.old).await.as_deref(), Some("rekeyed"));
}

/// Two processes dropping the same log: the one whose compare-and-set
/// finds the log already `rekeyed` (the other's took it there and has not
/// purged yet) succeeds, and purges.
#[tokio::test]
async fn a_drop_that_finds_the_log_rekeyed_purges() {
    let l = Logs::new().await;
    l.fill().await;
    let messages = &l.env.state.messages;
    let (old, new) = (Logs::key(&l.old), Logs::key(&l.new));
    messages
        .relog_until(old, new, &l.others(), RelogStop::Fenced)
        .await
        .unwrap();
    assert!(l.rows_under(&l.old).await > 0);
    // Read as `moving`; the other process has since taken it `rekeyed`.
    let db = &l.env.state.db;
    assert!(
        log::set_state(db, old, "moving", 0, "rekeyed")
            .await
            .unwrap()
    );
    let stale = Some(("moving".to_owned(), 0));
    messages.drop_log_seen(old, stale).await.unwrap();
    assert_eq!(l.state(&l.old).await.as_deref(), Some("rekeyed"));
    assert_eq!(l.rows_under(&l.old).await, 0);
}

/// §7.4 *Cursors across a merge* (lost-conn/ofscp#79): a moved message
/// takes one position, as it now stands, whatever edits and deletes it
/// had; the merge compares messages' `createdAt` only, ties to the
/// target.
#[tokio::test]
async fn a_moved_message_edited_then_deleted_takes_one_position() {
    let l = Logs::new().await;
    let messages = &l.env.state.messages;
    let moved = messages.in_scope(&l.old);
    // a1 and g1 share a `createdAt`; so do a2 and g2.
    l.at(1);
    let a1 = l.write(&l.new, &l.a, "a1").await;
    let g1 = l.write(&l.old, &l.g, "g1").await;
    l.at(2);
    let edit = json!({"content": {"mime": "text/plain", "text": "g1, edited"}});
    moved.edit(&l.g.id(), &g1, edit, None).await.unwrap();
    l.at(3);
    moved.delete(&l.g.id(), &g1, false, None).await.unwrap();
    let a2 = l.write(&l.new, &l.a, "a2").await;
    let g2 = l.write(&l.old, &l.g, "g2").await;
    l.resume().await;

    let (old, new) = (Logs::key(&l.old), Logs::key(&l.new));
    assert_eq!(
        log::read(&l.env.state.db, new).await.unwrap(),
        log::LogState::Open {
            last: 4,
            generation: 1
        }
    );
    let dm = messages.in_scope(&l.new);
    for (want, id) in [a1, g1.clone(), a2, g2].iter().enumerate() {
        let m = dm.message(id).await.unwrap();
        let want = i64::try_from(want).unwrap() + 1;
        assert_eq!((m.seq, m.n), (want, Some(want)), "{id}");
    }
    assert!(dm.message(&g1).await.unwrap().is_deleted());
    // No timeline event survives the move, on either side.
    for key in [old, new] {
        let q = Ql::new("TimelineEvent.filter(.channel_id == ")
            .str(key)
            .raw(")");
        assert!(l.env.state.db.fetch::<Any>(&q).await.unwrap().is_empty());
    }
}
