//! The scoped message log (`messages::ScopedLog`) over a direct
//! conversation's scope (docs/decisions/0029, "A conversation is a log
//! scope"): every write, read and replay the channel operations use works
//! on a DM log too, and no channel or group operation touches one.

mod common;

use axum::http::StatusCode;
use common::groups::{Env, Party, env_with_remotes, id, local};
use common::harness::SIGNED_AT;
use common::messages::{call, post, public_channel, text};
use ofscp_core::LocalId;
use ofscp_core::ws::{ChannelTyping, TypingState};
use re_ofscp_server::db::Ql;
use re_ofscp_server::messages::pager::Mark;
use re_ofscp_server::messages::{Added, PURGE_GRACE};
use re_ofscp_server::messages::{
    Created, DM_GROUP, Deleted, Draft, MessageError, Parent, ReplayKind, Scope, log,
    validate::{self, Invalid},
};
use re_ofscp_server::messages::{Fanout, Live, Origin};
use re_ofscp_server::query::QueryParams;
use re_ofscp_server::ws::live::HubFanout;
use re_ofscp_server::ws::registry::Admitted;
use re_ofscp_types::Actor;
use re_ofscp_types::wire::{MessageCreate, MessagesPage, ReactionPut, TimelineItem};
use serde_json::json;

/// alice and bob, local, and the scope of their conversation.
struct Cast {
    env: Env,
    alice: Party,
    bob: Party,
    dm: Scope,
}

impl Cast {
    async fn new() -> Self {
        let env = env_with_remotes(&[]).await;
        let alice = local(&env, "alice").await;
        let bob = local(&env, "bob").await;
        let dm = Scope::dm(ofscp_core::dm_id(&alice.id(), &bob.id()));
        Self {
            env,
            alice,
            bob,
            dm,
        }
    }

    /// Write `body` (a `MessageCreate`) by `author` into the DM log.
    async fn write(
        &self,
        author: &Actor,
        body: serde_json::Value,
        parent: Option<Parent>,
    ) -> Result<Created, MessageError> {
        let head = validate::head(&body).unwrap();
        let req: MessageCreate = serde_json::from_value(body).unwrap();
        let doc = validate::new_doc(&head.kind, &req, Vec::new()).unwrap();
        let draft = Draft {
            actor: author,
            kind: &head.kind,
            client_message_id: head.client_message_id.as_deref(),
            parent,
            doc: &doc,
        };
        self.env
            .state
            .messages
            .in_scope(&self.dm)
            .create(&draft, None)
            .await
    }

    async fn new_message(&self, author: &Actor, t: &str) -> String {
        match self
            .write(
                author,
                json!({"content": {"mime": "text/plain", "text": t}}),
                None,
            )
            .await
            .unwrap()
        {
            Created::New(m) => m.id.to_string(),
            other => panic!("{other:?}"),
        }
    }

    async fn history(&self, query: &str) -> MessagesPage {
        self.env
            .state
            .messages
            .in_scope(&self.dm)
            .history(&QueryParams::parse(Some(query)))
            .await
            .unwrap()
    }
}

fn ids(page: &MessagesPage) -> Vec<String> {
    page.items
        .iter()
        .map(|i| match i {
            TimelineItem::Message(m) => m.id.to_string(),
            other => panic!("{other:?}"),
        })
        .collect()
}

#[tokio::test]
async fn a_dm_log_creates_dedupes_edits_and_tombstones() {
    let cast = Cast::new().await;
    let (alice, bob) = (cast.alice.id(), cast.bob.id());
    let messages = &cast.env.state.messages;
    let dm = messages.in_scope(&cast.dm);

    let body = json!({"clientMessageId": "c-1", "content": {"mime": "text/plain", "text": "hi"}});
    let Created::New(first) = cast.write(&alice, body.clone(), None).await.unwrap() else {
        panic!("not new");
    };
    assert_eq!(first.scope, cast.dm);
    assert_eq!((first.seq, first.n), (1, Some(1)));
    // The rows carry the dmId and the empty group.
    assert_eq!(first.scope.log_key(), cast.dm.log_key());
    assert_eq!(first.scope.group_key(), DM_GROUP);
    assert!(matches!(
        log::read(messages.store().db(), cast.dm.log_key())
            .await
            .unwrap(),
        log::LogState::Open {
            last: 1,
            generation: 0
        }
    ));

    // The same clientMessageId again: the duplicate lookup, and a create
    // that races past it, both answer the first message.
    assert_eq!(
        dm.duplicate(&alice, "c-1").await.unwrap(),
        Some(first.clone())
    );
    assert_eq!(dm.duplicate(&bob, "c-1").await.unwrap(), None);
    assert_eq!(
        cast.write(&alice, body, None).await.unwrap(),
        Created::Existing(first.clone())
    );
    // Its ordinals were given back: the next message is the second.
    let second = cast.new_message(&bob, "yo").await;
    assert_eq!(dm.message(&second).await.unwrap().n, Some(2));

    // Only the author edits.
    let edit = json!({"content": {"mime": "text/plain", "text": "hello"}});
    assert!(matches!(
        dm.edit(&bob, first.id.as_str(), edit.clone(), None).await,
        Err(MessageError::Forbidden(_))
    ));
    let edited = dm
        .edit(&alice, first.id.as_str(), edit, None)
        .await
        .unwrap();
    assert_eq!(edited.revision, 1);
    assert_eq!(edited.doc.content.unwrap().text, "hello");

    // Only the author deletes, unless the caller allows moderation.
    assert!(matches!(
        dm.delete(&bob, first.id.as_str(), false, None).await,
        Err(MessageError::Forbidden(_))
    ));
    assert_eq!(
        dm.delete(&alice, first.id.as_str(), false, None)
            .await
            .unwrap(),
        Deleted::Now
    );
    let gone = dm.message(first.id.as_str()).await.unwrap();
    assert!(gone.is_deleted());
    assert!(matches!(
        dm.delete(&alice, first.id.as_str(), false, None).await,
        Ok(Deleted::Already(_))
    ));
    // A tombstone takes no edit.
    let late = json!({"content": {"mime": "text/plain", "text": "late"}});
    assert!(matches!(
        dm.edit(&alice, first.id.as_str(), late, None).await,
        Err(MessageError::NotFound(_))
    ));
    // A moderating caller may delete another's message.
    assert_eq!(
        dm.delete(&alice, &second, true, None).await.unwrap(),
        Deleted::Now
    );
    // Two creates, an edit and two deletes, plus the duplicate's position:
    // its ordinals were given back, its position is a gap.
    assert!(matches!(
        log::read(messages.store().db(), cast.dm.log_key())
            .await
            .unwrap(),
        log::LogState::Open {
            last: 6,
            generation: 0
        }
    ));
    assert_eq!(
        ids(&cast.history("").await),
        [second.as_str(), first.id.as_str()]
    );
}

#[tokio::test]
async fn a_dm_log_pages_history_replies_and_reactions() {
    let cast = Cast::new().await;
    let (alice, bob) = (cast.alice.id(), cast.bob.id());
    let dm = cast.env.state.messages.in_scope(&cast.dm);
    let mut m = Vec::new();
    for i in 0..5 {
        m.push(cast.new_message(&alice, &format!("m{i}")).await);
    }

    // Newest first, two at a time.
    let all = cast.history("").await;
    assert_eq!(
        ids(&all),
        [
            m[4].as_str(),
            m[3].as_str(),
            m[2].as_str(),
            m[1].as_str(),
            m[0].as_str()
        ]
    );
    let p1 = cast.history("limit=2").await;
    assert_eq!(ids(&p1), [m[4].as_str(), m[3].as_str()]);
    let c1 = p1.page.next_cursor.clone().unwrap();
    let p2 = cast.history(&format!("limit=2&cursor={c1}")).await;
    assert_eq!(ids(&p2), [m[2].as_str(), m[1].as_str()]);
    let c2 = p2.page.next_cursor.clone().unwrap();
    let p3 = cast.history(&format!("limit=2&cursor={c2}")).await;
    assert_eq!(ids(&p3), [m[0].as_str()]);
    assert_eq!(p3.page.next_cursor, None);

    // A reply in the log.
    let parent = dm.message(m[0].as_str()).await.unwrap();
    let reply = json!({"content": {"mime": "text/plain", "text": "re"}});
    let Created::New(r) = cast
        .write(&bob, reply, Some(Parent::InLog(Box::new(parent.clone()))))
        .await
        .unwrap()
    else {
        panic!("not new");
    };
    assert_eq!(r.parent_id.as_ref(), Some(&parent.id));
    let replies = dm.replies(&m[0], &QueryParams::parse(None)).await.unwrap();
    assert_eq!(ids(&replies), [r.id.to_string()]);

    // Reactions: added once, idempotent, listed, removed once.
    let put = ReactionPut::default();
    let first = dm
        .add_reaction(&bob, &m[1], "up", Ok(&put), None)
        .await
        .unwrap();
    let Added::New(stored) = first else {
        panic!("not new");
    };
    assert_eq!(
        dm.add_reaction(&bob, &m[1], "up", Ok(&put), None)
            .await
            .unwrap(),
        Added::Existing(stored.clone())
    );
    let listed = dm
        .reactions(&m[1], &QueryParams::parse(None))
        .await
        .unwrap();
    assert_eq!(listed.items, [stored.to_wire()]);
    // A malformed body is answered only after the message checks.
    assert!(matches!(
        dm.add_reaction(&bob, &m[1], "down", Err(Invalid("bad".to_owned())), None)
            .await,
        Err(MessageError::Invalid(_))
    ));
    assert!(dm.remove_reaction(&bob, &m[1], "up", None).await.unwrap());
    assert!(!dm.remove_reaction(&bob, &m[1], "up", None).await.unwrap());
    let listed = dm
        .reactions(&m[1], &QueryParams::parse(None))
        .await
        .unwrap();
    assert!(listed.items.is_empty());

    // A tombstone takes no new reaction.
    dm.delete(&alice, &m[2], false, None).await.unwrap();
    assert!(matches!(
        dm.add_reaction(&bob, &m[2], "up", Ok(&put), None).await,
        Err(MessageError::NotFound(_))
    ));
}

#[tokio::test]
async fn a_dm_log_replays_after_a_position() {
    let cast = Cast::new().await;
    let alice = cast.alice.id();
    let dm = cast.env.state.messages.in_scope(&cast.dm);
    let a = cast.new_message(&alice, "a").await;
    let b = cast.new_message(&alice, "b").await;
    let edit = json!({"content": {"mime": "text/plain", "text": "a2"}});
    dm.edit(&alice, &a, edit, None).await.unwrap();
    dm.delete(&alice, &b, false, None).await.unwrap();

    let replayed = dm
        .replay_after(Mark {
            seq: 1,
            generation: 0,
        })
        .await
        .unwrap()
        .unwrap();
    let got: Vec<(i64, ReplayKind, String)> = replayed
        .iter()
        .map(|r| (r.pos, r.kind, r.message.id.to_string()))
        .collect();
    assert_eq!(
        got,
        [
            (2, ReplayKind::Created, b.clone()),
            (3, ReplayKind::Updated, a.clone()),
            (4, ReplayKind::Deleted, b.clone()),
        ]
    );
    // Each replays the message as it stands now: `b` is a tombstone even
    // where it was created.
    assert!(replayed[0].message.is_deleted());
    assert_eq!(replayed[1].message.doc.content.as_ref().unwrap().text, "a2");
    // A DM log's events are each a `dm.message` (§7.4).
    assert!(
        replayed
            .iter()
            .all(|r| matches!(r.live(), Live::DmMessage(d) if d.message.id == r.message.id))
    );
    // Nothing after the end; past the end is truncated.
    assert_eq!(
        dm.replay_after(Mark {
            seq: 4,
            generation: 0
        })
        .await
        .unwrap(),
        Some(Vec::new())
    );
    assert_eq!(
        dm.replay_after(Mark {
            seq: 5,
            generation: 0
        })
        .await
        .unwrap(),
        None
    );
    // A cursor of another generation of the log no longer places.
    let stale = Mark {
        seq: 4,
        generation: 1,
    };
    assert_eq!(dm.replay_after(stale).await.unwrap(), None);
}

#[tokio::test]
async fn channel_and_group_deletion_and_the_sweeper_leave_a_dm_log_alone() {
    let cast = Cast::new().await;
    let (env, alice) = (&cast.env, cast.alice.id());
    let messages = &env.state.messages;
    let db = messages.store().db();
    let dm = messages.in_scope(&cast.dm);
    let kept = cast.new_message(&alice, "kept").await;
    dm.add_reaction(&alice, &kept, "up", Ok(&ReactionPut::default()), None)
        .await
        .unwrap();
    dm.edit(
        &alice,
        &kept,
        json!({"content": {"mime": "text/plain", "text": "kept2"}}),
        None,
    )
    .await
    .unwrap();

    // A channel deleted, and a whole group deleted, each with messages.
    let one = public_channel(env, &cast.alice).await;
    let x = id(&post(env, &cast.alice, &one, text("x")).await);
    let (s, _) = call(env, Some(&cast.alice), "DELETE", &one.channel(), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let two = public_channel(env, &cast.alice).await;
    let y = id(&post(env, &cast.alice, &two, text("y")).await);
    let (s, _) = call(
        env,
        Some(&cast.alice),
        "DELETE",
        &format!("/api/groups/{}", two.g),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let now = SIGNED_AT.unix_timestamp();
    env.state.groups.sweep(now).await.unwrap();
    // Both purges of both closed logs, and then the logs dropped.
    let grace = PURGE_GRACE.as_secs() as i64;
    assert_eq!(messages.sweep(now).await.unwrap(), 2);
    assert_eq!(messages.sweep(now + grace + 1).await.unwrap(), 2);
    assert_eq!(messages.sweep(now + 2 * grace + 2).await.unwrap(), 0);

    // Closing "the group" or "the channel" of a DM row changes nothing:
    // no group has the empty id.
    log::close_group(db, DM_GROUP).await.unwrap();
    log::close_channel(db, DM_GROUP, cast.dm.log_key())
        .await
        .unwrap();

    // The DM log is open and whole: its message, its edit, its reaction.
    assert!(matches!(
        log::read(db, cast.dm.log_key()).await.unwrap(),
        log::LogState::Open {
            last: 2,
            generation: 0
        }
    ));
    let m = dm.message(&kept).await.unwrap();
    assert_eq!(m.doc.content.unwrap().text, "kept2");
    let reactions = dm
        .reactions(&kept, &QueryParams::parse(None))
        .await
        .unwrap();
    assert_eq!(reactions.items.len(), 1);
    assert_eq!(
        dm.replay_after(Mark {
            seq: 0,
            generation: 0
        })
        .await
        .unwrap()
        .unwrap()
        .len(),
        2
    );
    // And it still takes writes.
    let next = cast.new_message(&alice, "after").await;
    assert_eq!(dm.message(&next).await.unwrap().seq, 3);
    // The channels' messages are gone, by contrast.
    let store = messages.store();
    assert!(store.message(&one.c, &x).await.unwrap().is_none());
    assert!(store.message(&two.c, &y).await.unwrap().is_none());
}

#[tokio::test]
async fn the_hub_delivers_a_dm_scope_to_its_topic_subscribers_only() {
    let cast = Cast::new().await;
    let env = &cast.env;
    let hub = &env.state.ws;
    let registry = hub.registry();
    let fanout = HubFanout::new(env.state.groups.clone());
    fanout.attach(hub);

    // One connection on the conversation's topic, one on another topic,
    // and one subscribed to nothing that sent the command.
    let mut conns = Vec::new();
    for (client, topic) in [
        ("c1", Some(cast.dm.log_key())),
        ("c2", Some("chn_other")),
        ("c3", None),
    ] {
        let Admitted {
            id, shared, events, ..
        } = registry.admit(client).unwrap();
        registry.authenticate(id, &cast.alice.id(), client).unwrap();
        if let Some(topic) = topic {
            let topics = [topic.to_owned()];
            let g = registry.hold_new(id, &topics, None).unwrap().unwrap()[0].generation;
            registry
                .grant(id, &[(topic.to_owned(), g)], None, |_| Vec::new())
                .unwrap();
        }
        conns.push((id, shared, events));
    }
    let live = Live::Typing(ChannelTyping {
        channel_id: LocalId::new("chn_x").unwrap(),
        user: cast.alice.id(),
        state: TypingState::Start,
    });
    let origin = Origin {
        conn: conns[2].0,
        correlation_id: "cmd-1".to_owned(),
    };
    fanout.deliver(&cast.dm, live, Some(&origin)).await;

    let mut got = Vec::new();
    for (_, _, events) in &mut conns {
        let mut texts = Vec::new();
        while let Ok(t) = events.try_recv() {
            texts.push(serde_json::from_str::<serde_json::Value>(&t).unwrap());
        }
        got.push(texts);
    }
    assert_eq!(got[0].len(), 1, "{got:?}");
    assert_eq!(got[0][0]["type"], "channel.typing");
    assert!(got[0][0].get("correlationId").is_none());
    assert!(got[1].is_empty(), "{got:?}");
    assert_eq!(got[2].len(), 1, "{got:?}");
    assert_eq!(got[2][0]["correlationId"], "cmd-1");
}

/// Leave a reply to `parent` by `author` pending on the DM log as a
/// process that stopped part-way would: its log position and its reply
/// position taken, but no message written.
async fn stall_dm_reply(cast: &Cast, author: &Actor, parent: &str) {
    #[derive(serde::Deserialize)]
    struct Log {
        last_seq: i64,
        message_count: i64,
    }
    let db = &cast.env.state.db;
    let key = cast.dm.log_key();
    let q = Ql::new("ChannelLog.filter(.channel_id == ")
        .str(key)
        .raw(")");
    let log = db.one::<Log>(&q).await.unwrap().data;
    let q = Ql::new("ChannelLog.filter(.channel_id == ")
        .str(key)
        .raw(").update({ last_seq: ")
        .int(log.last_seq + 1)
        .raw(", message_count: ")
        .int(log.message_count + 1)
        .raw(", pending_id: \"msg_stalled\", pending_author: ")
        .str(&author.to_string())
        .raw(", pending_parent: ")
        .str(parent)
        .raw(" })");
    db.execute(&q).await.unwrap();
    let seq = cast
        .env
        .state
        .messages
        .in_scope(&cast.dm)
        .message(parent)
        .await
        .unwrap()
        .reply_seq;
    let q = Ql::new("Message.filter(.message_id == ")
        .str(parent)
        .raw(").update({ reply_seq: ")
        .int(seq + 1)
        .raw(" })");
    db.execute(&q).await.unwrap();
}

#[tokio::test]
async fn a_dm_reply_left_part_way_gives_its_position_back() {
    let cast = Cast::new().await;
    let (alice, bob) = (cast.alice.id(), cast.bob.id());
    let dm = cast.env.state.messages.in_scope(&cast.dm);
    let parent = cast.new_message(&alice, "parent").await;
    let reply = |t: &str| json!({"content": {"mime": "text/plain", "text": t}});
    let p = dm.message(&parent).await.unwrap();
    cast.write(&bob, reply("one"), Some(Parent::InLog(Box::new(p))))
        .await
        .unwrap();
    stall_dm_reply(&cast, &bob, &parent).await;
    assert_eq!(dm.message(&parent).await.unwrap().reply_seq, 2);

    // The next create settles the stalled one: the DM parent's counter is
    // given back, so `replyCount` counts exactly the replies written.
    let p = dm.message(&parent).await.unwrap();
    let Created::New(two) = cast
        .write(&bob, reply("two"), Some(Parent::InLog(Box::new(p))))
        .await
        .unwrap()
    else {
        panic!("not new")
    };
    assert_eq!(two.reply_n, Some(2), "the given-back position is reused");
    let p = dm.message(&parent).await.unwrap();
    assert_eq!(p.reply_seq, 2);
    assert_eq!(p.to_wire().reply_count, Some(2));
}
