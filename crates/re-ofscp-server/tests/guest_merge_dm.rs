//! A guest merge (§4.8.1; docs/decisions/0032) of a direct conversation's
//! log (`messages::Scope::Dm`, docs/decisions/0036): the guest's messages
//! and reactions there become the target's, as in a channel's.
//!
//! The conversations (`DmPair`, `DmEntry`) are re-keyed under the
//! re-derived `dmId` (`dms::rekey`); the log itself still keeps its old
//! `dmId` here.

mod common;

use axum::http::StatusCode;
use common::dms::{consent, dm, listed, problem, send, sent};
use common::groups::Env;
use common::upgrade::{PASSWORD, account, merge, setup};
use ofscp_core::DmId;
use re_ofscp_server::messages::{Added, Created, Draft, Scope, validate};
use re_ofscp_server::query::QueryParams;
use re_ofscp_types::Actor;
use re_ofscp_types::wire::{MessageCreate, ReactionPut, TimelineItem};
use serde_json::json;

/// Write `t` by `author` into `dm`; its id.
async fn write(env: &Env, dm: &Scope, author: &Actor, t: &str) -> String {
    let body = json!({"content": {"mime": "text/plain", "text": t}});
    let head = validate::head(&body).unwrap();
    let req: MessageCreate = serde_json::from_value(body).unwrap();
    let doc = validate::new_doc(&head.kind, &req, Vec::new()).unwrap();
    let draft = Draft {
        actor: author,
        kind: &head.kind,
        client_message_id: head.client_message_id.as_deref(),
        parent: None,
        doc: &doc,
    };
    match env
        .state
        .messages
        .in_scope(dm)
        .create(&draft, None)
        .await
        .unwrap()
    {
        Created::New(m) => m.id.to_string(),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_merge_moves_the_guests_messages_and_reactions_in_a_dm_log() {
    let (env, _alice, _chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    let _carol = account(&env, "carol").await;
    let g = Actor::parse_canonical(&guest.actor).unwrap();
    let b = Actor::parse_canonical(&bob.actor).unwrap();
    let dm = Scope::dm(ofscp_core::dm_id(&g, &b));
    let mine = write(&env, &dm, &g, "from the guest").await;
    let theirs = write(&env, &dm, &b, "from bob").await;
    let log = env.state.messages.in_scope(&dm);
    let put = ReactionPut::default();
    let added = log
        .add_reaction(&g, &theirs, "up", Ok(&put), None)
        .await
        .unwrap();
    assert!(matches!(added, Added::New(_)));

    let (s, p) = merge(&env, &guest, "carol", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");

    let page = log.history(&QueryParams::parse(None)).await.unwrap();
    let mut authors: Vec<(String, String)> = page
        .items
        .iter()
        .map(|i| match i {
            TimelineItem::Message(m) => (m.id.to_string(), m.author.to_string()),
            other => panic!("{other:?}"),
        })
        .collect();
    authors.sort();
    let mut want = vec![
        (mine, "carol@providera.com".to_owned()),
        (theirs.clone(), bob.actor.clone()),
    ];
    want.sort();
    assert_eq!(authors, want);
    let reactions = log
        .reactions(&theirs, &QueryParams::parse(None))
        .await
        .unwrap();
    let by: Vec<String> = reactions
        .items
        .iter()
        .map(|r| r.author.to_string())
        .collect();
    assert_eq!(by, ["carol@providera.com"]);
}

#[tokio::test]
async fn a_merge_rekeys_the_guests_conversations_and_their_consent() {
    let (env, _alice, _chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    let carol = account(&env, "carol").await;
    // The target's own conversation with bob, which bob declined.
    sent(&env, &carol, &bob, "t1", "hi bob").await;
    let carol_bob = dm(&carol, &bob);
    assert_eq!(
        consent(&env, &bob, &carol_bob, "decline").await.0,
        StatusCode::OK
    );
    // The guest's: with bob (a request for him), and with its own target.
    sent(&env, &guest, &bob, "g1", "hi from the guest").await;
    sent(&env, &guest, &carol, "g2", "hi me").await;
    let guest_bob = dm(&guest, &bob);
    assert_eq!(
        listed(&env, &bob, &guest_bob).await.unwrap()["consent"],
        "request"
    );

    let (s, p) = merge(&env, &guest, "carol", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");

    // Bob holds one conversation with carol, still declined (§6.9:
    // `declined` wins), and none with the guest.
    assert_eq!(
        listed(&env, &bob, &carol_bob).await.unwrap()["consent"],
        "declined"
    );
    assert_eq!(listed(&env, &bob, &guest_bob).await, None);
    // Carol keeps hers with bob, and none with herself.
    assert!(listed(&env, &carol, &carol_bob).await.is_some());
    assert_eq!(listed(&env, &carol, &dm(&guest, &carol)).await, None);
    // The pairs moved with them.
    let store = env.state.dms.store();
    let pair = |id: &str| DmId::parse(id).unwrap();
    assert!(store.pair(&pair(&guest_bob)).await.unwrap().is_none());
    assert!(
        store
            .pair(&pair(&dm(&guest, &carol)))
            .await
            .unwrap()
            .is_none()
    );
    assert!(store.pair(&pair(&carol_bob)).await.unwrap().is_some());
    // The refusal stands for the merged sender.
    let refused = send(&env, &carol, &bob, "t2", "please").await;
    problem(&refused, StatusCode::FORBIDDEN, "dm_refused");
}
