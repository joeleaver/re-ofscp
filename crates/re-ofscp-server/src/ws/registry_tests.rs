use super::*;

fn limits() -> Limits {
    Limits {
        max_connections: 5,
        per_client: 3,
        per_actor: 2,
        per_remote_group: 2,
        max_subscriptions: 2,
        max_presence_subscriptions: 2,
        outbound_queue: 4,
        held_max: 2,
    }
}

fn local() -> Authority {
    Authority::parse_canonical("a.example").unwrap()
}

fn actor(s: &str) -> Actor {
    Actor::parse_canonical(s).unwrap()
}

fn text(s: &str) -> Arc<str> {
    Arc::from(s)
}

/// Subscribe connection `id` to `topic` and grant it: its generation.
fn subscribe(r: &Registry, id: ConnId, topic: &str) -> u64 {
    let g = r.hold_new(id, &[topic.to_owned()], None).unwrap().unwrap()[0].generation;
    r.grant(id, &[(topic.to_owned(), g)], None, |_| Vec::new())
        .unwrap();
    g
}

/// Hold `topics` on connection `id` and grant them all, keeping only the
/// events of `only` if given: what was acked.
fn grant_all(
    r: &Registry,
    id: ConnId,
    topics: &[&str],
    only: Option<&str>,
) -> Result<Vec<String>, OverCap> {
    let include = only.map(|k| Arc::new(HashSet::from([k.to_owned()])));
    let topics: Vec<String> = topics.iter().map(|&t| t.to_owned()).collect();
    let holds = r.hold_new(id, &topics, include.clone()).unwrap()?;
    let granted: Vec<(String, u64)> = topics
        .into_iter()
        .zip(holds)
        .map(|(t, h)| (t, h.generation))
        .collect();
    r.grant(id, &granted, include, |_| Vec::new())
}

fn fresh(holds: Option<Result<Vec<Hold>, OverCap>>) -> Option<Vec<bool>> {
    holds.map(|h| h.unwrap().into_iter().map(|h| h.fresh).collect())
}

fn drain(rx: &mut mpsc::Receiver<Arc<str>>) -> Vec<String> {
    let mut out = Vec::new();
    while let Ok(t) = rx.try_recv() {
        out.push(t.to_string());
    }
    out
}

#[test]
fn caps_per_client_actor_and_remote_group() {
    let r = Registry::new(limits(), local());
    let a = r.admit("c1").unwrap().id;
    let b = r.admit("c1").unwrap().id;
    let c = r.admit("c1").unwrap().id;
    assert_eq!(r.admit("c1").unwrap_err(), Refused::Client);
    let d = r.admit("c2").unwrap().id;
    let e = r.admit("c3").unwrap().id;
    assert_eq!(r.admit("c4").unwrap_err(), Refused::Full);

    let alice = actor("alice@a.example");
    r.authenticate(a, &alice, "k1").unwrap();
    r.authenticate(b, &alice, "k2").unwrap();
    assert_eq!(r.authenticate(c, &alice, "k3"), Err(Refused::Actor));

    // Remote providers under one registrable domain share a cap.
    r.authenticate(c, &actor("bob@x.remote.example"), "k")
        .unwrap();
    r.authenticate(d, &actor("carol@y.remote.example"), "k")
        .unwrap();
    let dave = actor("dave@z.remote.example");
    assert_eq!(r.authenticate(e, &dave, "k"), Err(Refused::Group));
    r.remove(c);
    r.authenticate(e, &dave, "k").unwrap();

    for id in [a, b, d, e] {
        r.remove(id);
    }
    assert!(r.is_empty());
    r.admit("c1").unwrap();
}

#[test]
fn fan_out_respects_include_and_holds() {
    let r = Registry::new(limits(), local());
    let Admitted {
        id,
        shared: _shared,
        events: mut rx,
    } = r.admit("c").unwrap();
    r.authenticate(id, &actor("alice@a.example"), "k").unwrap();
    let include = Some(Arc::new(HashSet::from(["message.created".to_owned()])));
    let holds = r
        .hold_new(id, &["ch".to_owned()], include.clone())
        .unwrap()
        .unwrap();
    assert!(holds[0].fresh);
    r.publish("ch", "message.created", &text("held"));
    r.publish("ch", "reaction.added", &text("filtered"));
    assert!(drain(&mut rx).is_empty(), "held while access is checked");
    let acked = r.grant(
        id,
        &[("ch".to_owned(), holds[0].generation)],
        include,
        |live| vec![text(&format!("ack {}", live.join(",")))],
    );
    assert_eq!(acked.unwrap(), ["ch"]);
    assert_eq!(drain(&mut rx), ["ack ch", "held"], "the ack comes first");
    r.publish("ch", "message.created", &text("live"));
    assert_eq!(drain(&mut rx), ["live"]);
    r.publish("other", "message.created", &text("not subscribed"));
    assert!(drain(&mut rx).is_empty());
}

#[test]
fn a_revoked_hold_drops_what_it_kept() {
    let r = Registry::new(limits(), local());
    let Admitted {
        id,
        shared: _shared,
        events: mut rx,
    } = r.admit("c").unwrap();
    let alice = actor("alice@a.example");
    r.authenticate(id, &alice, "k").unwrap();
    let g = subscribe(&r, id, "ch");
    let held = r.hold_matching(&AccessChange::Actor(alice));
    assert_eq!(held.len(), 1);
    assert_eq!((held[0].topic.as_str(), held[0].generation), ("ch", g));
    r.publish("ch", "message.created", &text("after the change"));
    assert_eq!(r.end(id, "ch", g), Ended::Active);
    assert!(drain(&mut rx).is_empty(), "nothing leaks after revocation");
    r.publish("ch", "message.created", &text("later"));
    assert!(drain(&mut rx).is_empty());
    assert!(!r.unsubscribe(id, "ch"));
}

#[test]
fn hold_matching_selects_by_topic_actor_or_all() {
    let r = Registry::new(limits(), local());
    let Admitted { id: a, .. } = r.admit("c").unwrap();
    let Admitted { id: b, .. } = r.admit("c").unwrap();
    let Admitted { id: unauth, .. } = r.admit("c").unwrap();
    r.authenticate(a, &actor("alice@a.example"), "k").unwrap();
    r.authenticate(b, &actor("bob@a.example"), "k").unwrap();
    for (id, t) in [(a, "x"), (a, "y"), (b, "y")] {
        subscribe(&r, id, t);
    }
    let _ = unauth;
    let topics = |held: Vec<Held>| {
        let mut v: Vec<_> = held.into_iter().map(|h| (h.conn, h.topic)).collect();
        v.sort();
        v
    };
    assert_eq!(
        topics(r.hold_matching(&AccessChange::Topics(vec!["y".into()]))),
        [(a, "y".to_owned()), (b, "y".to_owned())]
    );
    assert_eq!(
        topics(r.hold_matching(&AccessChange::Actor(actor("bob@a.example")))),
        [(b, "y".to_owned())]
    );
    assert_eq!(r.hold_matching(&AccessChange::All).len(), 3);
}

/// The cap (2 here) is applied when granting, to the granted topics only,
/// all or none; an existing subscription listed again does not count.
#[test]
fn the_subscription_cap_is_all_or_none() {
    let r = Registry::new(limits(), local());
    let Admitted {
        id,
        shared: _shared,
        events: mut rx,
    } = r.admit("c").unwrap();
    r.authenticate(id, &actor("alice@a.example"), "k").unwrap();
    let a = subscribe(&r, id, "a");
    assert_eq!(grant_all(&r, id, &["b", "c"], None), Err(OverCap));
    // Neither was kept: "b" alone still fits, beside "a" listed again.
    assert_eq!(
        fresh(r.hold_new(id, &["a".to_owned(), "b".to_owned()], None)),
        Some(vec![false, true])
    );
    r.unsubscribe(id, "b");
    r.release(id, "a", a);
    assert_eq!(
        grant_all(&r, id, &["a", "b"], None),
        Ok(vec!["a".into(), "b".into()])
    );
    // At the cap, an over-cap subscribe releases what it held on "a", and
    // leaves its filter as it was.
    assert_eq!(
        grant_all(&r, id, &["a", "c"], Some("reaction.added")),
        Err(OverCap)
    );
    r.publish("a", "message.created", &text("live"));
    assert_eq!(drain(&mut rx), ["live"]);
    // A granted one takes its new filter.
    assert_eq!(
        grant_all(&r, id, &["a"], Some("reaction.added")),
        Ok(vec!["a".into()])
    );
    r.publish("a", "message.created", &text("filtered"));
    assert!(drain(&mut rx).is_empty());
}

/// A `subscribe` may list more channels than the room left, within the
/// whole cap, as long as the readable ones (the ones granted) fit
/// (lost-conn/ofscp#29).
#[test]
fn unreadable_topics_do_not_count_towards_the_cap() {
    let r = Registry::new(limits(), local());
    let Admitted { id, .. } = r.admit("c").unwrap();
    r.authenticate(id, &actor("alice@a.example"), "k").unwrap();
    subscribe(&r, id, "a");
    // Room for one, two listed (the whole cap), one readable.
    let topics = ["b".to_owned(), "x".to_owned()];
    let holds = r.hold_new(id, &topics, None).unwrap().unwrap();
    assert_eq!(r.end(id, "x", holds[1].generation), Ended::Pending);
    let acked = r.grant(id, &[("b".to_owned(), holds[0].generation)], None, |_| {
        Vec::new()
    });
    assert_eq!(acked, Ok(vec!["b".to_owned()]));
}

/// More distinct channels than the whole cap are refused before any are
/// held: they could not fit even if all were readable (lost-conn/ofscp#29).
#[test]
fn more_channels_than_the_cap_are_refused_before_holding() {
    let r = Registry::new(limits(), local());
    let Admitted { id, .. } = r.admit("c").unwrap();
    r.authenticate(id, &actor("alice@a.example"), "k").unwrap();
    let topics = ["a".to_owned(), "b".to_owned(), "c".to_owned()];
    assert_eq!(r.hold_new(id, &topics, None), Some(Err(OverCap)));
    // Nothing was held: each is new again.
    assert_eq!(
        fresh(r.hold_new(id, &topics[..2], None)),
        Some(vec![true, true])
    );
}

/// A re-check that outlives its subscription (the client unsubscribed and
/// subscribed again meanwhile) neither releases nor ends the new one.
#[test]
fn a_stale_recheck_cannot_touch_a_new_subscription() {
    let r = Registry::new(limits(), local());
    let Admitted {
        id,
        shared: _shared,
        events: mut rx,
    } = r.admit("c").unwrap();
    let alice = actor("alice@a.example");
    r.authenticate(id, &alice, "k").unwrap();
    let old = subscribe(&r, id, "ch");
    let stale = r.hold_matching(&AccessChange::Actor(alice)).remove(0);
    assert!(r.unsubscribe(id, "ch"));
    let new = r.hold_new(id, &["ch".to_owned()], None).unwrap().unwrap()[0];
    assert!(new.fresh);
    assert_ne!(new.generation, old);

    r.publish("ch", "message.created", &text("held for the new check"));
    r.release(id, "ch", stale.generation);
    assert!(drain(&mut rx).is_empty(), "a stale release flushes nothing");
    assert_eq!(r.end(id, "ch", stale.generation), Ended::Missing);

    r.grant(id, &[("ch".to_owned(), new.generation)], None, |_| {
        Vec::new()
    })
    .unwrap();
    assert_eq!(drain(&mut rx), ["held for the new check"]);
}

/// A subscription a re-check ends before its `subscribe` acknowledges it
/// is never acknowledged, and it ends silently (the `subscribe` refuses
/// it).
#[test]
fn a_subscription_ended_while_pending_is_not_acknowledged() {
    let r = Registry::new(limits(), local());
    let Admitted {
        id,
        shared: _shared,
        events: mut rx,
    } = r.admit("c").unwrap();
    let alice = actor("alice@a.example");
    r.authenticate(id, &alice, "k").unwrap();
    let g = r.hold_new(id, &["ch".to_owned()], None).unwrap().unwrap()[0].generation;
    let check = r.hold_matching(&AccessChange::Actor(alice)).remove(0);
    assert_eq!(r.end(id, "ch", check.generation), Ended::Pending);
    let acked = r.grant(id, &[("ch".to_owned(), g)], None, |_| vec![text("ack")]);
    assert_eq!(acked, Ok(Vec::new()));
    assert!(drain(&mut rx).is_empty());
}

#[test]
fn slow_consumers_and_overfull_holds_close_1013() {
    let r = Registry::new(limits(), local());
    let Admitted {
        id,
        shared,
        events: _rx,
    } = r.admit("c").unwrap();
    r.authenticate(id, &actor("alice@a.example"), "k").unwrap();
    r.hold_new(id, &["ch".to_owned()], None).unwrap().unwrap();
    for _ in 0..2 {
        r.publish("ch", "message.created", &text("kept"));
    }
    assert_eq!(shared.closing(), None);
    r.publish("ch", "message.created", &text("one too many"));
    assert_eq!(shared.closing().map(|c| c.code), Some(close::TRY_AGAIN));

    let Admitted {
        id,
        shared,
        events: _rx,
    } = r.admit("c").unwrap();
    let bob = actor("bob@a.example");
    r.authenticate(id, &bob, "k").unwrap();
    for _ in 0..4 {
        r.send_to_actor(&bob, &text("queued"));
    }
    assert_eq!(shared.closing(), None);
    r.send_to_actor(&bob, &text("over the queue"));
    assert_eq!(shared.closing().map(|c| c.code), Some(close::TRY_AGAIN));
}

/// `close_subscribers` closes exactly the connections a publish of that
/// kind on that topic would reach, less the spared ones.
#[test]
fn closing_a_topics_subscribers_spares_and_filters() {
    let r = Registry::new(limits(), local());
    let mut conns = Vec::new();
    for (who, include) in [
        ("alice@a.example", None),
        ("bob@a.example", None),
        ("carol@a.example", Some("message.created")),
    ] {
        let Admitted { id, shared, events } = r.admit(who).unwrap();
        r.authenticate(id, &actor(who), "k").unwrap();
        let include = include.map(|k| Arc::new(HashSet::from([k.to_owned()])));
        let g = r
            .hold_new(id, &["ch".to_owned()], include.clone())
            .unwrap()
            .unwrap()[0]
            .generation;
        r.grant(id, &[("ch".to_owned(), g)], include, |_| Vec::new())
            .unwrap();
        conns.push((id, shared, events));
    }
    let Admitted {
        id: other,
        shared: elsewhere,
        events: _rx,
    } = r.admit("dave").unwrap();
    r.authenticate(other, &actor("dave@a.example"), "k")
        .unwrap();
    subscribe(&r, other, "other");

    let spared = conns[1].0;
    let close = Close::abandon(close::TRY_AGAIN, "backed up");
    r.close_subscribers("ch", "call.ended", r.mark(), |id| id == spared, close);
    let codes: Vec<_> = conns
        .iter()
        .map(|(_, s, _)| s.closing().map(|c| c.code))
        .collect();
    assert_eq!(
        codes,
        [Some(close::TRY_AGAIN), None, None],
        "the subscriber closed; the spared one and one whose include drops the kind kept"
    );
    assert_eq!(elsewhere.closing(), None, "another topic's subscriber kept");
}

/// Closing over every channel (`Topics::Channels`, for an event whose
/// group's channels could not be listed) closes each connection with a
/// channel subscription that takes the kind, and spares one subscribed only
/// to direct conversations: no group event is published on a `dm_…` topic.
#[test]
fn closing_every_channels_subscribers_spares_direct_conversations() {
    let r = Registry::new(limits(), local());
    let mut conns = Vec::new();
    let subscribed: [(&str, &[&str]); 3] = [
        ("alice@a.example", &["ch"]),
        ("bob@a.example", &["dm_abc"]),
        ("carol@a.example", &["dm_def", "other"]),
    ];
    for (who, topics) in subscribed {
        let Admitted { id, shared, events } = r.admit(who).unwrap();
        r.authenticate(id, &actor(who), "k").unwrap();
        grant_all(&r, id, topics, None).unwrap();
        conns.push((shared, events));
    }
    let close = Close::abandon(close::TRY_AGAIN, "unknown channels");
    r.close_missed(
        Topics::Channels,
        "member.updated",
        r.mark(),
        |_, _| false,
        close,
    );
    let codes: Vec<_> = conns
        .iter()
        .map(|(s, _)| s.closing().map(|c| c.code))
        .collect();
    assert_eq!(
        codes,
        [Some(close::TRY_AGAIN), None, Some(close::TRY_AGAIN)],
        "channel subscribers closed; the DM-only one kept"
    );
}

/// A marked publish or close reaches only subscriptions made before the
/// mark: held then, even if acknowledged later (the event waits with the
/// hold), but not one made after, nor one dropped and made again.
#[test]
fn a_mark_orders_subscriptions_against_an_event() {
    let r = Registry::new(limits(), local());
    let mut conns = Vec::new();
    for who in ["alice@a.example", "bob@a.example", "carol@a.example"] {
        let a = r.admit(who).unwrap();
        r.authenticate(a.id, &actor(who), "k").unwrap();
        conns.push(a);
    }
    let held = r.hold_new(conns[0].id, &["ch".to_owned()], None);
    let held = held.unwrap().unwrap()[0].generation;
    subscribe(&r, conns[1].id, "ch");
    let mark = r.mark();
    assert!(r.unsubscribe(conns[1].id, "ch"));
    subscribe(&r, conns[1].id, "ch");
    subscribe(&r, conns[2].id, "ch");

    r.publish_marked("ch", "call.participant", &text("e"), mark, |_| true);
    r.grant(conns[0].id, &[("ch".to_owned(), held)], None, |_| {
        Vec::new()
    })
    .unwrap();
    let got: Vec<_> = conns.iter_mut().map(|c| drain(&mut c.events)).collect();
    assert_eq!(got, [vec!["e".to_owned()], vec![], vec![]]);

    let close = Close::abandon(close::TRY_AGAIN, "missed");
    r.close_subscribers("ch", "call.ended", mark, |_| false, close);
    let codes: Vec<_> = conns
        .iter()
        .map(|c| c.shared.closing().map(|c| c.code))
        .collect();
    assert_eq!(codes, [Some(close::TRY_AGAIN), None, None]);
}

#[test]
fn force_close_by_key_actor_remote_policy_and_shutdown() {
    let r = Registry::new(limits(), local());
    let alice = actor("alice@a.example");
    let Admitted {
        id: a1,
        shared: s1,
        events: _r1,
    } = r.admit("c").unwrap();
    let Admitted {
        id: a2,
        shared: s2,
        events: _r2,
    } = r.admit("c").unwrap();
    let Admitted {
        id: rm,
        shared: s3,
        events: _r3,
    } = r.admit("d").unwrap();
    r.authenticate(a1, &alice, "k1").unwrap();
    r.authenticate(a2, &alice, "k2").unwrap();
    r.authenticate(rm, &actor("bob@b.example"), "k1").unwrap();
    let revoked = Close::new(close::REVOKED, "revoked");
    assert_eq!(r.close_actor(&alice, Some("k1"), revoked), 1);
    assert_eq!(s1.closing(), Some(revoked));
    assert_eq!(s2.closing(), None);
    // A remote actor sharing the handle and key id is someone else.
    assert_eq!(s3.closing(), None);
    // The first close request wins.
    r.close_all(Close::new(close::GOING_AWAY, "bye"));
    assert_eq!(s1.closing(), Some(revoked));
    assert_eq!(s2.closing().map(|c| c.code), Some(close::GOING_AWAY));
    assert_eq!(r.admit("e").unwrap_err(), Refused::ShuttingDown);
}

fn shown(viewer: &Actor, presence: &str) -> HashMap<Actor, ShownPresence> {
    HashMap::from([(
        viewer.clone(),
        ShownPresence {
            presence: text(presence),
            event: text(&format!("update {presence}")),
        },
    )])
}

#[test]
fn presence_subscriptions_ack_first_dedupe_cap_and_go_with_the_connection() {
    let r = Registry::new(limits(), local());
    let Admitted {
        id,
        shared: _shared,
        events: mut rx,
    } = r.admit("c").unwrap();
    let bob = actor("bob@b.example");
    r.authenticate(id, &bob, "k").unwrap();
    assert!(r.confirm(id, text("authenticated")));
    assert_eq!(drain(&mut rx), ["authenticated"]);
    let (alice, carol, dave) = (
        actor("alice@a.example"),
        actor("carol@a.example"),
        actor("dave@a.example"),
    );
    let subjects = [alice.clone(), carol.clone()];
    assert_eq!(
        r.subscribe_presence(id, &subjects, || text("ack")),
        Some(Ok(()))
    );
    // The cap of two is reached: a third subject is refused, all or none,
    // but an existing one counts once.
    let more = [alice.clone(), dave.clone()];
    assert_eq!(
        r.subscribe_presence(id, &more, || text("no")),
        Some(Err(OverCap))
    );
    assert_eq!(
        r.subscribe_presence(id, std::slice::from_ref(&carol), || text("again")),
        Some(Ok(()))
    );
    assert_eq!(r.presence_subscribers(&alice), [(id, bob.clone())]);
    assert!(r.presence_subscribers(&dave).is_empty());
    // Drained here because the test outbound queue holds only four events.
    assert_eq!(drain(&mut rx), ["ack", "again"]);

    // An update is sent once per change; a snapshot always.
    r.deliver_presence(&alice, &shown(&bob, "on"), None);
    r.deliver_presence(&alice, &shown(&bob, "on"), None);
    r.deliver_presence(&alice, &shown(&bob, "on"), Some(id));
    r.deliver_presence(&alice, &shown(&bob, "off"), None);
    // A viewer the fan-out did not cover gets nothing.
    r.deliver_presence(&carol, &shown(&actor("eve@a.example"), "x"), None);
    assert_eq!(drain(&mut rx), ["update on", "update on", "update off"]);

    let mut of_bob = r.presence_subjects_of(&bob);
    of_bob.sort_by_key(ToString::to_string);
    assert_eq!(of_bob, subjects);
    r.unsubscribe_presence(id, std::slice::from_ref(&alice));
    r.deliver_presence(&alice, &shown(&bob, "gone"), None);
    assert!(drain(&mut rx).is_empty());
    assert_eq!(r.presence_subjects(), std::slice::from_ref(&carol));

    assert_eq!(r.remove(id), Some((bob, true)));
    assert!(r.presence_subjects().is_empty());
    assert!(r.presence_subscribers(&carol).is_empty());
}

#[test]
fn only_confirmed_connections_make_an_actor_online() {
    let r = Registry::new(limits(), local());
    let alice = actor("alice@a.example");
    let Admitted {
        id: first,
        shared: _s1,
        events: mut rx,
    } = r.admit("c").unwrap();
    let Admitted {
        id: second,
        shared: _s2,
        events: _r2,
    } = r.admit("c").unwrap();
    // Not yet confirmed: not online, though connected (revocations and
    // caps reach it); a handshake failing here ends with no `lastSeen`.
    assert!(!r.confirm(first, text("too early")), "not authenticated");
    r.authenticate(first, &alice, "k1").unwrap();
    assert!(r.is_connected(&alice));
    assert!(!r.is_online(&alice));
    assert_eq!(r.remove(first), Some((alice.clone(), false)));
    assert!(!r.is_connected(&alice));

    let Admitted {
        id: third,
        shared: _s3,
        events: mut rx3,
    } = r.admit("c").unwrap();
    r.authenticate(second, &alice, "k1").unwrap();
    r.authenticate(third, &alice, "k2").unwrap();
    assert!(r.confirm(second, text("ok")));
    assert!(r.is_online(&alice));
    assert!(drain(&mut rx).is_empty());
    // An unconfirmed connection closing changes nothing; the last
    // confirmed one closing takes the actor offline.
    assert_eq!(r.remove(third), Some((alice.clone(), false)));
    assert!(drain(&mut rx3).is_empty());
    assert!(r.is_online(&alice));
    assert_eq!(r.remove(second), Some((alice.clone(), true)));
    assert!(!r.is_online(&alice));
    assert!(!r.confirm(second, text("gone")));
}

#[test]
fn a_subject_that_is_gone_ends_its_presence_subscriptions() {
    let r = Registry::new(limits(), local());
    let alice = actor("alice@a.example");
    let mut conns = Vec::new();
    for (viewer, key) in [("bob@a.example", "k"), ("carol@a.example", "k")] {
        let Admitted { id, shared, events } = r.admit("c").unwrap();
        r.authenticate(id, &actor(viewer), key).unwrap();
        r.subscribe_presence(id, std::slice::from_ref(&alice), || text("ack"))
            .unwrap()
            .unwrap();
        conns.push((id, shared, events));
    }
    let (bob, carol) = (conns[0].0, conns[1].0);
    // Only the named connections' (a snapshot names its own).
    r.end_presence(&alice, &[bob]);
    assert_eq!(
        r.presence_subscribers(&alice),
        [(carol, actor("carol@a.example"))]
    );
    assert!(r.presence_subjects_of(&actor("bob@a.example")).is_empty());
    // Then the rest; naming one already ended, or gone, is harmless.
    r.end_presence(&alice, &[bob, carol, ConnId(999)]);
    assert!(r.presence_subscribers(&alice).is_empty());
    assert!(r.presence_subjects().is_empty());
    // Room again under the cap.
    let two = [actor("dave@a.example"), actor("erin@a.example")];
    assert_eq!(
        r.subscribe_presence(carol, &two, || text("ack")),
        Some(Ok(()))
    );
}

/// A direct call's events go to confirmed connections only, so one still
/// finishing its handshake gets its `call.ring` from the replay at
/// confirmation and never a second copy (`calls::ringing`).
#[test]
fn send_to_confirmed_skips_a_connection_still_confirming() {
    let r = Registry::new(limits(), local());
    let alice = actor("alice@a.example");
    let Admitted {
        id: done,
        shared: _s1,
        events: mut rx1,
    } = r.admit("c").unwrap();
    let Admitted {
        id: pending,
        shared: _s2,
        events: mut rx2,
    } = r.admit("c").unwrap();
    r.authenticate(done, &alice, "k1").unwrap();
    r.authenticate(pending, &alice, "k2").unwrap();
    assert!(r.confirm(done, text("ok")));
    drain(&mut rx1);
    r.send_to_confirmed(&alice, &text("ring"));
    assert_eq!(drain(&mut rx1), vec!["ring"]);
    assert!(drain(&mut rx2).is_empty(), "not confirmed yet");
    assert!(r.confirm(pending, text("ok")));
    assert_eq!(drain(&mut rx2), vec!["ok"]);
    r.send_to_confirmed(&alice, &text("ended"));
    assert_eq!(drain(&mut rx1), vec!["ended"]);
    assert_eq!(drain(&mut rx2), vec!["ended"]);
}
