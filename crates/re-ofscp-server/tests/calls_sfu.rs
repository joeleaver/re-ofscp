//! `sfu` calls end to end (§9.4, §9.5; decision 0028, *How it forwards*,
//! *Testing*): real str0m client peers signal the host's forwarding unit
//! over real WebSockets and exchange RTP with it over loopback UDP. The
//! host answers, re-offers on joins and leaves with each forwarded section
//! labelled by its source `session`, relays the clients' media, and refuses
//! a signal once the session is gone. Every signal event is validated
//! against the spec's schema. These run the unit through the test seam
//! (`sfu_topology`), which never advertises `sfu` by itself
//! (`calls_sfu_egress.rs` covers the switch).

mod common;
#[path = "common/sfu_member.rs"]
#[allow(dead_code)]
mod sfu_member;
#[path = "common/sfu_peer.rs"]
#[allow(dead_code)]
mod sfu_peer;

use axum::http::StatusCode;
use common::calls::{World, error_for};
use common::groups::call;
use common::{assert_valid, schema};
use ofscp_core::wire::Signal;
use re_ofscp_server::discovery::PATH;
use serde_json::json;
use sfu_member::{MIC, Member, hears, labels, run_until};

#[tokio::test]
async fn three_clients_forward_through_the_host_and_are_relabelled_on_leave() {
    let w = World::sfu().await;
    let (mut alice, call) = Member::join(&w, &w.alice, "10.4.0.1").await;
    let (mut mia, _) = Member::join(&w, &w.mia, "10.4.0.2").await;
    let (mut max, _) = Member::join(&w, &w.max, "10.4.0.3").await;
    let (a, m, x) = (
        alice.session.clone(),
        mia.session.clone(),
        max.session.clone(),
    );

    // The host answers each offer first, then forwards the other two.
    run_until(&call, &mut [&mut alice, &mut mia, &mut max], |ms| {
        hears(ms[0], &[&m, &x]) && hears(ms[1], &[&a, &x]) && hears(ms[2], &[&a, &m])
    })
    .await;
    for who in [&alice, &mia, &max] {
        assert!(
            matches!(who.from_host.first(), Some(Signal::Answer { .. })),
            "the host answers the client's offer first"
        );
        assert!(
            who.peer.forwarded_mid(&who.session, MIC).is_none(),
            "never its own media"
        );
    }
    // alice's latest offer labels mia's and max's sections.
    let latest = alice
        .offers()
        .last()
        .copied()
        .expect("the host re-offered")
        .clone();
    let mut want = vec![
        ("Camera".to_owned(), m.to_string()),
        ("Camera".to_owned(), x.to_string()),
        ("Microphone".to_owned(), m.to_string()),
        ("Microphone".to_owned(), x.to_string()),
    ];
    want.sort();
    assert_eq!(labels(&latest), want);

    // max leaves: alice and mia are re-offered without his sections.
    max.ws.command("call.leave", json!({"call": call})).await;
    max.ws.next_of("call.left").await;
    let before = alice.offers().len();
    run_until(&call, &mut [&mut alice, &mut mia], |ms| {
        ms.iter().all(|m| {
            m.offers()
                .last()
                .is_some_and(|o| labels(o).iter().all(|(_, s)| *s != x.to_string()))
        })
    })
    .await;
    assert!(
        alice.offers().len() > before,
        "a fresh offer after the leave"
    );
    let after_leave = labels(alice.offers().last().copied().unwrap());
    assert_eq!(
        after_leave,
        vec![
            ("Camera".to_owned(), m.to_string()),
            ("Microphone".to_owned(), m.to_string())
        ]
    );

    // Once gone, max's signals are refused (§9.4: only to a session in
    // the call).
    let offer = max.peer.offer(&[MIC]);
    let id = max.signal(&call, offer).await;
    let e = error_for(&mut max.ws, &id).await;
    assert_eq!(e["data"]["code"], "not_found", "{e}");
}

#[tokio::test]
async fn a_late_joiner_is_offered_the_others_and_they_are_offered_it() {
    let w = World::sfu().await;
    let (mut alice, call) = Member::join(&w, &w.alice, "10.4.1.1").await;
    let (mut mia, _) = Member::join(&w, &w.mia, "10.4.1.2").await;
    let (a, m) = (alice.session.clone(), mia.session.clone());
    run_until(&call, &mut [&mut alice, &mut mia], |ms| {
        hears(ms[0], &[&m]) && hears(ms[1], &[&a])
    })
    .await;
    let offers_before = alice.offers().len();

    let (mut max, _) = Member::join(&w, &w.max, "10.4.1.3").await;
    let x = max.session.clone();
    run_until(&call, &mut [&mut alice, &mut mia, &mut max], |ms| {
        hears(ms[0], &[&x]) && hears(ms[1], &[&x]) && hears(ms[2], &[&a, &m])
    })
    .await;
    assert!(
        alice.offers().len() > offers_before,
        "re-offered on the join"
    );
    let got = labels(alice.offers().last().copied().unwrap());
    assert!(
        got.contains(&("Microphone".to_owned(), x.to_string())),
        "{got:?}"
    );
    assert!(
        got.contains(&("Camera".to_owned(), x.to_string())),
        "{got:?}"
    );
}

#[tokio::test]
async fn the_seam_alone_does_not_advertise_sfu() {
    let w = World::sfu().await;
    let (s, doc) = call(&w.env, None, "GET", PATH, None).await;
    assert_eq!(s, StatusCode::OK, "{doc}");
    assert_valid(&schema("provider-discovery.json"), &doc);
    assert!(
        doc["capabilities"]["calls"].get("sfu").is_none(),
        "only CALLS_SFU_ENABLED advertises the forwarding unit: {doc}"
    );
}
