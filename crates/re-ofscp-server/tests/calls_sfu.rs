//! `sfu` calls end to end (§9.4, §9.5; decision 0028, *How it forwards*,
//! *Testing*): real str0m client peers signal the host's forwarding unit
//! over real WebSockets and exchange RTP with it over loopback UDP. The
//! host answers, re-offers on joins and leaves with each forwarded section
//! labelled by its source `session`, relays the clients' media, and refuses
//! a signal once the session is gone. Every signal event is validated
//! against the spec's schema; discovery still does not advertise `sfu`.

mod common;
#[path = "common/sfu_peer.rs"]
#[allow(dead_code)]
mod sfu_peer;

use std::time::{Duration, Instant};

use axum::http::StatusCode;
use common::calls::{World, error_for};
use common::groups::call;
use common::ws::Client;
use common::{assert_valid, schema};
use ofscp_core::LocalId;
use ofscp_core::wire::{SessionId, Signal, SignalPeer, TrackSource};
use ofscp_core::ws::{CallSignal, CallSignalEvent};
use re_ofscp_server::discovery::PATH;
use serde_json::{Value, json};
use sfu_peer::{ClientPeer, opus_frame, vp8_frame};

const SETTLE: Duration = Duration::from_secs(15);
const MIC: TrackSource = TrackSource::Microphone;
const CAM: TrackSource = TrackSource::Camera;

/// One participant: its connection, its media peer and its session.
struct Member {
    ws: Client,
    peer: ClientPeer,
    session: SessionId,
    /// Every signal the host sent it, in order.
    from_host: Vec<Signal>,
}

impl Member {
    /// Join `w`'s call with the camera on, then offer a microphone and a
    /// camera to the forwarding unit.
    async fn join(w: &World, who: &common::groups::Party, ip: &str) -> (Self, String) {
        let mut ws = w.connect(who, ip).await;
        let ack = w.join_call(&mut ws, json!({"camera": true})).await;
        assert_eq!(ack["data"]["call"]["topology"], "sfu", "{ack}");
        let call = ack["data"]["call"]["id"].as_str().unwrap().to_owned();
        let session = SessionId::new(ack["data"]["session"].as_str().unwrap()).unwrap();
        let mut m = Self {
            ws,
            peer: ClientPeer::new(),
            session,
            from_host: Vec::new(),
        };
        let offer = m.peer.offer(&[MIC, CAM]);
        m.signal(&call, offer).await;
        (m, call)
    }

    /// Send `signal` to the forwarding unit.
    async fn signal(&mut self, call: &str, signal: Signal) -> String {
        let command = CallSignal {
            call: LocalId::new(call).unwrap(),
            to: SignalPeer::Sfu,
            signal,
        };
        let data = serde_json::to_value(command).unwrap();
        self.ws.command("call.signal", data).await
    }

    /// Read what has arrived, answering the host's offers; the other
    /// events, in order.
    async fn drain(&mut self, call: &str) -> Vec<Value> {
        let mut others = Vec::new();
        while let Ok(e) = tokio::time::timeout(Duration::from_millis(5), self.ws.event()).await {
            if e["type"] != "call.signal" {
                others.push(e);
                continue;
            }
            assert_valid(&schema("ws/call-signal-event.json"), &e);
            assert_eq!(e["data"]["from"], "sfu", "{e}");
            assert!(e["data"].get("fromUser").is_none(), "{e}");
            let event: CallSignalEvent = serde_json::from_value(e["data"].clone()).unwrap();
            assert_eq!(event.call.as_str(), call);
            if let Some(answer) = self.peer.take(&event.signal) {
                self.signal(call, answer).await;
            }
            self.from_host.push(event.signal);
        }
        others
    }

    /// The host's offers so far.
    fn offers(&self) -> Vec<&Signal> {
        self.from_host
            .iter()
            .filter(|s| matches!(s, Signal::Offer { .. }))
            .collect()
    }
}

/// The `(source, session)` labels of `signal`, sorted.
fn labels(signal: &Signal) -> Vec<(String, String)> {
    let (Signal::Offer { tracks, .. } | Signal::Answer { tracks, .. }) = signal else {
        panic!("not a description: {signal:?}");
    };
    let mut v: Vec<_> = tracks
        .iter()
        .map(|t| {
            let session = t.session.as_ref().expect("the host labels every section");
            (format!("{:?}", t.source), session.to_string())
        })
        .collect();
    v.sort();
    v
}

/// Pump every member's media and signalling, sending a frame on each
/// section every round, until `done` or [`SETTLE`] runs out.
async fn run_until(
    call: &str,
    members: &mut [&mut Member],
    mut done: impl FnMut(&[&mut Member]) -> bool,
) {
    let start = Instant::now();
    let mut tag = 0_u8;
    while !done(members) {
        assert!(start.elapsed() < SETTLE, "never settled");
        tag = tag.wrapping_add(1);
        for m in members.iter_mut() {
            m.peer.pump();
            m.peer.send(MIC, &opus_frame(tag));
            m.peer.send(CAM, &vp8_frame(tag));
            m.drain(call).await;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Whether `m` has had media of both kinds from each of `from`.
fn hears(m: &Member, from: &[&SessionId]) -> bool {
    from.iter()
        .all(|s| m.peer.got(s, MIC) > 0 && m.peer.got(s, CAM) > 0)
}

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
async fn sfu_calls_are_still_not_advertised() {
    let w = World::sfu().await;
    let (s, doc) = call(&w.env, None, "GET", PATH, None).await;
    assert_eq!(s, StatusCode::OK, "{doc}");
    assert_valid(&schema("provider-discovery.json"), &doc);
    assert!(
        doc["capabilities"]["calls"].get("sfu").is_none(),
        "the forwarding unit is not offered before PR B: {doc}"
    );
}
