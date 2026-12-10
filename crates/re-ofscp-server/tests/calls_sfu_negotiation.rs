//! The forwarding unit's negotiation with its clients (§9.3 *Reconnecting*
//! and *Initial offers*, §9.4 *SFU*; decision 0028, *Negotiation*): the
//! host follows a rejoiner's lead, discards stale answers, replaces a
//! connection a client's answer cannot continue with an initial offer of
//! its own, ignores an initial offer crossing that one (it is impolite),
//! and keeps its `sess-id` across a connection's descriptions. Real str0m
//! client peers against the sans-IO core over loopback UDP, as in
//! `calls_sfu_media.rs`.

#[path = "common/sfu_peer.rs"]
#[allow(dead_code)]
mod sfu_peer;
#[path = "common/sfu_rig.rs"]
#[allow(dead_code)]
mod sfu_rig;

use std::time::Duration;

use ofscp_core::wire::{IceCandidate, SessionId, Signal, TrackSource};
use re_ofscp_server::calls::sfu::{ANSWER_TIMEOUT, MediaFlags};
use sfu_peer::ClientPeer;
use sfu_rig::Rig;
use str0m::change::{SdpAnswer, SdpOffer};
use str0m::media::Direction;

const SETTLE: Duration = Duration::from_secs(10);
const MIC: TrackSource = TrackSource::Microphone;
const SCREEN_AUDIO: TrackSource = TrackSource::ScreenAudio;
const QUIET: MediaFlags = MediaFlags {
    muted: false,
    camera: false,
    screen: false,
    server_muted: false,
    server_deafened: false,
};

fn rig() -> Rig {
    Rig::new(ANSWER_TIMEOUT)
}

/// The `sess-id` of a host description.
fn sess(signal: &Signal) -> u64 {
    match signal {
        Signal::Offer { sdp, .. } => *SdpOffer::from_sdp_string(sdp).unwrap().session.id,
        Signal::Answer { sdp, .. } => *SdpAnswer::from_sdp_string(sdp).unwrap().session.id,
        Signal::Ice { .. } => panic!("not a description"),
    }
}

/// The labels' sessions of a host description, sorted.
fn senders(signal: &Signal) -> Vec<String> {
    let (Signal::Offer { tracks, .. } | Signal::Answer { tracks, .. }) = signal else {
        panic!("not a description");
    };
    let mut v: Vec<String> = tracks
        .iter()
        .map(|t| t.session.as_ref().unwrap().to_string())
        .collect();
    v.sort();
    v
}

/// a and b settle, each hearing the other; then a goes silent and c's
/// join leaves a host offer to a unanswered (held).
fn a_offer_in_flight(r: &mut Rig) -> (SessionId, SessionId, SessionId) {
    let a = r.join("cps_a", QUIET, &[MIC]);
    let b = r.join("cps_b", QUIET, &[MIC]);
    r.run_until(SETTLE, |r| {
        r.clients[&a].got(&b, MIC) > 0 && r.clients[&b].got(&a, MIC) > 0
    });
    r.silent.insert(a.clone());
    let c = r.join("cps_c", QUIET, &[MIC]);
    r.run_until(SETTLE, |r| r.held.iter().any(|(s, _)| s == &a));
    (a, b, c)
}

/// From [`a_offer_in_flight`]: a's client takes the held offer for an
/// initial one and answers it from a new peer connection, so the host
/// replaces its connection and sends an initial offer from a new one,
/// held too. Returns that offer.
fn a_replaced(r: &mut Rig, a: &SessionId) -> Signal {
    let first = r.sent_to(a)[0].clone();
    let held = r.take_held(a).pop().unwrap();
    let client = r.clients.get_mut(a).unwrap();
    client.reset();
    let answer = client.take(&held).unwrap();
    r.signal(a, answer);
    r.run_until(SETTLE, |r| r.held.iter().any(|(s, _)| s == a));
    let offer = r.held.iter().find(|(s, _)| s == a).unwrap().1.clone();
    assert_ne!(
        sess(&offer),
        sess(&first),
        "a new connection, a new sess-id"
    );
    offer
}

/// §9.3: the host follows a rejoiner. Its unanswered offer is rolled back,
/// nothing is offered until the rejoiner's offer (an ICE restart here) is
/// answered, a signal taken before the resume is dropped, and the host
/// then renegotiates what it still has to forward.
#[test]
fn a_resume_rolls_back_the_hosts_offer_and_waits_for_the_rejoiners() {
    let mut r = rig();
    let (a, _b, c) = a_offer_in_flight(&mut r);
    r.resume(&a);
    // The rejoiner ignores the host's offer sent before it learnt of the
    // resume.
    r.take_held(&a);
    r.silent.clear();
    let before = r.sent_to(&a).len();
    // Sent on a's old connection before it resumed: disregarded.
    let old = ClientPeer::new().offer(&[MIC]);
    r.signal_stamped(&a, 0, old);
    r.run(Duration::from_millis(300));
    assert_eq!(r.sent_to(&a).len(), before, "nothing sent before a offers");
    let restart = r.clients.get_mut(&a).unwrap().restart();
    r.signal(&a, restart);
    assert!(
        matches!(r.sent_to(&a).get(before), Some(Signal::Answer { .. })),
        "the rejoiner's offer is answered"
    );
    r.run_until(SETTLE, |r| r.clients[&a].got(&c, MIC) > 0);
    let after = r.sent_to(&a);
    assert!(matches!(after[before + 1], Signal::Offer { .. }));
    assert!(senders(after[before + 1]).contains(&c.to_string()));
}

/// §9.3 (lost-conn/ofscp#77): the rejoiner applied the host's offer
/// before it resumed, and the host rolled that offer back, so the
/// rejoiner's offer carries, `recvonly`, a section the host no longer
/// holds. The host answers it `inactive` with no label, as JSEP answers a
/// section a remote offer adds, and opens what it forwards with an offer
/// of its own.
#[test]
fn a_section_the_host_rolled_back_is_answered_inactive() {
    let mut r = rig();
    let (a, _b, c) = a_offer_in_flight(&mut r);
    // a's client applies the host's offer for c's microphone; its answer
    // never reaches the host.
    let held = r.take_held(&a).pop().unwrap();
    let client = r.clients.get_mut(&a).unwrap();
    assert!(client.take(&held).is_some(), "the client applies the offer");
    let rolled_back = client.forwarded_mid(&c, MIC).expect("c's section, applied");
    r.resume(&a);
    r.silent.clear();
    let before = r.sent_to(&a).len();
    let restart = r.clients.get_mut(&a).unwrap().restart();
    let Signal::Offer { sdp: offered, .. } = &restart else {
        panic!("an ICE restart is an offer");
    };
    let offered = SdpOffer::from_sdp_string(offered).unwrap();
    let section = offered.media_lines.iter().find(|m| m.mid() == rolled_back);
    assert_eq!(
        section.map(|m| m.direction()),
        Some(Direction::RecvOnly),
        "the offer carries the rolled-back section"
    );
    r.signal(&a, restart);
    let Some(answer @ Signal::Answer { sdp, .. }) = r.sent_to(&a).get(before).copied() else {
        panic!("the rejoiner's offer is answered");
    };
    let answered = SdpAnswer::from_sdp_string(sdp).unwrap();
    let section = answered.media_lines.iter().find(|m| m.mid() == rolled_back);
    assert_eq!(section.map(|m| m.direction()), Some(Direction::Inactive));
    assert!(
        !senders(answer).contains(&c.to_string()),
        "nothing sent, nothing labelled"
    );
    r.run_until(SETTLE, |r| r.clients[&a].got(&c, MIC) > 0);
    let offer = r.sent_to(&a)[before + 1];
    assert!(matches!(offer, Signal::Offer { .. }));
    assert!(senders(offer).contains(&c.to_string()));
}

/// RFC 9429 §5.3.1: a section the client offers `sendrecv` that the host
/// forwards nothing on is answered `recvonly`. The host still receives on
/// it, so what the client sends there is forwarded.
#[test]
fn a_sendrecv_section_the_host_sends_nothing_on_is_answered_recvonly() {
    let mut r = rig();
    let a = r.join("cps_a", QUIET, &[MIC]);
    let b = r.join("cps_b", QUIET, &[MIC]);
    r.run_until(SETTLE, |r| {
        r.clients[&a].got(&b, MIC) > 0 && r.clients[&b].got(&a, MIC) > 0
    });
    let before = r.sent_to(&a).len();
    let offer = r
        .clients
        .get_mut(&a)
        .unwrap()
        .offer_as(&[SCREEN_AUDIO], Direction::SendRecv);
    r.signal(&a, offer);
    let Some(Signal::Answer { sdp, .. }) = r.sent_to(&a).get(before).copied() else {
        panic!("a's offer is answered");
    };
    let mid = r.clients[&a].mid_of(SCREEN_AUDIO).unwrap();
    let answered = SdpAnswer::from_sdp_string(sdp).unwrap();
    let section = answered.media_lines.iter().find(|m| m.mid() == mid);
    assert_eq!(section.map(|m| m.direction()), Some(Direction::RecvOnly));
    let presenting = MediaFlags {
        screen: true,
        ..QUIET
    };
    r.set(&a, presenting);
    r.stream(&a, &[MIC, SCREEN_AUDIO]);
    r.run_until(SETTLE, |r| r.clients[&b].got(&a, SCREEN_AUDIO) > 0);
}

/// §9.3: a resume closes a connection with no remote description (the
/// host's initial offer on it unanswered); the rejoiner's initial offer
/// is then answered on a new one.
#[test]
fn a_resume_closes_a_connection_with_no_remote_description() {
    let mut r = rig();
    let (a, b, _c) = a_offer_in_flight(&mut r);
    a_replaced(&mut r, &a);
    assert_eq!(r.core().peers().count(), 3);
    r.resume(&a);
    assert_eq!(r.core().peers().count(), 2, "a's connection is closed");
    r.take_held(&a);
    r.silent.clear();
    r.reload(&a, &[MIC]);
    r.run_until(SETTLE, |r| {
        r.clients[&a].got(&b, MIC) > 0 && r.clients[&b].got(&a, MIC) > 0
    });
}

/// §9.3: an answer that does not fit the host's offer outstanding (here
/// the client's answer to an earlier offer, and one that does not parse)
/// is stale. It changes nothing, and the offer's own answer is applied
/// when it comes.
#[test]
fn a_stale_answer_leaves_the_offer_answerable() {
    let mut r = rig();
    let a = r.join("cps_a", QUIET, &[MIC]);
    let b = r.join("cps_b", QUIET, &[MIC]);
    r.run_until(SETTLE, |r| r.clients[&a].got(&b, MIC) > 0);
    let earlier = r
        .client_sent
        .iter()
        .rev()
        .find(|(s, sig)| s == &a && matches!(sig, Signal::Answer { .. }))
        .map(|(_, sig)| sig.clone())
        .unwrap();
    r.silent.insert(a.clone());
    let c = r.join("cps_c", QUIET, &[MIC]);
    r.run_until(SETTLE, |r| r.held.iter().any(|(s, _)| s == &a));
    let sent = r.sent.len();
    r.signal(&a, earlier);
    r.signal(
        &a,
        Signal::Answer {
            sdp: "nonsense".into(),
            tracks: Vec::new(),
        },
    );
    assert_eq!(r.sent.len(), sent, "a stale answer gets no reply");
    r.silent.clear();
    r.release(&a);
    r.run_until(SETTLE, |r| r.clients[&a].got(&c, MIC) > 0);
    assert_eq!(r.core().peers().count(), 3);
}

/// §9.3, §9.4 *SFU*: an answer from another peer connection of the
/// client's makes the host replace its connection and send an initial
/// offer from a new one, with a new `sess-id` and the forwarded sections.
/// The client answers it, renegotiates to send, and media flows both
/// ways; the host keeps the new `sess-id` in its later descriptions.
#[test]
fn an_answer_from_a_new_connection_gets_an_initial_offer_from_a_new_one() {
    let mut r = rig();
    let (a, b, c) = a_offer_in_flight(&mut r);
    let initial = a_replaced(&mut r, &a);
    assert_eq!(senders(&initial), vec![b.to_string(), c.to_string()]);
    r.silent.clear();
    r.release(&a);
    r.run_until(SETTLE, |r| {
        r.clients[&a].connected && r.clients[&a].got(&b, MIC) > 0
    });
    let offer = r.clients.get_mut(&a).unwrap().offer(&[MIC]);
    let before = r.sent_to(&a).len();
    r.signal(&a, offer);
    let answer = r.sent_to(&a)[before].clone();
    assert!(matches!(answer, Signal::Answer { .. }));
    assert_eq!(sess(&answer), sess(&initial), "the host keeps its sess-id");
    r.run_until(SETTLE, |r| {
        r.clients[&b].got(&a, MIC) > 0 && r.clients[&c].got(&a, MIC) > 0
    });
    assert_eq!(r.core().peers().count(), 3);
}

/// A host initial offer stays answerable past the answer timeout: rolled
/// back, it would leave a connection with no transport and nothing the
/// host could renegotiate.
#[test]
fn a_late_answer_to_the_hosts_initial_offer_is_applied() {
    let mut r = Rig::new(Duration::from_millis(300));
    let (a, b, c) = a_offer_in_flight(&mut r);
    a_replaced(&mut r, &a);
    r.run(Duration::from_millis(900));
    r.silent.clear();
    r.release(&a);
    r.run_until(SETTLE, |r| {
        r.clients[&a].connected && r.clients[&a].got(&b, MIC) > 0 && r.clients[&a].got(&c, MIC) > 0
    });
}

/// §9.4 *SFU*: with nothing to forward, the host's initial offer carries
/// one receive-only audio section (0028, *Negotiation*), and the client
/// can go on from it.
#[test]
fn an_initial_offer_with_nothing_to_forward_carries_one_receive_section() {
    let mut r = rig();
    let a = r.join("cps_a", QUIET, &[MIC]);
    let b = r.join("cps_b", QUIET, &[MIC]);
    r.run_until(SETTLE, |r| r.clients[&a].got(&b, MIC) > 0);
    r.silent.insert(a.clone());
    r.remove(&b);
    r.clients.remove(&b);
    r.run_until(SETTLE, |r| r.held.iter().any(|(s, _)| s == &a));
    let initial = a_replaced(&mut r, &a);
    let Signal::Offer { sdp, tracks } = &initial else {
        panic!("an offer");
    };
    assert!(tracks.is_empty());
    let offer = SdpOffer::from_sdp_string(sdp).unwrap();
    assert_eq!(offer.media_lines.len(), 1);
    assert!(sdp.contains("a=recvonly"));
    r.silent.clear();
    r.release(&a);
    r.run_until(SETTLE, |r| r.clients[&a].connected);
    let offer = r.clients.get_mut(&a).unwrap().offer(&[MIC]);
    r.signal(&a, offer);
    let c = r.join("cps_c", QUIET, &[MIC]);
    r.run_until(SETTLE, |r| {
        r.clients[&c].got(&a, MIC) > 0 && r.clients[&a].got(&c, MIC) > 0
    });
}

/// §9.3: a client's initial offer crossing the host's initial offer is
/// ignored by the impolite host, with the candidates that follow it; the
/// polite client answers the host's offer and the pair goes on.
#[test]
fn an_initial_offer_crossing_the_hosts_is_ignored() {
    let mut r = rig();
    let (a, b, _c) = a_offer_in_flight(&mut r);
    a_replaced(&mut r, &a);
    let sent = r.sent_to(&a).len();
    let crossing = ClientPeer::new().offer(&[MIC]);
    r.signal(&a, crossing);
    r.signal(
        &a,
        Signal::Ice {
            candidate: IceCandidate {
                candidate: "candidate:1 1 udp 2130706431 127.0.0.1 40000 typ host".into(),
                sdp_mid: Some("0".into()),
                sdp_m_line_index: Some(0),
                username_fragment: None,
            },
        },
    );
    r.run(Duration::from_millis(100));
    assert_eq!(r.sent_to(&a).len(), sent, "no answer to the crossing offer");
    assert_eq!(r.core().peers().count(), 3);
    r.silent.clear();
    r.release(&a);
    r.run_until(SETTLE, |r| {
        r.clients[&a].connected && r.clients[&a].got(&b, MIC) > 0
    });
}

/// §9.4 *SFU*: the host keeps its `sess-id` across a connection's
/// descriptions, its answer and its later offers alike, so a client does
/// not take a renegotiation for an initial offer.
#[test]
fn the_host_keeps_its_sess_id_across_a_connections_descriptions() {
    let mut r = rig();
    let a = r.join("cps_a", QUIET, &[MIC]);
    r.run_until(SETTLE, |r| r.settled(0));
    let b = r.join("cps_b", QUIET, &[MIC]);
    r.run_until(SETTLE, |r| r.clients[&a].got(&b, MIC) > 0);
    r.remove(&b);
    r.clients.remove(&b);
    r.run_until(SETTLE, |r| r.offers_to(&a).len() == 2);
    let to_a = r.sent_to(&a);
    let first = sess(to_a[0]);
    let descriptions: Vec<_> = to_a
        .iter()
        .filter(|s| !matches!(s, Signal::Ice { .. }))
        .collect();
    assert_eq!(descriptions.len(), 3, "an answer and two offers");
    for d in descriptions {
        assert_eq!(sess(d), first);
    }
}
