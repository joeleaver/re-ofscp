//! The forwarding unit's media plane (§9.4 `sfu`, §9.5; decision 0028,
//! *How it forwards*, *Testing*): real str0m client peers exchange real
//! RTP with the sans-IO core over the rig's simulated network and clock,
//! the receivers' TWCC bandwidth estimates included. Forwarding between three
//! participants, the §9.5 enforcement of every flag, the host's
//! renegotiation and its `tracks` labels on joins and leaves, the release
//! of a session's media when its participation ends, and the host's
//! offers that are not answered or cannot be delivered.

#[path = "common/sfu_peer.rs"]
#[allow(dead_code)]
mod sfu_peer;
#[path = "common/sfu_rig.rs"]
#[allow(dead_code)]
mod sfu_rig;

use std::time::Duration;

use ofscp_core::wire::{Signal, TrackSource};
use re_ofscp_server::calls::sfu::{ANSWER_TIMEOUT, MAX_SENDING_SECTIONS, MediaFlags};
use sfu_rig::{Rig, camera_on};

const SETTLE: Duration = Duration::from_secs(10);
const STREAM: Duration = Duration::from_millis(600);
const MIC: TrackSource = TrackSource::Microphone;
const CAM: TrackSource = TrackSource::Camera;

fn rig() -> Rig {
    Rig::new(ANSWER_TIMEOUT)
}

/// The labels of an offer or answer: (source, session) pairs, sorted by
/// session, then by source name.
fn labels(signal: &Signal) -> Vec<(TrackSource, String)> {
    let (Signal::Offer { tracks, .. } | Signal::Answer { tracks, .. }) = signal else {
        panic!("not a description: {signal:?}");
    };
    let mut v: Vec<_> = tracks
        .iter()
        .map(|t| {
            let session = t.session.as_ref().expect("the host labels every section");
            (t.source, session.to_string())
        })
        .collect();
    v.sort_by(|a, b| {
        a.1.cmp(&b.1)
            .then(format!("{:?}", a.0).cmp(&format!("{:?}", b.0)))
    });
    v
}

#[test]
fn three_participants_each_receive_the_other_two() {
    let mut r = rig();
    let a = r.join("cps_a", camera_on(), &[MIC, CAM]);
    let b = r.join("cps_b", camera_on(), &[MIC, CAM]);
    let c = r.join("cps_c", camera_on(), &[MIC, CAM]);
    r.run_until(SETTLE, |r| r.settled(4));
    r.run(STREAM);
    for (me, others) in [(&a, [&b, &c]), (&b, [&a, &c]), (&c, [&a, &b])] {
        let client = &r.clients[me];
        // Never its own media back.
        assert!(client.forwarded_mid(me, MIC).is_none());
        for other in others {
            assert!(client.got(other, MIC) > 0, "{me} hears {other}");
            assert!(client.got(other, CAM) > 0, "{me} sees {other}");
        }
    }
}

#[test]
fn the_host_reoffers_on_join_and_leave_labelling_each_section() {
    let mut r = rig();
    let a = r.join("cps_a", MediaFlags::default(), &[MIC]);
    r.run_until(SETTLE, |r| r.settled(0));
    // The first answer forwards nothing, and is followed by the end of
    // the host's candidates.
    assert!(labels(&r.sent[0].1).is_empty());
    assert!(matches!(&r.sent[1].1, Signal::Ice { candidate } if candidate.is_end()));
    let b = r.join("cps_b", camera_on(), &[MIC, CAM]);
    r.run_until(SETTLE, |r| r.clients[&a].forwarded.len() == 2);
    let to_a = r.offers_to(&a);
    assert_eq!(to_a.len(), 1, "one re-offer for the join");
    assert_eq!(
        labels(to_a[0]),
        vec![(CAM, b.to_string()), (MIC, b.to_string())]
    );
    // b's offer is answered first (an answer only covers what b offered,
    // so it forwards nothing); a's microphone comes in the host's own
    // offer after it.
    let first_to_b = r.sent.iter().find(|(s, _)| s == &b).map(|(_, sig)| sig);
    assert!(matches!(first_to_b, Some(Signal::Answer { .. })));
    assert!(labels(first_to_b.unwrap()).is_empty());
    r.run_until(SETTLE, |r| !r.offers_to(&b).is_empty());
    assert_eq!(labels(r.offers_to(&b)[0]), vec![(MIC, a.to_string())]);
    // b leaves: a is offered the sections without b's.
    r.remove(&b);
    r.run_until(SETTLE, |r| r.offers_to(&a).len() == 2);
    assert!(labels(r.offers_to(&a)[1]).is_empty());
}

#[test]
fn audio_is_dropped_from_a_muted_server_muted_or_server_deafened_sender() {
    let mut r = rig();
    let a = r.join("cps_a", camera_on(), &[MIC, CAM]);
    let b = r.join("cps_b", MediaFlags::default(), &[MIC]);
    r.run_until(SETTLE, |r| {
        r.clients[&a].connected && r.clients[&b].forwarded.len() == 2
    });
    r.run(STREAM);
    assert!(r.clients[&b].got(&a, MIC) > 0);
    for silenced in [
        MediaFlags {
            muted: true,
            ..camera_on()
        },
        MediaFlags {
            server_muted: true,
            ..camera_on()
        },
        MediaFlags {
            muted: true,
            server_deafened: true,
            ..camera_on()
        },
    ] {
        r.set(&a, silenced);
        r.run(STREAM);
        let (audio, video) = (r.clients[&b].got(&a, MIC), r.clients[&b].got(&a, CAM));
        r.run(STREAM);
        assert_eq!(
            r.clients[&b].got(&a, MIC),
            audio,
            "{silenced:?} sends no audio"
        );
        assert!(r.clients[&b].got(&a, CAM) > video, "video still flows");
        r.set(&a, camera_on());
        let before = r.clients[&b].got(&a, MIC);
        r.run_until(SETTLE, |r| r.clients[&b].got(&a, MIC) > before);
    }
}

/// §9.5 (lost-conn/ofscp#75): `muted` silences only the microphone, so a
/// muted presenter's screen audio still flows while `screen` is true;
/// `serverMuted` silences it too.
#[test]
fn a_muted_presenter_keeps_its_screen_audio_until_server_muted() {
    const SCREEN: TrackSource = TrackSource::Screen;
    const SCREEN_AUDIO: TrackSource = TrackSource::ScreenAudio;
    let sharing = MediaFlags {
        screen: true,
        ..MediaFlags::default()
    };
    let mut r = rig();
    let a = r.join("cps_a", sharing, &[MIC, SCREEN, SCREEN_AUDIO]);
    let b = r.join("cps_b", MediaFlags::default(), &[MIC]);
    r.run_until(SETTLE, |r| {
        r.clients[&a].connected && r.clients[&b].forwarded.len() == 3
    });
    r.run(STREAM);
    assert!(r.clients[&b].got(&a, MIC) > 0);
    assert!(r.clients[&b].got(&a, SCREEN_AUDIO) > 0);
    r.set(
        &a,
        MediaFlags {
            muted: true,
            ..sharing
        },
    );
    r.run(STREAM);
    let (mic, screen_audio) = (
        r.clients[&b].got(&a, MIC),
        r.clients[&b].got(&a, SCREEN_AUDIO),
    );
    r.run(STREAM);
    assert_eq!(r.clients[&b].got(&a, MIC), mic, "muted: no microphone");
    assert!(
        r.clients[&b].got(&a, SCREEN_AUDIO) > screen_audio,
        "muted: screen audio still flows"
    );
    r.set(
        &a,
        MediaFlags {
            server_muted: true,
            ..sharing
        },
    );
    r.run(STREAM);
    let screen_audio = r.clients[&b].got(&a, SCREEN_AUDIO);
    r.run(STREAM);
    assert_eq!(
        r.clients[&b].got(&a, SCREEN_AUDIO),
        screen_audio,
        "server-muted: no screen audio"
    );
}

#[test]
fn a_server_deafened_receiver_gets_video_but_no_audio() {
    let mut r = rig();
    let a = r.join("cps_a", camera_on(), &[MIC, CAM]);
    let b = r.join("cps_b", MediaFlags::default(), &[MIC]);
    r.run_until(SETTLE, |r| {
        r.clients[&a].forwarded.len() == 1 && r.clients[&b].forwarded.len() == 2
    });
    r.run(STREAM);
    let deaf = MediaFlags {
        muted: true,
        server_deafened: true,
        ..MediaFlags::default()
    };
    r.set(&b, deaf);
    r.run(STREAM);
    let (audio, video) = (r.clients[&b].got(&a, MIC), r.clients[&b].got(&a, CAM));
    r.run(STREAM);
    assert_eq!(r.clients[&b].got(&a, MIC), audio, "nothing to hear");
    assert!(
        r.clients[&b].got(&a, CAM) > video,
        "deafening is about audio"
    );
}

#[test]
fn a_camera_or_screen_is_forwarded_only_while_its_flag_is_set() {
    let mut r = rig();
    let screen = TrackSource::Screen;
    let sharing = MediaFlags {
        screen: true,
        ..camera_on()
    };
    let a = r.join("cps_a", sharing, &[MIC, CAM, screen]);
    let b = r.join("cps_b", MediaFlags::default(), &[MIC]);
    r.run_until(SETTLE, |r| r.clients[&b].forwarded.len() == 3);
    r.run(STREAM);
    let count = |r: &Rig, mid| r.clients[&b].received.get(&mid).map_or(0, Vec::len);
    let cam = r.clients[&b].forwarded_mid(&a, CAM).unwrap();
    let shared = r.clients[&b].forwarded_mid(&a, screen).unwrap();
    assert!(count(&r, cam) > 0 && count(&r, shared) > 0);
    // Camera off: its section is renegotiated away and its packets stop,
    // though a keeps sending them; the screen still flows.
    r.set(
        &a,
        MediaFlags {
            camera: false,
            ..sharing
        },
    );
    r.run_until(SETTLE, |r| r.clients[&b].forwarded_mid(&a, CAM).is_none());
    assert_eq!(r.clients[&b].forwarded.len(), 2);
    let (cams, screens) = (count(&r, cam), count(&r, shared));
    r.run(STREAM);
    assert_eq!(count(&r, cam), cams, "no camera without the flag");
    assert!(count(&r, shared) > screens);
    // Screen off too.
    r.set(&a, MediaFlags::default());
    r.run_until(SETTLE, |r| r.clients[&b].forwarded.len() == 1);
    let screens = count(&r, shared);
    r.run(STREAM);
    assert_eq!(count(&r, shared), screens, "no screen without the flag");
    // Camera back on: offered again, and flowing.
    r.set(&a, camera_on());
    r.run_until(SETTLE, |r| r.clients[&b].got(&a, CAM) > 0);
}

#[test]
fn a_session_that_leaves_releases_its_media_and_its_signals_are_refused() {
    let mut r = rig();
    let a = r.join("cps_a", camera_on(), &[MIC, CAM]);
    let b = r.join("cps_b", camera_on(), &[MIC, CAM]);
    r.run_until(SETTLE, |r| r.settled(2));
    r.run(STREAM);
    r.remove(&a);
    r.run_until(SETTLE, |r| r.clients[&b].forwarded.is_empty());
    assert_eq!(r.core().peers().collect::<Vec<_>>(), vec![&b]);
    // a keeps sending into the socket: none of it reaches b.
    let got = r.clients[&b].got_total();
    r.run(STREAM);
    assert_eq!(r.clients[&b].got_total(), got);
    // A signal from the ended session makes no connection and no answer.
    let sent = r.sent.len();
    let offer = sfu_peer::ClientPeer::new().offer(&[MIC]);
    r.signal(&a, offer);
    r.run(STREAM);
    assert_eq!(r.sent.len(), sent);
    assert_eq!(r.core().peers().count(), 1);
}

#[test]
fn an_undelivered_offer_waits_for_the_clients_next_signal() {
    let mut r = rig();
    let a = r.join("cps_a", MediaFlags::default(), &[MIC]);
    r.run_until(SETTLE, |r| r.settled(0));
    // a is suspended: the host's offer for b's join cannot reach it.
    r.unreachable.insert(a.clone());
    let b = r.join("cps_b", MediaFlags::default(), &[MIC]);
    r.run_until(SETTLE, |r| r.clients[&b].forwarded.len() == 1);
    r.run(STREAM);
    assert!(
        r.offers_to(&a).is_empty(),
        "nothing delivered, nothing re-sent"
    );
    // a resumes and restarts negotiation (§9.4): the host answers, then
    // offers b's section.
    r.unreachable.clear();
    let offer = r
        .clients
        .get_mut(&a)
        .unwrap()
        .offer(&[TrackSource::ScreenAudio]);
    r.signal(&a, offer);
    r.run_until(SETTLE, |r| r.clients[&a].forwarded.len() == 1);
    assert_eq!(labels(r.offers_to(&a)[0]), vec![(MIC, b.to_string())]);
}

#[test]
fn an_unanswered_offer_is_rolled_back_and_a_colliding_client_offer_ignored() {
    let mut r = Rig::new(Duration::from_millis(300));
    let a = r.join("cps_a", MediaFlags::default(), &[MIC]);
    r.run_until(SETTLE, |r| r.settled(0));
    r.silent.insert(a.clone());
    let b = r.join("cps_b", MediaFlags::default(), &[MIC]);
    r.run_until(SETTLE, |r| r.offers_to(&a).len() == 1);
    // While the host's offer is in flight, a's own offer collides with it
    // and the impolite host ignores it.
    let sent = r.sent.len();
    let offer = r
        .clients
        .get_mut(&a)
        .unwrap()
        .offer(&[TrackSource::ScreenAudio]);
    r.signal(&a, offer);
    assert_eq!(r.sent.len(), sent, "no answer to a colliding offer");
    // Unanswered past the timeout, the host's offer is rolled back and not
    // repeated until a signals again.
    r.run(Duration::from_millis(900));
    assert_eq!(r.offers_to(&a).len(), 1);
    r.silent.clear();
    let offer = r
        .clients
        .get_mut(&a)
        .unwrap()
        .offer(&[TrackSource::ScreenAudio]);
    r.signal(&a, offer);
    r.run_until(SETTLE, |r| r.clients[&a].forwarded.len() == 1);
    assert_eq!(labels(r.offers_to(&a)[1]), vec![(MIC, b.to_string())]);
}

/// §9.3: a client that lost its peer connection (a reload) sends a fresh
/// initial offer, and the host replaces its connection: the old one's ICE
/// and DTLS state is not reused, and the others are re-offered the new
/// connection's sections in place of the old one's.
#[test]
fn a_new_initial_offer_replaces_the_connection() {
    let mut r = rig();
    let a = r.join("cps_a", camera_on(), &[MIC]);
    let b = r.join("cps_b", camera_on(), &[MIC, CAM]);
    r.run_until(SETTLE, |r| {
        r.clients[&a].got(&b, CAM) > 0 && r.clients[&b].got(&a, MIC) > 0
    });
    // a reloads, now with a camera too.
    r.reload(&a, &[MIC, CAM]);
    r.run_until(SETTLE, |r| {
        let (ca, cb) = (&r.clients[&a], &r.clients[&b]);
        ca.connected
            && ca.got(&b, MIC) > 0
            && ca.got(&b, CAM) > 0
            && cb.got(&a, CAM) > 0
            && cb.forwarded.len() == 2
    });
    let mut from_a: Vec<_> = r.clients[&b]
        .forwarded
        .values()
        .filter(|(_, s)| s.as_ref() == Some(&a))
        .map(|(source, _)| format!("{source:?}"))
        .collect();
    from_a.sort();
    assert_eq!(from_a, vec!["Camera", "Microphone"]);
    // The new microphone reaches b.
    let heard = r.clients[&b].got(&a, MIC);
    r.run_until(SETTLE, |r| r.clients[&b].got(&a, MIC) > heard);
    assert_eq!(r.core().peers().count(), 2);
}

/// A sender forwards one section per source, however many it labels so
/// (§9.5's `maxVideoTracks` counts tracks), and an offer sending on more
/// than `MAX_SENDING_SECTIONS` sections is not taken at all.
#[test]
fn one_section_per_source_is_forwarded_and_an_oversized_offer_refused() {
    let mut r = rig();
    let b = r.join("cps_b", MediaFlags::default(), &[MIC]);
    let a = r.join("cps_a", camera_on(), &[MIC, MIC, MIC, CAM, CAM, CAM]);
    r.run_until(SETTLE, |r| r.clients[&b].got(&a, CAM) > 0);
    r.run(STREAM);
    assert_eq!(
        labels(r.offers_to(&b).last().unwrap()),
        vec![(CAM, a.to_string()), (MIC, a.to_string())]
    );
    assert_eq!(r.clients[&b].forwarded.len(), 2);
    let sent = r.sent.len();
    let c = r.join(
        "cps_c",
        MediaFlags::default(),
        &[MIC; MAX_SENDING_SECTIONS + 1],
    );
    r.run(STREAM);
    assert!(
        r.sent[sent..].iter().all(|(s, _)| s != &c),
        "no answer, and nothing offered to it"
    );
    assert_eq!(r.core().peers().count(), 2);
}

/// A camera turned off whose receiver never answers the stop: the section
/// stays negotiated, but no packet crosses it (§9.5: checked per packet).
#[test]
fn a_flag_turned_off_stops_packets_before_any_renegotiation() {
    let mut r = rig();
    let a = r.join("cps_a", camera_on(), &[MIC, CAM]);
    let b = r.join("cps_b", MediaFlags::default(), &[MIC]);
    r.run_until(SETTLE, |r| {
        r.clients[&a].forwarded.len() == 1 && r.clients[&b].got(&a, CAM) > 0
    });
    // b stops answering, and a host offer to it is left in flight (c's
    // join), so the camera's stop cannot even be offered.
    r.silent.insert(b.clone());
    let offers = r.offers_to(&b).len();
    let _c = r.join("cps_c", MediaFlags::default(), &[MIC]);
    r.run_until(SETTLE, |r| r.offers_to(&b).len() > offers);
    r.set(&a, MediaFlags::default());
    r.run(Duration::from_millis(100));
    let (cams, mics) = (r.clients[&b].got(&a, CAM), r.clients[&b].got(&a, MIC));
    r.run(STREAM);
    assert_eq!(r.offers_to(&b).len(), offers + 1, "nothing more offered");
    assert_eq!(
        r.clients[&b].got(&a, CAM),
        cams,
        "no camera without the flag"
    );
    assert!(
        r.clients[&b].got(&a, MIC) > mics,
        "the microphone still flows"
    );
}

/// A receiver's keyframe requests reach the sender at most once a second
/// per section, however often it asks.
#[test]
fn a_receivers_keyframe_requests_are_rate_limited() {
    let mut r = rig();
    let a = r.join("cps_a", camera_on(), &[MIC, CAM]);
    let b = r.join("cps_b", MediaFlags::default(), &[MIC]);
    r.run_until(SETTLE, |r| r.clients[&b].got(&a, CAM) > 0);
    // Past the requests made when the section opened.
    r.run(Duration::from_millis(1200));
    let before = r.clients[&a].keyframe_requests;
    let mid = r.clients[&b].forwarded_mid(&a, CAM).unwrap();
    let end = r.now() + Duration::from_millis(600);
    let mut asked = 0;
    while r.now() < end {
        if r.clients.get_mut(&b).unwrap().request_keyframe(mid) {
            asked += 1;
        }
        r.run(Duration::from_millis(10));
    }
    r.run(Duration::from_millis(100));
    let passed = r.clients[&a].keyframe_requests - before;
    assert!(asked > 20, "b asked {asked} times");
    assert!(
        (1..=2).contains(&passed),
        "{passed} of {asked} requests reached the sender"
    );
}

/// A camera not sent as simulcast, above the 1 Mbps a receiver's
/// bandwidth estimate starts at, is paused at first (it does not fit),
/// and forwarded once probing finds room for it; then it stays forwarded
/// (0028, *Measured bandwidth decides*).
#[test]
fn a_camera_above_the_starting_estimate_is_forwarded_once_probing_finds_room() {
    let mut r = rig();
    let a = r.join("big_a", camera_on(), &[MIC, CAM]);
    // 3600 bytes at 50 frames a second: about 1.5 Mbit/s on the wire.
    r.camera_size(&a, 3_600);
    let b = r.join("big_b", MediaFlags::default(), &[MIC]);
    r.run_until(SETTLE, |r| r.clients[&b].got(&a, MIC) > 0);
    assert_eq!(r.clients[&b].got(&a, CAM), 0, "it does not fit 1 Mbps");
    r.run_until(SETTLE, |r| r.clients[&b].got(&a, CAM) > 0);
    let before = r.clients[&b].got(&a, CAM);
    r.run(Duration::from_secs(3));
    let got = r.clients[&b].got(&a, CAM) - before;
    // 50 frames a second, none paused.
    assert!((145..=155).contains(&got), "{got} frames in 3 s");
}
