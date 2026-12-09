//! Simulcast in the forwarding unit (§9.4 *SFU*: "the host chooses which
//! layer to forward to whom"; decision 0028, **Simulcast**, *Egress*):
//! real str0m client peers send their camera as three RTP layers (RFC
//! 8853 `rid`s) over the rig's simulated network and clock, and each
//! receiver is forwarded one of them, chosen within its media budget and
//! its TWCC bandwidth estimate, and switched only at a keyframe the host
//! asks for. The choice itself, against given estimates and times, is
//! `layers`' unit tests (`allocate`, `Ladder`).
//!
//! The layers' frames carry their number (`l` 1, `m` 2, `h` 3) so a
//! receiver's frames show which layer it got. At 50 frames a second they
//! cost about 64, 184 and 528 kbit/s on the wire; the microphone about
//! 56.

#[path = "common/sfu_peer.rs"]
#[allow(dead_code)]
mod sfu_peer;
#[path = "common/sfu_rig.rs"]
#[allow(dead_code)]
mod sfu_rig;

use std::time::Duration;

use ofscp_core::wire::{SessionId, TrackSource};
use re_ofscp_server::calls::sfu::{
    ANSWER_TIMEOUT, Load, MIN_RECEIVER_FLOOR_BPS, MediaFlags, SfuCore,
};
use sfu_peer::is_key;
use sfu_rig::{Rig, camera_on};

const SETTLE: Duration = Duration::from_secs(10);
/// How long a TWCC estimate may take to move on the rig's loopback.
const ESTIMATE_SETTLE: Duration = Duration::from_secs(30);
const MIC: TrackSource = TrackSource::Microphone;
const CAM: TrackSource = TrackSource::Camera;
/// The sender's layers: `rid` and frame size in bytes.
const LAYERS: [(&str, usize); 3] = [("l", 100), ("m", 400), ("h", 1_200)];

/// A rig whose core `configure` sets up.
fn rig(configure: impl FnOnce(SfuCore) -> SfuCore) -> Rig {
    Rig::build(|core| configure(core.with_answer_timeout(ANSWER_TIMEOUT)))
}

/// A simulcast sender `a` and a receiver `b`, with `b` receiving `a`'s
/// camera.
fn pair(r: &mut Rig) -> (SessionId, SessionId) {
    let a = r.join_simulcast("sim_a", camera_on(), &[MIC, CAM], &LAYERS);
    let b = r.join("sim_b", MediaFlags::default(), &[MIC]);
    r.run_until(SETTLE, |r| r.clients[&b].got(&a, CAM) > 0);
    (a, b)
}

/// The layers of the last `n` camera frames `b` got from `a`.
fn last(r: &Rig, a: &SessionId, b: &SessionId, n: usize) -> Vec<u8> {
    let tags = r.clients[b].tags(a, CAM);
    tags[tags.len().saturating_sub(n)..].to_vec()
}

/// Run until `b`'s last ten frames from `a` are all of a layer in
/// `layers`, for at most `limit`.
fn settle_within(r: &mut Rig, a: &SessionId, b: &SessionId, layers: &[u8], limit: Duration) {
    r.run_until(limit, |r| {
        let tail = last(r, a, b, 10);
        tail.len() == 10 && tail.iter().all(|t| layers.contains(t))
    });
}

/// Run until `b`'s last ten frames from `a` are all of `layer`.
fn settle_on(r: &mut Rig, a: &SessionId, b: &SessionId, layer: u8) {
    settle_within(r, a, b, &[layer], SETTLE);
}

/// Each frame time the sender sends three layers; the receiver gets one
/// frame per frame time, from one layer, the top one when it fits.
#[test]
fn a_simulcast_senders_layers_are_forwarded_one_at_a_time() {
    let mut r = rig(|c| c);
    let (a, b) = pair(&mut r);
    settle_on(&mut r, &a, &b, 3);
    let before = r.clients[&b].tags(&a, CAM).len();
    r.run(Duration::from_millis(1_000));
    let tags = r.clients[&b].tags(&a, CAM);
    let got = tags.len() - before;
    // 50 frame times a second: one frame each, not three.
    assert!((30..=60).contains(&got), "{got} frames in a second");
    assert!(tags[before..].iter().all(|t| *t == 3), "{tags:?}");
    // The sender's own media never comes back to it.
    assert_eq!(r.clients[&a].got(&a, CAM), 0);
}

/// The layer a receiver gets is the highest that fits its media budget
/// beside its audio; below the lowest layer, its video is paused and its
/// audio kept.
#[test]
fn layer_choice_follows_the_receivers_budget() {
    for (budget, layer) in [(1_000_000, 3), (300_000, 2), (150_000, 1)] {
        let mut r = rig(|c| c.with_media_budget(budget));
        let (a, b) = pair(&mut r);
        settle_on(&mut r, &a, &b, layer);
        r.run(Duration::from_millis(1_200));
        assert!(
            last(&r, &a, &b, 30).iter().all(|t| *t == layer),
            "budget {budget}: {:?}",
            r.clients[&b].tags(&a, CAM)
        );
    }
    // Under the microphone's own rate: no video, but the audio stays.
    let mut r = rig(|c| c.with_media_budget(20_000));
    let a = r.join_simulcast("sim_a", camera_on(), &[MIC, CAM], &LAYERS);
    let b = r.join("sim_b", MediaFlags::default(), &[MIC]);
    r.run_until(SETTLE, |r| r.clients[&b].got(&a, MIC) > 50);
    assert_eq!(r.clients[&b].got(&a, CAM), 0, "video paused");
}

/// When the layer a receiver is forwarded stops, it is switched to the
/// next one, but only from that layer's keyframe, which the host asks the
/// sender for with a PLI; the layer's interframes never reach it before.
#[test]
fn a_switch_waits_for_a_keyframe_and_asks_for_one() {
    let mut r = rig(|c| c);
    let (a, b) = pair(&mut r);
    settle_on(&mut r, &a, &b, 3);
    // The sender ignores keyframe requests for now, and drops its top
    // layer.
    r.hold_keyframes.insert(a.clone());
    let asked_before = r.clients[&a].keyframe_rids.len();
    let got_before = r.clients[&b].tags(&a, CAM).len();
    r.drop_layer(&a, "h");
    r.run_until(SETTLE, |r| {
        r.clients[&a].keyframe_rids[asked_before..].contains(&Some("m".to_owned()))
    });
    r.run(Duration::from_millis(600));
    let tags = r.clients[&b].tags(&a, CAM);
    assert!(
        !tags[got_before..].contains(&2),
        "no interframe of the new layer before its keyframe: {tags:?}"
    );
    // The sender now answers the request it got.
    r.hold_keyframes.remove(&a);
    settle_on(&mut r, &a, &b, 2);
    let mid = r.clients[&b].forwarded_mid(&a, CAM).unwrap();
    let frames = &r.clients[&b].received[&mid][got_before..];
    let first = frames
        .iter()
        .find(|f| sfu_peer::tag_of(f) == Some(2))
        .unwrap();
    assert!(is_key(first), "the switch is at a keyframe");
}

/// The receiver's TWCC estimate, not only its budget, limits its layers:
/// its layers are chosen within the initial estimate until the first
/// estimate comes (here room for the audio and the low layer only), so
/// it starts on the low layer, and is moved up once probing has found
/// room, held for the step-up hold.
#[test]
fn a_bandwidth_estimate_moves_the_layer() {
    let mut r = rig(|c| c.with_initial_estimate(150_000));
    let (a, b) = pair(&mut r);
    r.run_until(SETTLE, |r| r.clients[&b].tags(&a, CAM).len() >= 20);
    let tags = r.clients[&b].tags(&a, CAM);
    assert!(tags[..20].iter().all(|t| *t == 1), "{tags:?}");
    settle_within(&mut r, &a, &b, &[2, 3], ESTIMATE_SETTLE);
}

/// A switch rebases the section's RTP time: the layers have their own
/// RTP clocks, and the receiver's time runs on from its last frame by the
/// time that passed, at least one tick. Stepping up, the old layer is
/// forwarded until the new one's keyframe, which here comes at the same
/// moment as the old layer's last frame: one tick.
#[test]
fn a_switch_keeps_the_receivers_rtp_time_running_on() {
    let mut r = rig(|c| c.with_initial_estimate(150_000));
    let (a, b) = pair(&mut r);
    settle_within(&mut r, &a, &b, &[2, 3], ESTIMATE_SETTLE);
    let tags = r.clients[&b].tags(&a, CAM);
    let times = r.clients[&b].times_of(&a, CAM);
    let switch = tags.iter().position(|t| *t != 1).unwrap();
    assert!(switch >= 5, "{tags:?}");
    // 20 ms at 90 kHz between frames on either side; a tick across.
    for i in (switch - 5)..(switch + 5) {
        let step = times[i + 1].numer().wrapping_sub(times[i].numer());
        let want = if i + 1 == switch { 1 } else { 1_800 };
        assert_eq!(
            step,
            want,
            "frame {i} to {} ({switch} is the switch)",
            i + 1
        );
    }
}

/// A keyframe the receiver asks for while its section waits to switch
/// layers is asked of the layer switched to, so the switch is not held
/// back by the receiver's own request (which shares its section's limit
/// of one a second).
#[test]
fn a_receivers_keyframe_request_during_a_switch_asks_for_the_new_layer() {
    let mut r = rig(|c| c);
    let (a, b) = pair(&mut r);
    settle_on(&mut r, &a, &b, 3);
    // The sender ignores keyframe requests, so the switch stays pending.
    r.hold_keyframes.insert(a.clone());
    let asked = r.clients[&a].keyframe_rids.len();
    r.drop_layer(&a, "h");
    r.run_until(SETTLE, |r| {
        r.clients[&a].keyframe_rids[asked..].contains(&Some("m".to_owned()))
    });
    let asked = r.clients[&a].keyframe_rids.len();
    r.run(Duration::from_millis(300));
    let mid = r.clients[&b].forwarded_mid(&a, CAM).unwrap();
    assert!(r.clients.get_mut(&b).unwrap().request_keyframe(mid));
    // Well within the switch's own second.
    r.run(Duration::from_millis(300));
    let rids = &r.clients[&a].keyframe_rids[asked..];
    assert_eq!(rids, [Some("m".to_owned())], "{rids:?}");
}

/// The shared-NAT case (0028, *Measured bandwidth decides*): the link to
/// a receiver loses most of what is sent to it, as when clients behind
/// one public address share one bucket. Its estimate falls far below its
/// budget, and it is stepped down to the low layer, keeping its audio.
/// (That video is paused next, before audio, is `layers`' unit tests.)
#[test]
fn a_receiver_whose_bandwidth_collapses_steps_down_and_keeps_audio() {
    let mut r = rig(|c| c);
    let (a, b) = pair(&mut r);
    settle_within(&mut r, &a, &b, &[2, 3], ESTIMATE_SETTLE);
    let addr = r.clients[&b].addr();
    r.lossy.insert(addr, (0, 4));
    r.run_until(ESTIMATE_SETTLE, |r| {
        let tail = last(r, &a, &b, 5);
        tail.len() == 5 && tail.iter().all(|t| *t == 1)
    });
    let mics = r.clients[&b].got(&a, MIC);
    r.run(Duration::from_millis(1_000));
    assert!(r.clients[&b].got(&a, MIC) > mics, "the audio flows on");
}

/// A simulcast sender `a` and `n` receivers, each receiving `a`'s camera
/// on its top layer.
fn audience(r: &mut Rig, n: usize) -> (SessionId, Vec<SessionId>) {
    let a = r.join_simulcast("sim_a", camera_on(), &[MIC, CAM], &LAYERS);
    let bs: Vec<SessionId> = (0..n)
        .map(|i| r.join(&format!("sim_b{i}"), MediaFlags::default(), &[MIC]))
        .collect();
    r.run_until(SETTLE, |r| bs.iter().all(|b| r.clients[b].got(&a, CAM) > 0));
    for b in &bs {
        settle_on(r, &a, b, 3);
    }
    (a, bs)
}

/// `b` asks the host for a keyframe of what it gets of `a`'s camera.
fn ask_keyframe(r: &mut Rig, a: &SessionId, b: &SessionId) {
    let mid = r.clients[b].forwarded_mid(a, CAM).unwrap();
    assert!(r.clients.get_mut(b).unwrap().request_keyframe(mid));
}

/// How many keyframes of layer `rid` the sender `a` was asked for since
/// its `from`th request.
fn asked_for(r: &Rig, a: &SessionId, from: usize, rid: &str) -> usize {
    r.clients[a].keyframe_rids[from..]
        .iter()
        .filter(|x| x.as_deref() == Some(rid))
        .count()
}

/// Many receivers switching to one layer at once, each also asking for a
/// keyframe while it waits, cost the sender one keyframe request: the
/// one keyframe serves them all, and every one of them switches at it.
#[test]
fn receivers_switching_together_ask_the_sender_once() {
    let mut r = rig(|c| c);
    let (a, bs) = audience(&mut r, 4);
    let got: Vec<usize> = bs
        .iter()
        .map(|b| r.clients[b].tags(&a, CAM).len())
        .collect();
    r.hold_keyframes.insert(a.clone());
    let asked = r.clients[&a].keyframe_rids.len();
    r.drop_layer(&a, "h");
    r.run_until(SETTLE, |r| asked_for(r, &a, asked, "m") > 0);
    let asked = r.clients[&a].keyframe_rids.len();
    // Past the requests' gap, every receiver asks in turn, all within
    // the next.
    r.run(Duration::from_millis(300));
    for b in &bs {
        ask_keyframe(&mut r, &a, b);
        r.run(Duration::from_millis(30));
    }
    r.run(Duration::from_millis(50));
    assert_eq!(
        asked_for(&r, &a, asked, "m"),
        1,
        "{:?}",
        &r.clients[&a].keyframe_rids[asked..]
    );
    // The sender answers: every receiver switches, at that keyframe.
    r.hold_keyframes.remove(&a);
    for (b, got) in bs.iter().zip(got) {
        settle_on(&mut r, &a, b, 2);
        let mid = r.clients[b].forwarded_mid(&a, CAM).unwrap();
        let frames = &r.clients[b].received[&mid][got..];
        let first = frames
            .iter()
            .find(|f| sfu_peer::tag_of(f) == Some(2))
            .unwrap();
        assert!(is_key(first), "{b:?} switched at a keyframe");
    }
}

/// A receiver asking for a keyframe of a layer just after another's
/// request was answered gets its own, not at once but at the end of the
/// requests' gap (200 ms).
#[test]
fn a_keyframe_request_after_an_answered_one_waits_for_the_gap() {
    let mut r = rig(|c| c);
    let (a, bs) = audience(&mut r, 2);
    let asked = r.clients[&a].keyframe_rids.len();
    ask_keyframe(&mut r, &a, &bs[0]);
    r.run_until(SETTLE, |r| asked_for(r, &a, asked, "h") == 1);
    // The sender answers at its next frame.
    r.run(Duration::from_millis(60));
    ask_keyframe(&mut r, &a, &bs[1]);
    r.run(Duration::from_millis(80));
    assert_eq!(asked_for(&r, &a, asked, "h"), 1, "not within the gap");
    r.run(Duration::from_millis(100));
    assert_eq!(asked_for(&r, &a, asked, "h"), 2, "at its end");
    r.run(Duration::from_millis(500));
    assert_eq!(asked_for(&r, &a, asked, "h"), 2, "once");
}

/// The load the unit publishes for admitting joins (0028, *Egress*,
/// **As built**): a call's lone participant, forwarded to nobody, already
/// counts toward the floor of the call's next receiver, its microphone
/// and its camera's lowest layer; and once every connection is gone the
/// load is published empty, though no choice runs without connections,
/// so the receivers that left hold no egress against later joins.
#[test]
fn the_published_load_counts_a_lone_sender_and_empties_when_everyone_leaves() {
    let mut r = rig(|c| c);
    let a = r.join_simulcast("sim_a", camera_on(), &[MIC, CAM], &LAYERS);
    r.run(Duration::from_secs(2));
    let load = r.take_load().expect("a choice measured the load");
    let joiner = load.calls.get(r.call()).copied().unwrap_or(0);
    // The microphone (about 56 kbit/s) and the lowest layer (about 64).
    assert!(
        joiner > MIN_RECEIVER_FLOOR_BPS + 40_000,
        "a joiner's floor of {joiner} bit/s leaves out the lone sender's camera"
    );

    let b = r.join("sim_b", MediaFlags::default(), &[MIC]);
    r.run_until(SETTLE, |r| r.clients[&b].got(&a, CAM) > 0);
    r.run(Duration::from_secs(1));
    let load = r.take_load().expect("a choice measured the load");
    assert!(load.receivers.contains_key(&b), "{load:?}");
    assert!(load.receivers[&b] > 0, "{load:?}");

    // Both leave within one choice interval.
    r.remove(&a);
    r.remove(&b);
    r.run(Duration::from_secs(1));
    assert_eq!(r.take_load(), Some(Load::default()));
}
