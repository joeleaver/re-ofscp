//! Simulcast in the forwarding unit (§9.4 *SFU*: "the host chooses which
//! layer to forward to whom"; decision 0028, **Simulcast**, *Egress*):
//! real str0m client peers send their camera as three RTP layers (RFC
//! 8853 `rid`s) over loopback UDP, and each receiver is forwarded one of
//! them, chosen within its media budget and its TWCC bandwidth estimate,
//! and switched only at a keyframe the host asks for.
//!
//! The layers' frames carry their number (`l` 1, `m` 2, `h` 3) so a
//! receiver's frames show which layer it got. At 50 frames a second they
//! run at about 40, 160 and 480 kbit/s; the microphone at about 32.

#[path = "common/sfu_peer.rs"]
#[allow(dead_code)]
mod sfu_peer;
#[path = "common/sfu_rig.rs"]
#[allow(dead_code)]
mod sfu_rig;

use std::time::Duration;

use ofscp_core::wire::{SessionId, TrackSource};
use re_ofscp_server::calls::sfu::{ANSWER_TIMEOUT, MediaFlags, SfuCore};
use sfu_peer::is_key;
use sfu_rig::{Rig, camera_on};

const SETTLE: Duration = Duration::from_secs(10);
/// How long a TWCC estimate may take to move on the rig's loopback.
const ESTIMATE_SETTLE: Duration = Duration::from_secs(30);
const MIC: TrackSource = TrackSource::Microphone;
const CAM: TrackSource = TrackSource::Camera;
/// The sender's layers: `rid` and frame size in bytes.
const LAYERS: [(&str, usize); 3] = [("l", 100), ("m", 400), ("h", 1_200)];

/// A rig choosing layers by the media budget alone.
fn rig(configure: impl FnOnce(SfuCore) -> SfuCore) -> Rig {
    Rig::build(|core| {
        configure(
            core.with_answer_timeout(ANSWER_TIMEOUT)
                .without_bandwidth_estimate(),
        )
    })
}

/// A rig whose layers follow the receivers' TWCC estimates too.
fn measuring(configure: impl FnOnce(SfuCore) -> SfuCore) -> Rig {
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
    for (budget, layer) in [(1_000_000, 3), (300_000, 2), (120_000, 1)] {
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
/// starting from a low estimate (room for the audio and the low layer
/// only) it gets the low layer, and as probing raises the estimate it is
/// moved up.
#[test]
fn a_bandwidth_estimate_moves_the_layer() {
    let mut r = measuring(|c| c.with_initial_estimate(100_000));
    let (a, b) = pair(&mut r);
    // By the budget alone it would be on the top layer within about a
    // second (the first switch's keyframe request holds the next one back
    // for a second).
    r.run(Duration::from_millis(2_000));
    let tags = r.clients[&b].tags(&a, CAM);
    assert!(tags.len() >= 5 && tags.iter().all(|t| *t == 1), "{tags:?}");
    settle_within(&mut r, &a, &b, &[2, 3], ESTIMATE_SETTLE);
}

/// The shared-NAT case (0028, *Measured bandwidth decides*): the link to
/// a receiver loses most of what is sent to it, as when clients behind
/// one public address share one bucket. Its estimate falls far below its
/// budget, and it is stepped down to the low layer, keeping its audio.
/// (That video is paused next, before audio, is `layers`' unit tests.)
#[test]
fn a_receiver_whose_bandwidth_collapses_steps_down_and_keeps_audio() {
    let mut r = measuring(|c| c);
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
