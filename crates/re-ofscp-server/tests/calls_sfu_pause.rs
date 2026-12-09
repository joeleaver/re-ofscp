//! Video paused and resumed when a receiver's room runs out (§9.4: "the
//! host chooses which layer to forward to whom"; decision 0028,
//! **Simulcast**: *Choosing*, *Hysteresis*, *Switching*, *The estimate*;
//! *Egress*, *Provider-wide*). Below what even the lowest camera layer
//! needs beside the audio, the camera is paused, not just stepped down;
//! audio is never dropped for video; a screen share is kept over a
//! camera; and once room comes back, the camera resumes at a keyframe the
//! host asks for. The order holds whether the receiver's own bandwidth
//! estimate is what is short or its share of the provider-wide egress
//! budget. The arithmetic is `layers`' and `egress`' unit tests; this is
//! the same end to end, on the rig's simulated clock and network.
//!
//! A receiver's link is squeezed with [`Rig::narrow`]: a bottleneck with
//! a 200 ms drop-tail queue, whose delay and loss str0m's TWCC estimate
//! measures. Every frame is stamped with when its sender sent it
//! ([`Rig::sent_at`]), so what a receiver was forwarded at a time is told
//! by the frames sent then, however late they arrive: a squeezed
//! receiver goes on getting frames sent before a pause for seconds after
//! it (they wait in the host's pacer and for retransmissions), so when
//! frames stopped *arriving* says nothing about when they stopped being
//! forwarded.
//!
//! At 50 frames a second, on the wire: the microphone about 56 kbit/s,
//! the camera's layers about 64, 184 and 528, the screen (where there is
//! one) 64, as the camera's lowest layer, so that room for one of them is
//! room for either and only the order decides which is kept. Of payload,
//! which is all str0m's estimate counts (the packet overhead left out):
//! 32, 40, 160 and 480, and 40.

#[path = "common/sfu_peer.rs"]
#[allow(dead_code)]
mod sfu_peer;
#[path = "common/sfu_rig.rs"]
#[allow(dead_code)]
mod sfu_rig;

use std::time::{Duration, Instant};

use ofscp_core::wire::{SessionId, TrackSource};
use re_ofscp_server::calls::sfu::{ANSWER_TIMEOUT, MediaFlags, STEP_UP_HOLD, SfuCore};
use sfu_peer::{is_key, tag_of};
use sfu_rig::{Rig, camera_on};

const SETTLE: Duration = Duration::from_secs(10);
/// How long a TWCC estimate may take to move on the rig.
const ESTIMATE_SETTLE: Duration = Duration::from_secs(30);
const MIC: TrackSource = TrackSource::Microphone;
const CAM: TrackSource = TrackSource::Camera;
const SCREEN: TrackSource = TrackSource::Screen;
/// The sender's camera layers: `rid` and frame size in bytes.
const LAYERS: [(&str, usize); 3] = [("l", 100), ("m", 400), ("h", 1_200)];
/// The screen's frame size in bytes: on the wire, as the camera's lowest
/// layer.
const SCREEN_BYTES: usize = 100;
/// Frames a second, per track.
const FPS: usize = 50;
/// The squeezed link's queue.
const QUEUE: Duration = Duration::from_millis(200);
/// How soon after a squeeze the camera is paused: the estimate falls
/// (str0m's, from the delay and loss it measures), the camera steps down
/// once the shortfall has lasted (`layers::STEP_DOWN_HOLD`), and is
/// paused when even its lowest layer misses. About 3.5 s here.
const REACT: Duration = Duration::from_secs(10);
/// How long a paused camera is watched for.
const WATCH: Duration = Duration::from_secs(10);
/// How long the frames sent in a span are waited for before what
/// arrived of them is counted: past the queues, retransmissions.
const GRACE: Duration = Duration::from_secs(5);

/// A rig whose core `configure` sets up.
fn rig(configure: impl FnOnce(SfuCore) -> SfuCore) -> Rig {
    Rig::build(|core| configure(core.with_answer_timeout(ANSWER_TIMEOUT)))
}

/// A receiver only: its microphone is muted, so nothing it sends is
/// forwarded, and the link to it is all that is measured.
fn listener() -> MediaFlags {
    MediaFlags {
        muted: true,
        ..MediaFlags::default()
    }
}

/// A sender `a` of microphone and simulcast camera (and a screen, with
/// `screen`), and a receiver `b`, once `b` gets the camera's `layer`.
fn call(r: &mut Rig, screen: bool, layer: u8) -> (SessionId, SessionId) {
    let (flags, sources) = if screen {
        let flags = MediaFlags {
            screen: true,
            ..camera_on()
        };
        (flags, vec![MIC, CAM, SCREEN])
    } else {
        (camera_on(), vec![MIC, CAM])
    };
    let a = r.join_simulcast("pause_a", flags, &sources, &LAYERS);
    r.screen_size(&a, SCREEN_BYTES);
    let b = r.join("pause_b", listener(), &[MIC]);
    r.run_until(ESTIMATE_SETTLE, |r| {
        let tags = r.clients[&b].tags(&a, CAM);
        tags.len() >= 10 && tags[tags.len() - 10..].iter().all(|t| *t == layer)
    });
    (a, b)
}

/// The frames `b` got of `a`'s `source` that `a` sent within `from..to`,
/// in the order they arrived.
fn sent_in(
    r: &Rig,
    a: &SessionId,
    b: &SessionId,
    source: TrackSource,
    from: Instant,
    to: Instant,
) -> Vec<Vec<u8>> {
    let client = &r.clients[b];
    let Some(mid) = client.forwarded_mid(a, source) else {
        return Vec::new();
    };
    client
        .received
        .get(&mid)
        .into_iter()
        .flatten()
        .filter(|f| r.sent_at(f).is_some_and(|t| t >= from && t < to))
        .cloned()
        .collect()
}

/// How many frames of a track are sent over `d`.
fn frames(d: Duration) -> usize {
    usize::try_from(d.as_millis()).unwrap() * FPS / 1_000
}

/// `b` got none of `a`'s camera frames sent within `from..to`.
fn assert_camera_paused(r: &Rig, a: &SessionId, b: &SessionId, from: Instant, to: Instant) {
    let got = sent_in(r, a, b, CAM, from, to);
    assert!(
        got.is_empty(),
        "{b:?}: {} camera frames forwarded",
        got.len()
    );
}

/// `b` got at least nine in ten of the frames of `a`'s `source` sent
/// within `from..to`.
fn assert_flows(
    r: &Rig,
    a: &SessionId,
    b: &SessionId,
    source: TrackSource,
    from: Instant,
    to: Instant,
) {
    let got = sent_in(r, a, b, source, from, to).len();
    let sent = frames(to - from);
    assert!(
        got * 10 >= sent * 9,
        "{b:?}: {got} of {sent} {source:?} frames"
    );
}

/// Every second within `from..to`, `b` got some of `a`'s microphone
/// frames sent in it.
fn assert_never_silent(r: &Rig, a: &SessionId, b: &SessionId, from: Instant, to: Instant) {
    let mut at = from;
    while at + Duration::from_secs(1) <= to {
        let next = at + Duration::from_secs(1);
        assert!(
            !sent_in(r, a, b, MIC, at, next).is_empty(),
            "no audio sent {:?} in",
            at - from
        );
        at = next;
    }
}

/// Squeezed below what the camera's lowest layer needs beside the audio,
/// a receiver's camera is paused, not only stepped down, while its audio
/// flows on. The link is narrowed to 96 kbit/s: room on the wire for the
/// audio (56), not for it and the lowest layer (120). While the camera still
/// floods the link, the network loses audio too (the forwarding unit
/// cannot prevent that), but it never stops; once the camera is paused,
/// nearly all of it arrives.
#[test]
fn a_squeezed_receivers_camera_is_paused_and_its_audio_flows_on() {
    let mut r = rig(|c| c);
    let (a, b) = call(&mut r, false, 3);
    let squeezed = r.now();
    r.narrow(&b, 96_000, QUEUE);
    r.run(REACT);
    let paused = r.now();
    r.run(WATCH);
    let end = r.now();
    r.run(GRACE);
    assert_camera_paused(&r, &a, &b, paused, end);
    assert_flows(&r, &a, &b, MIC, paused, end);
    assert_never_silent(&r, &a, &b, squeezed, end);
}

/// Once the squeeze ends, the paused camera resumes: not before a bigger
/// choice has fitted for the step-up hold (`layers::STEP_UP_HOLD`), from
/// a keyframe of the layer chosen, asked for (PLI), its interframes never
/// before it; and it stays resumed, a frame forwarded for every frame
/// time.
#[test]
fn a_paused_camera_resumes_at_a_keyframe_once_the_squeeze_ends() {
    let mut r = rig(|c| c);
    let (a, b) = call(&mut r, false, 3);
    r.narrow(&b, 96_000, QUEUE);
    r.run(REACT);
    let paused = r.now();
    r.run(Duration::from_secs(5));
    let asked = r.clients[&a].keyframe_rids.len();
    r.widen(&b);
    let widened = r.now();
    r.run_until(ESTIMATE_SETTLE, |r| {
        r.clients[&a].keyframe_rids.len() > asked
    });
    let asked_at = r.now();
    assert!(
        asked_at >= widened + STEP_UP_HOLD,
        "resumed {:?} after the squeeze ended",
        asked_at - widened
    );
    let rid = r.clients[&a].keyframe_rids[asked].clone();
    r.run_until(SETTLE, |r| {
        !sent_in(r, &a, &b, CAM, widened, r.now()).is_empty()
    });
    let resumed = sent_in(&r, &a, &b, CAM, widened, r.now());
    let first = &resumed[0];
    assert!(is_key(first), "resumed at a keyframe");
    let layer = LAYERS[usize::from(tag_of(first).unwrap()) - 1].0;
    assert_eq!(
        rid.as_deref(),
        Some(layer),
        "the PLI asked for the layer resumed"
    );
    let from = r.sent_at(first).unwrap();
    let to = from + Duration::from_secs(3);
    r.run_until(SETTLE, |r| r.now() >= to + GRACE);
    // Paused until the squeeze ended.
    assert_camera_paused(&r, &a, &b, paused, widened);
    assert_eq!(
        sent_in(&r, &a, &b, CAM, from, to).len(),
        frames(to - from),
        "a camera frame for every frame time since"
    );
    assert_flows(&r, &a, &b, MIC, paused, to);
}

/// The layers (1 the lowest, 3 the top) of the frames `b` got of `a`'s
/// camera that `a` sent within `from..to`.
fn camera_layers(r: &Rig, a: &SessionId, b: &SessionId, from: Instant, to: Instant) -> Vec<u8> {
    sent_in(r, a, b, CAM, from, to)
        .iter()
        .filter_map(|f| tag_of(f))
        .collect()
}

/// A squeezed receiver is held on `layer` of the camera (1 the lowest):
/// it gets nine in ten of the camera's frames, every one on that layer,
/// and nine in ten of the audio's.
fn assert_held_on(r: &Rig, a: &SessionId, b: &SessionId, layer: u8, from: Instant, to: Instant) {
    let layers = camera_layers(r, a, b, from, to);
    assert!(
        layers.iter().all(|l| *l == layer),
        "{b:?}: layers {layers:?}, not only {layer}"
    );
    assert_flows(r, a, b, CAM, from, to);
    assert_flows(r, a, b, MIC, from, to);
}

/// A squeeze with room for the audio and the camera's lowest layer keeps
/// the camera on that layer. str0m's estimate counts RTP payload only, so
/// the layers are held to it by their payload: 72 kbit/s for the audio
/// and the lowest layer (120 on the wire). The link is narrowed to 200
/// kbit/s, which carries them with room to spare, and under which the
/// estimate settles between 72 and 120: compared with what the layers
/// cost on the wire, the camera would be paused.
#[test]
fn a_squeeze_with_room_for_the_lowest_layer_keeps_the_camera_on_it() {
    let mut r = rig(|c| c);
    let (a, b) = call(&mut r, false, 3);
    r.narrow(&b, 200_000, QUEUE);
    r.run(REACT);
    let held = r.now();
    r.run(WATCH);
    let end = r.now();
    r.run(GRACE);
    assert_held_on(&r, &a, &b, 1, held, end);
}

/// A squeeze with room for the audio and the camera's middle layer (192
/// kbit/s of payload, 240 on the wire), not its top, holds the camera on
/// the middle layer: the link is narrowed to 300 kbit/s.
#[test]
fn a_squeeze_with_room_for_the_middle_layer_keeps_the_camera_on_it() {
    let mut r = rig(|c| c);
    let (a, b) = call(&mut r, false, 3);
    r.narrow(&b, 300_000, QUEUE);
    r.run(REACT);
    let held = r.now();
    r.run(WATCH);
    let end = r.now();
    r.run(GRACE);
    assert_held_on(&r, &a, &b, 2, held, end);
}

/// With a camera and a screen share, a squeeze that leaves room beside
/// the audio for either but not both pauses the camera and keeps the
/// screen. The link is narrowed to 170 kbit/s: it carries the audio with
/// one of them (120 on the wire), not with both (184). The estimate,
/// of payload, settles under the 112 kbit/s of payload both would need.
#[test]
fn a_squeeze_that_fits_one_video_keeps_the_screen_over_the_camera() {
    let mut r = rig(|c| c);
    let (a, b) = call(&mut r, true, 3);
    r.narrow(&b, 170_000, QUEUE);
    r.run(REACT);
    let paused = r.now();
    r.run(WATCH);
    let end = r.now();
    r.run(GRACE);
    assert_camera_paused(&r, &a, &b, paused, end);
    assert_flows(&r, &a, &b, SCREEN, paused, end);
    assert_flows(&r, &a, &b, MIC, paused, end);
}

/// The same order when the provider-wide egress budget, not a receiver's
/// estimate, is short (0028, *Provider-wide*): 450 kbit/s of media for
/// every receiver, on the wire, as every figure here is. One receiver
/// alone gets the camera (on its middle layer, with the screen and
/// audio: 304). With three, even their floors
/// (audio, screen and the camera's lowest layer, 184 each) do not fit,
/// so each gets a fair share of 150: room for the audio and one video.
/// Each keeps the screen and every audio frame; the cameras are paused.
#[test]
fn an_egress_budget_too_small_for_every_camera_pauses_cameras_before_screens() {
    let mut r = rig(|c| c.with_egress_budget(450_000));
    let (a, b) = call(&mut r, true, 2);
    let c = r.join("pause_c", listener(), &[MIC]);
    let d = r.join("pause_d", listener(), &[MIC]);
    r.run(REACT);
    let paused = r.now();
    r.run(WATCH);
    let end = r.now();
    r.run(GRACE);
    for x in [&b, &c, &d] {
        assert_camera_paused(&r, &a, x, paused, end);
        assert_flows(&r, &a, x, SCREEN, paused, end);
        let audio = sent_in(&r, &a, x, MIC, paused, end).len();
        assert_eq!(audio, frames(end - paused), "{x:?}: every audio frame");
    }
}
