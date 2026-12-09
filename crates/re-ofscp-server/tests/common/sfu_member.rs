//! A participant of an `sfu` call end to end (0028, *Testing*): its
//! WebSocket, its str0m media peer, and what the host told it. Shared by
//! `tests/calls_sfu.rs` and `tests/calls_sfu_enforce.rs`, which include
//! it beside `common` and `sfu_peer`.

use std::time::{Duration, Instant};

use ofscp_core::LocalId;
use ofscp_core::wire::{SessionId, Signal, SignalPeer, TrackSource};
use ofscp_core::ws::{CallSignal, CallSignalEvent};
use serde_json::{Value, json};

use crate::common::calls::World;
use crate::common::groups::Party;
use crate::common::ws::Client;
use crate::common::{assert_valid, schema};
use crate::sfu_peer::{ClientPeer, opus_frame, vp8_frame};

/// The longest any wait for the media plane takes.
pub const SETTLE: Duration = Duration::from_secs(15);
/// A microphone.
pub const MIC: TrackSource = TrackSource::Microphone;
/// A camera.
pub const CAM: TrackSource = TrackSource::Camera;
/// A screen share.
pub const SCREEN: TrackSource = TrackSource::Screen;
/// A screen share's audio.
pub const SCREEN_AUDIO: TrackSource = TrackSource::ScreenAudio;

/// One participant: its connection, its media peer and its session.
pub struct Member {
    /// Its WebSocket.
    pub ws: Client,
    /// Its media peer.
    pub peer: ClientPeer,
    /// Its call session.
    pub session: SessionId,
    /// Every signal the host sent it, in order.
    pub from_host: Vec<Signal>,
    /// Every other event it received, in order.
    pub events: Vec<Value>,
}

impl Member {
    /// Join `w`'s call with the camera on, then offer a microphone and a
    /// camera to the forwarding unit.
    pub async fn join(w: &World, who: &Party, ip: &str) -> (Self, String) {
        Self::join_with(w, who, ip, json!({"camera": true}), &[MIC, CAM]).await
    }

    /// Join `w`'s call with the `call.join` fields `flags`, then offer
    /// `sources` to the forwarding unit.
    pub async fn join_with(
        w: &World,
        who: &Party,
        ip: &str,
        flags: Value,
        sources: &[TrackSource],
    ) -> (Self, String) {
        let mut ws = w.connect(who, ip).await;
        let ack = w.join_call(&mut ws, flags).await;
        assert_eq!(ack["data"]["call"]["topology"], "sfu", "{ack}");
        let call = ack["data"]["call"]["id"].as_str().unwrap().to_owned();
        let session = SessionId::new(ack["data"]["session"].as_str().unwrap()).unwrap();
        let mut m = Self {
            ws,
            peer: ClientPeer::new(),
            session,
            from_host: Vec::new(),
            events: Vec::new(),
        };
        let offer = m.peer.offer(sources);
        m.signal(&call, offer).await;
        (m, call)
    }

    /// Send `signal` to the forwarding unit.
    pub async fn signal(&mut self, call: &str, signal: Signal) -> String {
        let command = CallSignal {
            call: LocalId::new(call).unwrap(),
            to: SignalPeer::Sfu,
            signal,
        };
        let data = serde_json::to_value(command).unwrap();
        self.ws.command("call.signal", data).await
    }

    /// Read what has arrived, answering the host's offers; the other
    /// events, in order (also kept in `events`).
    pub async fn drain(&mut self, call: &str) -> Vec<Value> {
        let mut others = Vec::new();
        while let Ok(e) = tokio::time::timeout(Duration::from_millis(5), self.ws.event()).await {
            if e["type"] != "call.signal" {
                self.events.push(e.clone());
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
    pub fn offers(&self) -> Vec<&Signal> {
        self.from_host
            .iter()
            .filter(|s| matches!(s, Signal::Offer { .. }))
            .collect()
    }

    /// Whether the event answering command `id` has arrived.
    pub fn answered(&self, id: &str) -> bool {
        self.events.iter().any(|e| e["correlationId"] == id)
    }
}

/// The `(source, session)` labels of `signal`, sorted.
pub fn labels(signal: &Signal) -> Vec<(String, String)> {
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
pub async fn run_until(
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
            // A source the peer did not offer is skipped by `send`.
            m.peer.send(MIC, &opus_frame(tag));
            m.peer.send(CAM, &vp8_frame(tag));
            m.peer.send(SCREEN, &vp8_frame(tag));
            m.peer.send(SCREEN_AUDIO, &opus_frame(tag));
            m.drain(call).await;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Pump everything, as [`run_until`] does, for `d`.
pub async fn run_for(call: &str, members: &mut [&mut Member], d: Duration) {
    let end = Instant::now() + d;
    run_until(call, members, |_| Instant::now() >= end).await;
}

/// Whether `m` has had media of both kinds from each of `from`.
pub fn hears(m: &Member, from: &[&SessionId]) -> bool {
    from.iter()
        .all(|s| m.peer.got(s, MIC) > 0 && m.peer.got(s, CAM) > 0)
}
