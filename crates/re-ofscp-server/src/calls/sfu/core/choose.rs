//! Choosing each receiver's layers (§9.4: "the host chooses which layer
//! to forward to whom"; 0028, **Simulcast**, *Measured bandwidth
//! decides*).
//!
//! For every receiver: the audio it is forwarded (always kept), and for
//! each video section it is forwarded, the layers its sender is sending
//! now with their measured bitrates. The receiver's [`Ladder`] picks a
//! layer per section within the receiver's TWCC estimate (the initial
//! estimate until str0m gives one), compared with the media's payload,
//! and the media budget, compared with its cost on the wire ([`Rate`]),
//! stepping down and up with hysteresis; each section switches at the
//! chosen layer's next keyframe, which is asked for (PLI). The estimator
//! is told, in payload as it measures, what the receiver is sent, padded
//! up to the next step, and what it could use, so probing finds out
//! whether the next step fits.
//!
//! Every receiver is also held to its share of the provider-wide egress
//! budget ([`egress::caps`]; 0028, *Provider-wide*), on the wire: its
//! floor, and a fair share of what is left, so under pressure upper
//! layers go first, then video, everywhere at once. Each choice measures
//! the load the media loop publishes for admitting joins ([`Load`]), on
//! the wire: each receiver's floor, and for each call what its
//! participants send, at its least.
//!
//! [`Ladder`]: crate::calls::sfu::layers::Ladder
//! [`Rate`]: crate::calls::sfu::layers::Rate

use std::collections::HashMap;
use std::time::Instant;

use ofscp_core::LocalId;
use ofscp_core::wire::{SessionId, TrackSource};
use str0m::media::{KeyframeRequestKind, MediaKind, Rid};

use super::SfuCore;
use crate::calls::sfu::capacity::Load;
use crate::calls::sfu::egress::{self, Want};
use crate::calls::sfu::layers::{
    Allocation, Limits, Rate, Video, allocate, limits, padding_within,
};
use crate::calls::sfu::peer::TrackKey;
use crate::calls::sfu::roster::MediaFlags;
use crate::calls::sfu::route;

/// One receiver's choice, to apply.
struct Plan {
    receiver: SessionId,
    /// Each video section's track, and the layer it is to carry (`None`:
    /// paused).
    picks: Vec<(TrackKey, Option<Option<Rid>>)>,
    /// The estimator's minimum and desired rates, in payload.
    minimum: u64,
    desired: u64,
}

/// What one receiver is forwarded, as of a choice.
struct Gathered {
    receiver: SessionId,
    /// The audio it is forwarded.
    audio: Rate,
    /// Its video sections with media, and each one's layers.
    keys: Vec<TrackKey>,
    rids: Vec<Vec<Option<Rid>>>,
    videos: Vec<Video>,
    /// The layer each video section carries now, as an index into its
    /// layers; `None` once one is not known.
    current: Option<Vec<Option<usize>>>,
    /// Its own limits: its bandwidth estimate and media budget.
    limits: Limits,
}

impl Gathered {
    /// Its floor and demand within its own limits, on the wire (0028,
    /// *Provider-wide*): the demand is what it would be forwarded were it
    /// held to nothing else.
    fn want(&self) -> Want {
        let lowest: Rate = self
            .videos
            .iter()
            .filter_map(|v| v.layers.first().copied())
            .sum();
        let demand = allocate(self.limits, self.audio, &self.videos).used.wire;
        Want {
            floor: self.audio.saturating_add(lowest).wire.min(demand),
            demand,
        }
    }
}

/// The estimator's minimum rate, in payload, for a receiver with its own
/// limits `own`, held to `cap` of the provider-wide budget (`None`: not
/// held back), forwarded `allocation`: what it is sent padded up to its
/// next step, never above `desired`. Padding is egress too: a receiver
/// held back is padded only within its share's spare wire room, counted in
/// the padding payload that room buys, its packets' overhead included
/// ([`padding_within`]). [`SfuCore::plan`] passes its inputs straight
/// through, so the choice of what is padded is all here, under test.
fn padded_minimum(allocation: &Allocation, own: Limits, cap: Option<u64>, desired: u64) -> u64 {
    let minimum = allocation
        .next
        .unwrap_or(allocation.used)
        .payload
        .min(desired);
    let Some(cap) = cap else {
        return minimum;
    };
    let room = own.capped(cap).wire.saturating_sub(allocation.used.wire);
    minimum.min(allocation.used.payload.saturating_add(padding_within(room)))
}

impl SfuCore {
    /// Share `bps` bits per second of media among every receiver, instead
    /// of no provider-wide budget (0028, *Provider-wide*).
    #[must_use]
    pub fn with_egress_budget(mut self, bps: u64) -> Self {
        self.egress_budget = bps;
        self
    }

    /// The load measured at the last choice, once per choice: each
    /// receiver's floor, and what a new receiver of each call would need.
    pub fn take_load(&mut self) -> Option<Load> {
        self.load.take()
    }

    /// Choose every receiver's layers as of `now`, within its own limit
    /// and its share of the provider-wide budget, and ask for the
    /// keyframes the switches wait for.
    pub(super) fn choose(&mut self, now: Instant) {
        let receivers: Vec<SessionId> = self.peers.keys().cloned().collect();
        let gathered: Vec<Gathered> = receivers
            .iter()
            .filter_map(|r| self.gather(r, now))
            .collect();
        let wants: Vec<Want> = gathered.iter().map(Gathered::want).collect();
        let caps = egress::caps(&wants, self.egress_budget);
        self.load = Some(Load {
            receivers: gathered
                .iter()
                .zip(&wants)
                .map(|(g, w)| (g.receiver.clone(), w.floor))
                .collect(),
            calls: self.joiner_floors(now),
        });
        let plans: Vec<Plan> = gathered
            .into_iter()
            .zip(caps)
            .filter_map(|(g, cap)| self.plan(g, cap, now))
            .collect();
        let mut requests = Vec::new();
        for plan in plans {
            let Some(peer) = self.peers.get_mut(&plan.receiver) else {
                continue;
            };
            for (key, target) in plan.picks {
                if let Some(rid) = peer.pick(&key, target, now) {
                    requests.push((key, rid));
                }
            }
            peer.set_bitrate(plan.minimum, plan.desired);
            self.ready.insert(plan.receiver);
        }
        for (key, rid) in requests {
            self.keyframe(&key, rid, KeyframeRequestKind::Pli, now, true);
        }
    }

    /// What `receiver` is forwarded as of `now`. A video section whose
    /// sender sends nothing on it yet is left out: its layer is chosen
    /// once media arrives.
    fn gather(&self, receiver: &SessionId, now: Instant) -> Option<Gathered> {
        let peer = self.peers.get(receiver)?;
        let mut tracks: Vec<(&TrackKey, TrackSource)> = peer.forwarded().collect();
        // One order for every choice, so a tie always goes the same way.
        tracks.sort_by(|a, b| {
            (a.0.session.as_str(), a.0.mid.to_string())
                .cmp(&(b.0.session.as_str(), b.0.mid.to_string()))
        });
        let mut g = Gathered {
            receiver: receiver.clone(),
            audio: Rate::ZERO,
            keys: Vec::new(),
            rids: Vec::new(),
            videos: Vec::new(),
            current: Some(Vec::new()),
            limits: limits(peer.estimate(), self.initial_estimate, self.media_budget),
        };
        for (key, source) in tracks {
            let Some(sender) = self.peers.get(&key.session).filter(|p| p.conn == key.conn) else {
                continue;
            };
            if !route::forwards(source, sender.flags, peer.flags) {
                continue;
            }
            if route::kind_of(source) == MediaKind::Audio {
                g.audio = g.audio.saturating_add(sender.rate(key.mid, now));
                continue;
            }
            let layers = sender.layers(key.mid, now);
            if layers.is_empty() {
                continue;
            }
            let layer_rids: Vec<Option<Rid>> = layers.iter().map(|(rid, _)| *rid).collect();
            let now_on = match peer.picked(key) {
                Some(Some(rid)) => layer_rids.iter().position(|r| *r == rid).map(Some),
                Some(None) => Some(None),
                None => None,
            };
            match (g.current.as_mut(), now_on) {
                (Some(c), Some(layer)) => c.push(layer),
                _ => g.current = None,
            }
            g.keys.push(key.clone());
            g.rids.push(layer_rids);
            g.videos.push(Video {
                layers: layers.iter().map(|(_, rate)| *rate).collect(),
                screen: source == TrackSource::Screen,
            });
        }
        Some(g)
    }

    /// `g`'s receiver's choice as of `now`, within its own limit and its
    /// share of the provider-wide budget, `cap` (`None`: not held back).
    fn plan(&mut self, g: Gathered, cap: Option<u64>, now: Instant) -> Option<Plan> {
        let limits = cap.map_or(g.limits, |c| g.limits.capped(c));
        let peer = self.peers.get_mut(&g.receiver)?;
        let allocation = peer
            .ladder
            .choose(now, limits, g.audio, &g.videos, g.current);
        let picks = g
            .keys
            .into_iter()
            .zip(&g.rids)
            .zip(&allocation.layers)
            .map(|((key, rids), layer)| (key, layer.and_then(|l| rids.get(l).copied())))
            .collect();
        // Both rates are payload, as str0m's estimate is: it pads up to
        // the minimum and probes toward the desired rate, each capped by
        // the estimate.
        //
        // The desired rate is the most the receiver could use within its
        // media budget (on the wire), whatever its estimate: its own
        // want, not its share of the provider-wide budget, since probing
        // keeps the estimate true for when room frees up. Never below the
        // initial estimate (within the budget): str0m caps its probes at
        // twice the desired rate and takes a probe's result as the
        // estimate, so a desired rate set from the little a receiver is
        // sent at first (its audio, before video arrives) would make the
        // first probes measure that little and pull the estimate down to
        // it, pausing video that fits.
        let budget = Limits {
            estimate: u64::MAX,
            wire: self.media_budget,
        };
        let desired = allocate(budget, g.audio, &g.videos)
            .used
            .payload
            .max(self.initial_estimate.min(self.media_budget));
        let minimum = padded_minimum(&allocation, g.limits, cap, desired);
        Some(Plan {
            receiver: g.receiver,
            picks,
            minimum,
            desired,
        })
    }

    /// For each call, the floor a new receiver in it would have as of
    /// `now`: every track its connections send that §9.5 lets be forwarded
    /// to a receiver hearing audio, at its least (an audio track's rate, a
    /// video track's lowest layer). What is sent, not what is forwarded:
    /// a call's first participant sends to nobody yet, and its video is
    /// still what its second would be forwarded. On the wire, as the
    /// egress budget it is admitted against.
    fn joiner_floors(&self, now: Instant) -> HashMap<LocalId, u64> {
        let joiner = MediaFlags::default();
        let mut calls: HashMap<LocalId, u64> = HashMap::new();
        for sender in self.peers.values() {
            let sent = sender
                .tracks_in
                .iter()
                .filter(|(_, t)| route::forwards(t.source, sender.flags, joiner))
                .map(|(mid, t)| {
                    if route::kind_of(t.source) == MediaKind::Audio {
                        sender.rate(*mid, now).wire
                    } else {
                        sender
                            .layers(*mid, now)
                            .first()
                            .map_or(0, |(_, rate)| rate.wire)
                    }
                })
                .fold(0, u64::saturating_add);
            let call = calls.entry(sender.call.clone()).or_default();
            *call = call.saturating_add(sent);
        }
        calls
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Audio and a middle camera layer, payload and wire, as the rig's
    /// (`tests/calls_sfu_pause.rs`): 32 + 160 kbit/s of payload, 56 + 184
    /// on the wire.
    const USED: Rate = Rate {
        payload: 192_000,
        wire: 240_000,
    };
    /// The step up: the top camera layer, 480 kbit/s of payload, 528 wire.
    const NEXT: Rate = Rate {
        payload: 512_000,
        wire: 584_000,
    };

    fn allocation(next: Option<Rate>) -> Allocation {
        Allocation {
            layers: vec![Some(1)],
            used: USED,
            next,
        }
    }

    /// A receiver's own limits: room enough for anything here, so that
    /// only its share of the provider-wide budget holds it back.
    fn own() -> Limits {
        Limits {
            estimate: u64::MAX,
            wire: u64::MAX,
        }
    }

    #[test]
    fn a_receiver_not_held_back_is_padded_up_to_its_next_step() {
        let a = allocation(Some(NEXT));
        assert_eq!(padded_minimum(&a, own(), None, u64::MAX), NEXT.payload);
        // Never above what it could use.
        assert_eq!(padded_minimum(&a, own(), None, 400_000), 400_000);
        // With no step up, what it is sent.
        let top = allocation(None);
        assert_eq!(padded_minimum(&top, own(), None, u64::MAX), USED.payload);
    }

    #[test]
    fn a_receiver_held_back_is_padded_only_within_its_wire_room_overhead_counted() {
        // 60 kbit/s of wire room buys 48 of padding payload (240-byte
        // packets, 60 bytes of overhead each), not 60.
        let a = allocation(Some(NEXT));
        let minimum = padded_minimum(&a, own(), Some(300_000), u64::MAX);
        assert_eq!(minimum, USED.payload + 48_000);
        assert_eq!(minimum, USED.payload + padding_within(60_000));
        // Room enough for the whole step: the step binds.
        assert_eq!(
            padded_minimum(&a, own(), Some(10_000_000), u64::MAX),
            NEXT.payload
        );
        // Over its share already (a choice keeps audio whatever it costs):
        // no padding at all.
        assert_eq!(
            padded_minimum(&a, own(), Some(200_000), u64::MAX),
            USED.payload
        );
        // And never above what it could use.
        assert_eq!(padded_minimum(&a, own(), Some(300_000), 200_000), 200_000);
        // Its own limit, where tighter than its share, binds the room
        // too: 40 kbit/s of wire room, 32 of padding payload.
        let tight = Limits {
            estimate: u64::MAX,
            wire: 280_000,
        };
        assert_eq!(
            padded_minimum(&a, tight, Some(300_000), u64::MAX),
            USED.payload + 32_000
        );
    }

    /// Through [`SfuCore::plan`], with a real peer: a receiver forwarded
    /// audio and a camera's middle layer (the rig's rates), held to `cap`
    /// of the provider-wide budget, with its own limit `own_wire` on the
    /// wire. What the estimator is given as its minimum.
    fn planned_minimum(own_wire: u64, cap: Option<u64>) -> u64 {
        use crate::calls::sfu::ANSWER_TIMEOUT;
        use crate::calls::sfu::peer::Peer;

        let now = Instant::now();
        let mut core = SfuCore::new("127.0.0.1:3478".parse().unwrap());
        let receiver = SessionId::new("cps_receiver").unwrap();
        let call = LocalId::new("call_1").unwrap();
        let peer = Peer::new(
            1,
            call,
            MediaFlags::default(),
            core.public,
            ANSWER_TIMEOUT,
            core.initial_estimate,
            now,
        )
        .unwrap();
        core.peers.insert(receiver.clone(), peer);
        let rate = |payload, wire| Rate { payload, wire };
        let g = Gathered {
            receiver,
            audio: rate(32_000, 56_000),
            keys: Vec::new(),
            rids: Vec::new(),
            videos: vec![Video {
                layers: vec![
                    rate(40_000, 64_000),
                    rate(160_000, 184_000),
                    rate(480_000, 528_000),
                ],
                screen: false,
            }],
            current: None,
            limits: Limits {
                estimate: u64::MAX,
                wire: own_wire,
            },
        };
        core.plan(g, cap, now).unwrap().minimum
    }

    #[test]
    fn plan_pads_a_receiver_held_back_only_within_its_wire_room() {
        // Held to 300 kbit/s: audio and the middle layer (240 on the wire,
        // 192 of payload), and 60 of room that buys 48 of padding.
        assert_eq!(planned_minimum(u64::MAX, Some(300_000)), 192_000 + 48_000);
        // Its own limit, tighter than its share, binds the room: 40 of
        // room, 32 of padding.
        assert_eq!(planned_minimum(280_000, Some(300_000)), 192_000 + 32_000);
        // Not held back: padded up to its next step, the top layer.
        assert_eq!(planned_minimum(300_000, None), 512_000);
    }
}
