//! Choosing each receiver's layers (§9.4: "the host chooses which layer
//! to forward to whom"; 0028, **Simulcast**, *Measured bandwidth
//! decides*).
//!
//! For every receiver: the audio it is forwarded (always kept), and for
//! each video section it is forwarded, the layers its sender is sending
//! now with their measured bitrates. The receiver's [`Ladder`] picks a
//! layer per section within the smaller of the media budget and the
//! receiver's TWCC estimate (the initial estimate until str0m gives one),
//! stepping down at once and up with hysteresis; each section switches at
//! the chosen layer's next keyframe,
//! which is asked for (PLI). The estimator is told what the receiver is
//! sent, padded up to the next step, and what it could use, so probing
//! finds out whether the next step fits.

use std::time::Instant;

use ofscp_core::wire::{SessionId, TrackSource};
use str0m::media::{KeyframeRequestKind, MediaKind, Rid};

use super::SfuCore;
use crate::calls::sfu::layers::{Video, available};
use crate::calls::sfu::peer::TrackKey;
use crate::calls::sfu::route;

/// One receiver's choice, to apply.
struct Plan {
    receiver: SessionId,
    /// Each video section's track, and the layer it is to carry (`None`:
    /// paused).
    picks: Vec<(TrackKey, Option<Option<Rid>>)>,
    minimum: u64,
    desired: u64,
}

impl SfuCore {
    /// Choose every receiver's layers as of `now`, and ask for the
    /// keyframes the switches wait for.
    pub(super) fn choose(&mut self, now: Instant) {
        let receivers: Vec<SessionId> = self.peers.keys().cloned().collect();
        let plans: Vec<Plan> = receivers.iter().filter_map(|r| self.plan(r, now)).collect();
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

    /// `receiver`'s choice as of `now`. A video section whose sender sends
    /// nothing on it yet is left as it is: its layer is chosen once media
    /// arrives.
    fn plan(&mut self, receiver: &SessionId, now: Instant) -> Option<Plan> {
        let peer = self.peers.get(receiver)?;
        let mut tracks: Vec<(&TrackKey, TrackSource)> = peer.forwarded().collect();
        // One order for every choice, so a tie always goes the same way.
        tracks.sort_by(|a, b| {
            (a.0.session.as_str(), a.0.mid.to_string())
                .cmp(&(b.0.session.as_str(), b.0.mid.to_string()))
        });
        let mut audio: u64 = 0;
        let mut keys = Vec::new();
        let mut rids: Vec<Vec<Option<Rid>>> = Vec::new();
        let mut videos = Vec::new();
        // The layer each video section carries now, as an index into its
        // layers; `None` once one is not known.
        let mut current: Option<Vec<Option<usize>>> = Some(Vec::new());
        for (key, source) in tracks {
            let Some(sender) = self.peers.get(&key.session).filter(|p| p.conn == key.conn) else {
                continue;
            };
            if !route::forwards(source, sender.flags, peer.flags) {
                continue;
            }
            if route::kind_of(source) == MediaKind::Audio {
                audio = audio.saturating_add(sender.rate(key.mid, now));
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
            match (current.as_mut(), now_on) {
                (Some(c), Some(layer)) => c.push(layer),
                _ => current = None,
            }
            keys.push(key.clone());
            rids.push(layer_rids);
            videos.push(Video {
                layers: layers.iter().map(|(_, rate)| *rate).collect(),
                screen: source == TrackSource::Screen,
            });
        }
        let available = available(peer.estimate(), self.initial_estimate, self.media_budget);
        let peer = self.peers.get_mut(receiver)?;
        let allocation = peer.ladder.choose(now, available, audio, &videos, current);
        let picks = keys
            .into_iter()
            .zip(&rids)
            .zip(&allocation.layers)
            .map(|((key, rids), layer)| (key, layer.and_then(|l| rids.get(l).copied())))
            .collect();
        // Never below the initial estimate: str0m caps its probes at
        // twice the desired rate and takes a probe's result as the
        // estimate, so a desired rate set from the little a receiver is
        // sent at first (its audio, before video arrives) would make the
        // first probes measure that little and pull the estimate down to
        // it, pausing video that fits.
        let desired = allocation
            .wanted
            .max(self.initial_estimate)
            .min(self.media_budget);
        let minimum = allocation
            .next
            .unwrap_or(allocation.used)
            .min(allocation.wanted)
            .min(desired);
        Some(Plan {
            receiver: receiver.clone(),
            picks,
            minimum,
            desired,
        })
    }
}
