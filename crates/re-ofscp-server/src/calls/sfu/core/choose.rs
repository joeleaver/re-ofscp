//! Choosing each receiver's layers (§9.4: "the host chooses which layer
//! to forward to whom"; 0028, **Simulcast**, *Measured bandwidth
//! decides*).
//!
//! For every receiver: the audio it is forwarded (always kept), and for
//! each video section it is forwarded, the layers its sender is sending
//! now with their measured bitrates. [`allocate`] picks a layer per
//! section within the smaller of the media budget and the receiver's TWCC
//! estimate; each section switches at the chosen layer's next keyframe,
//! which is asked for (PLI). The estimator is told what the receiver is
//! sent, padded up to the next step, and what it could use, so probing
//! finds out whether the next step fits.

use std::time::Instant;

use ofscp_core::wire::{SessionId, TrackSource};
use str0m::media::{KeyframeRequestKind, MediaKind, Rid};

use super::SfuCore;
use crate::calls::sfu::layers::{Video, allocate};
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
        let plans: Vec<Plan> = self
            .peers
            .keys()
            .filter_map(|r| self.plan(r, now))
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

    /// `receiver`'s choice as of `now`. A video section whose sender sends
    /// nothing on it yet is left as it is: its layer is chosen once media
    /// arrives.
    fn plan(&self, receiver: &SessionId, now: Instant) -> Option<Plan> {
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
            keys.push(key.clone());
            rids.push(layers.iter().map(|(rid, _)| *rid).collect());
            videos.push(Video {
                layers: layers.iter().map(|(_, rate)| *rate).collect(),
                screen: source == TrackSource::Screen,
            });
        }
        let available = peer
            .estimate()
            .filter(|_| self.follow_estimate)
            .map_or(self.media_budget, |e| e.min(self.media_budget));
        let allocation = allocate(available, audio, &videos);
        let picks = keys
            .into_iter()
            .zip(&rids)
            .zip(&allocation.layers)
            .map(|((key, rids), layer)| (key, layer.and_then(|l| rids.get(l).copied())))
            .collect();
        let desired = allocation.wanted.min(self.media_budget);
        let minimum = allocation.next.unwrap_or(allocation.used).min(desired);
        Some(Plan {
            receiver: receiver.clone(),
            picks,
            minimum,
            desired,
        })
    }
}
