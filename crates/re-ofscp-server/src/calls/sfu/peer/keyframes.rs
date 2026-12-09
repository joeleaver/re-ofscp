//! When the host asks a sender for a keyframe of one of its layers (0028,
//! **Simulcast**, *Keyframes*). Pure: [`Peer`](super::Peer) sends what
//! this lets through.
//!
//! A request the host makes on its own (a gap in what the sender sent)
//! waits [`KEYFRAME_INTERVAL`] after the last. A request a receiver needs
//! (its own, passed on within its own limit, or a switch to the layer) is
//! *forced*: it does not wait that long, but one keyframe serves every
//! receiver waiting for it, so forced requests for one layer are at most
//! one per [`FORCED_KEYFRAME_GAP`]. Within the gap, a request is dropped
//! while the last is unanswered (the keyframe it brings serves this one
//! too), and put off to the gap's end once a keyframe answered it (a
//! receiver that started waiting after that keyframe needs another).
//! However many receivers switch to a layer at once, or ask, the sender
//! gets at most five forced requests a second for it. A receiver's request
//! goes out within the gap, unless it was dropped and the keyframe it
//! shares never arrives: then a pending switch asks again after
//! [`KEYFRAME_INTERVAL`], and a receiver's own request may be resent once
//! its own limit allows.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use str0m::media::{KeyframeRequestKind, Rid};

/// The fewest time between two keyframe requests for one received layer,
/// and between two a receiver may have passed on for one forwarded
/// section.
pub(super) const KEYFRAME_INTERVAL: Duration = Duration::from_secs(1);

/// The fewest time between two forced keyframe requests for one received
/// layer.
pub(super) const FORCED_KEYFRAME_GAP: Duration = Duration::from_millis(200);

/// The keyframe requests made of one received section, by layer.
#[derive(Debug, Default)]
pub(super) struct Asks {
    layers: HashMap<Option<Rid>, Ask>,
}

/// The last keyframe request made of one layer.
#[derive(Debug, Clone, Copy)]
struct Ask {
    /// When it was sent.
    at: Instant,
    /// Whether a keyframe of the layer arrived since.
    answered: bool,
    /// A forced request put off to the gap's end.
    deferred: Option<KeyframeRequestKind>,
}

impl Asks {
    /// Whether to send a request of `kind` for layer `rid` now (`force`:
    /// a receiver needs it). If so it is recorded as sent; if not, it is
    /// dropped, or put off ([`Self::due`]).
    pub(super) fn ask(
        &mut self,
        rid: Option<Rid>,
        kind: KeyframeRequestKind,
        now: Instant,
        force: bool,
    ) -> bool {
        if let Some(last) = self.layers.get_mut(&rid) {
            let since = now.saturating_duration_since(last.at);
            if !force && since < KEYFRAME_INTERVAL {
                return false;
            }
            if force && since < FORCED_KEYFRAME_GAP {
                if last.answered {
                    last.deferred = Some(last.deferred.map_or(kind, |k| stronger(k, kind)));
                }
                return false;
            }
        }
        self.sent(rid, now);
        true
    }

    /// A keyframe of layer `rid` arrived.
    pub(super) fn answered(&mut self, rid: Option<Rid>) {
        if let Some(last) = self.layers.get_mut(&rid) {
            last.answered = true;
        }
    }

    /// The requests put off that are due by `now`, recorded as sent.
    pub(super) fn due(&mut self, now: Instant) -> Vec<(Option<Rid>, KeyframeRequestKind)> {
        let due: Vec<(Option<Rid>, KeyframeRequestKind)> = self
            .layers
            .iter()
            .filter(|(_, a)| now.saturating_duration_since(a.at) >= FORCED_KEYFRAME_GAP)
            .filter_map(|(rid, a)| a.deferred.map(|k| (*rid, k)))
            .collect();
        for (rid, _) in &due {
            self.sent(*rid, now);
        }
        due
    }

    /// When the first request put off is due.
    pub(super) fn deadline(&self) -> Option<Instant> {
        self.layers
            .values()
            .filter(|a| a.deferred.is_some())
            .map(|a| a.at + FORCED_KEYFRAME_GAP)
            .min()
    }

    fn sent(&mut self, rid: Option<Rid>, now: Instant) {
        self.layers.insert(
            rid,
            Ask {
                at: now,
                answered: false,
                deferred: None,
            },
        );
    }
}

/// The one of two requests that asks more: a FIR (the decoder is to
/// restart) over a PLI.
fn stronger(a: KeyframeRequestKind, b: KeyframeRequestKind) -> KeyframeRequestKind {
    if a == KeyframeRequestKind::Fir { a } else { b }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLI: KeyframeRequestKind = KeyframeRequestKind::Pli;
    const FIR: KeyframeRequestKind = KeyframeRequestKind::Fir;

    fn ms(t0: Instant, ms: u64) -> Instant {
        t0 + Duration::from_millis(ms)
    }

    /// Many receivers asking for one layer while its keyframe is awaited
    /// cost the sender one request; another layer is asked apart.
    #[test]
    fn forced_requests_wait_for_the_keyframe_asked_for() {
        let t0 = Instant::now();
        let h = Some(Rid::from("h"));
        let mut asks = Asks::default();
        assert!(asks.ask(h, PLI, t0, true));
        for i in 1..20 {
            assert!(!asks.ask(h, PLI, ms(t0, i * 10), true), "request {i}");
        }
        assert!(asks.ask(Some(Rid::from("m")), PLI, ms(t0, 10), true));
        assert_eq!(asks.deadline(), None, "nothing put off");
        assert!(asks.due(ms(t0, 500)).is_empty());
        // Unanswered after the gap: asked again.
        assert!(asks.ask(h, PLI, ms(t0, 200), true));
    }

    /// A receiver that starts waiting after the keyframe came gets its
    /// request out at the gap's end, not later; the requests put off are
    /// one, the strongest kind.
    #[test]
    fn a_request_after_the_answer_is_put_off_to_the_gap() {
        let t0 = Instant::now();
        let mut asks = Asks::default();
        assert!(asks.ask(None, PLI, t0, true));
        asks.answered(None);
        assert!(!asks.ask(None, PLI, ms(t0, 50), true));
        assert!(!asks.ask(None, FIR, ms(t0, 60), true));
        assert!(!asks.ask(None, PLI, ms(t0, 70), true));
        assert_eq!(asks.deadline(), Some(ms(t0, 200)));
        assert!(asks.due(ms(t0, 199)).is_empty());
        assert_eq!(asks.due(ms(t0, 200)), [(None, FIR)]);
        assert_eq!(asks.deadline(), None);
        assert!(asks.due(ms(t0, 400)).is_empty(), "sent once");
        assert!(!asks.ask(None, PLI, ms(t0, 300), true), "the gap restarted");
    }

    /// The host's own requests wait a second after any request.
    #[test]
    fn unforced_requests_wait_the_interval() {
        let t0 = Instant::now();
        let mut asks = Asks::default();
        assert!(asks.ask(None, FIR, t0, false));
        asks.answered(None);
        assert!(!asks.ask(None, FIR, ms(t0, 999), false));
        assert_eq!(asks.deadline(), None, "not put off");
        assert!(asks.ask(None, FIR, ms(t0, 1_000), false));
        assert!(asks.ask(None, PLI, ms(t0, 1_250), true));
        assert!(!asks.ask(None, FIR, ms(t0, 2_000), false));
    }
}
