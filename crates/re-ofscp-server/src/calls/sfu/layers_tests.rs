use super::*;

fn cam(layers: &[u64]) -> Video {
    Video {
        layers: layers.to_vec(),
        screen: false,
    }
}

fn screen(layers: &[u64]) -> Video {
    Video {
        layers: layers.to_vec(),
        screen: true,
    }
}

const THREE: [u64; 3] = [150_000, 500_000, 1_500_000];

#[test]
fn everything_at_its_top_when_it_fits() {
    let videos = [cam(&THREE), cam(&THREE), screen(&[2_500_000])];
    let a = allocate(MEDIA_BUDGET_BPS, 100_000, &videos);
    assert_eq!(a.layers, vec![Some(2), Some(2), Some(0)]);
    assert_eq!(a.used, 100_000 + 2 * 1_500_000 + 2_500_000);
    assert_eq!(a.next, None, "nothing further to step up to");
    assert_eq!(a.wanted, a.used);
}

/// 0028, *Egress*: 24 audio streams, 15 cameras at their lowest layer and
/// one screen fit a receiver's 6 Mbps.
#[test]
fn the_advertised_worst_case_fits_the_budget() {
    let mut videos: Vec<Video> = (0..15).map(|_| cam(&THREE)).collect();
    videos.push(screen(&[2_500_000]));
    let a = allocate(MEDIA_BUDGET_BPS, 24 * 40_000, &videos);
    assert!(a.layers.iter().all(Option::is_some), "{a:?}");
    assert!(a.used <= MEDIA_BUDGET_BPS);
}

/// Steps are taken in turn: two cameras share the room rather than one
/// taking its top layer while the other stays at its lowest.
#[test]
fn layers_are_raised_in_turn() {
    let videos = [cam(&THREE), cam(&THREE)];
    let a = allocate(2 * 500_000, 0, &videos);
    assert_eq!(a.layers, vec![Some(1), Some(1)]);
    assert_eq!(a.next, Some(1_000_000 + 1_000_000));
}

/// The shared-NAT case: a receiver whose estimate falls far below its
/// budget loses higher layers first, then its cameras, then the screen
/// share, and never its audio.
#[test]
fn a_falling_estimate_steps_down_cleanly() {
    let audio = 120_000;
    let videos = [cam(&THREE), screen(&[300_000, 1_200_000])];
    let at = |available| allocate(available, audio, &videos).layers;
    assert_eq!(at(MEDIA_BUDGET_BPS), vec![Some(2), Some(1)]);
    assert_eq!(at(audio + 1_500_000 + 1_200_000), vec![Some(2), Some(1)]);
    assert_eq!(at(audio + 500_000 + 1_200_000), vec![Some(1), Some(1)]);
    assert_eq!(at(audio + 150_000 + 1_200_000), vec![Some(0), Some(1)]);
    assert_eq!(at(audio + 500_000 + 300_000), vec![Some(1), Some(0)]);
    assert_eq!(at(audio + 150_000 + 300_000), vec![Some(0), Some(0)]);
    // The camera is paused before the screen share.
    assert_eq!(at(audio + 300_000), vec![None, Some(0)]);
    assert_eq!(at(audio + 299_999), vec![Some(0), None]);
    assert_eq!(at(audio + 100_000), vec![None, None]);
    // Audio is never dropped for video, even over the estimate.
    let none = allocate(10_000, audio, &videos);
    assert_eq!(none.layers, vec![None, None]);
    assert_eq!(none.used, audio);
    assert_eq!(none.next, Some(audio + 150_000));
}

#[test]
fn a_track_with_no_layer_is_paused() {
    let a = allocate(MEDIA_BUDGET_BPS, 0, &[cam(&[]), cam(&[200_000])]);
    assert_eq!(a.layers, vec![None, Some(0)]);
    assert_eq!(a.next, None);
}

/// Every choice over a grid of tracks, audio and budgets: it fits, it is
/// maximal (no further step fits), audio is always in it, and a paused
/// track is paused only because its lowest layer did not fit beside the
/// lowest layers of the tracks kept.
#[test]
fn every_choice_fits_is_maximal_and_pauses_only_what_cannot_fit() {
    let shapes: Vec<Vec<u64>> = vec![
        vec![],
        vec![90_000],
        vec![400_000],
        THREE.to_vec(),
        vec![200_000, 700_000],
        vec![2_500_000],
    ];
    let mut checked = 0;
    for audio in [0, 64_000, 900_000] {
        for a in &shapes {
            for b in &shapes {
                for c in &shapes {
                    for screens in 0..8_u8 {
                        let videos: Vec<Video> = [a, b, c]
                            .iter()
                            .enumerate()
                            .map(|(i, l)| Video {
                                layers: (*l).clone(),
                                screen: screens & (1 << i) != 0,
                            })
                            .collect();
                        for available in (0..=7_000_000).step_by(50_000) {
                            check(available, audio, &videos);
                            checked += 1;
                        }
                    }
                }
            }
        }
    }
    assert!(checked > 100_000, "{checked}");
}

fn check(available: u64, audio: u64, videos: &[Video]) {
    let a = allocate(available, audio, videos);
    let ctx = || format!("{available} {audio} {videos:?} -> {a:?}");
    let video: u64 = videos
        .iter()
        .zip(&a.layers)
        .filter_map(|(v, l)| l.map(|l| v.layers[l]))
        .sum();
    assert_eq!(a.used, audio + video, "{}", ctx());
    assert!(audio + video <= available.max(audio), "fits: {}", ctx());
    if video > 0 {
        assert!(audio + video <= available, "{}", ctx());
    }
    assert!(a.next.is_none_or(|n| n > available), "maximal: {}", ctx());
    assert!(a.next.is_none_or(|n| n > a.used), "{}", ctx());
    let lowest_kept: u64 = videos
        .iter()
        .zip(&a.layers)
        .filter(|(_, l)| l.is_some())
        .map(|(v, _)| v.layers[0])
        .sum();
    let room = available.saturating_sub(audio).saturating_sub(lowest_kept);
    for (v, l) in videos.iter().zip(&a.layers) {
        if l.is_none()
            && let Some(lowest) = v.layers.first()
        {
            assert!(*lowest > room, "paused though it fit: {}", ctx());
        }
    }
    // Screens before cameras: a screen whose lowest layer fits beside the
    // audio alone is never paused while a camera is kept.
    let camera_kept = videos
        .iter()
        .zip(&a.layers)
        .any(|(v, l)| !v.screen && l.is_some());
    let screens_lowest: u64 = videos
        .iter()
        .filter(|v| v.screen)
        .filter_map(|v| v.layers.first())
        .sum();
    if camera_kept && audio + screens_lowest <= available {
        for (v, l) in videos.iter().zip(&a.layers) {
            if v.screen && !v.layers.is_empty() {
                assert!(l.is_some(), "a screen paused for a camera: {}", ctx());
            }
        }
    }
    let wanted: u64 = videos.iter().filter_map(|v| v.layers.last()).sum();
    assert_eq!(a.wanted, audio + wanted, "{}", ctx());
}

#[test]
fn a_meter_measures_over_its_window_and_goes_stale() {
    let t0 = Instant::now();
    let ms = |n| t0 + Duration::from_millis(n);
    // Frames of 1000 bytes of media: one packet each, 1060 on the wire.
    let mut m = Meter::new(t0, 1_000);
    // Before its first window ends: over at least MIN_SPAN.
    assert_eq!(m.rate(t0), Some(84_800));
    assert_eq!(m.rate(ms(200)), Some(42_400));
    for i in 1..=50 {
        m.record(ms(i * 20), 1_000);
    }
    // The first window closed at 1 s with 50 frames (the first included,
    // the one at 1000 ms not): 53 kB on the wire in 1 s.
    assert_eq!(m.rate(ms(1_000)), Some(424_000));
    assert_eq!(m.rate(ms(1_000) + STALE), Some(424_000));
    assert_eq!(m.rate(ms(1_001) + STALE), None, "silent: no longer sent");
}

/// A frame costs its media and each of its packets' overhead.
#[test]
fn a_frame_on_the_wire_costs_its_packets_overhead() {
    assert_eq!(wire_bytes(0), PACKET_OVERHEAD_BYTES);
    assert_eq!(wire_bytes(80), 80 + PACKET_OVERHEAD_BYTES);
    assert_eq!(
        wire_bytes(PACKET_PAYLOAD_BYTES),
        PACKET_PAYLOAD_BYTES + PACKET_OVERHEAD_BYTES
    );
    assert_eq!(
        wire_bytes(PACKET_PAYLOAD_BYTES + 1),
        PACKET_PAYLOAD_BYTES + 1 + 2 * PACKET_OVERHEAD_BYTES
    );
}

/// The cost of `layer` of `THREE` beside 100 kbit/s of audio.
fn need(layer: usize) -> u64 {
    100_000 + THREE[layer]
}

/// An estimate hovering at the boundary between two layers does not
/// switch between them: the current layer is kept while it fits, and the
/// next is taken only with the margin, held for a while.
#[test]
fn a_hovering_estimate_does_not_flip_layers() {
    let t0 = Instant::now();
    let videos = [cam(&THREE)];
    let mut ladder = Ladder::default();
    let mut current = Some(vec![Some(0)]);
    // Around the middle layer's need, ±5 %, every half second.
    for i in 0..40_u64 {
        let available = if i % 2 == 0 {
            need(1) * 105 / 100
        } else {
            need(1) * 95 / 100
        };
        let a = ladder.choose(
            t0 + Duration::from_millis(500 * i),
            available,
            100_000,
            &videos,
            current,
        );
        assert_eq!(a.layers, vec![Some(0)], "round {i}");
        current = Some(a.layers);
    }
}

/// Over the margin, the step up waits for the hold.
#[test]
fn steps_up_after_the_hold() {
    let t0 = Instant::now();
    let at = |ms: u64| t0 + Duration::from_millis(ms);
    let videos = [cam(&THREE)];
    let mut ladder = Ladder::default();
    let roomy = need(1) * (100 + STEP_UP_MARGIN_PERCENT) / 100;
    let hold = u64::try_from(STEP_UP_HOLD.as_millis()).unwrap();
    let a = ladder.choose(at(0), roomy, 100_000, &videos, Some(vec![Some(0)]));
    assert_eq!(a.layers, vec![Some(0)], "not before the hold");
    let a = ladder.choose(at(hold - 1), roomy, 100_000, &videos, Some(vec![Some(0)]));
    assert_eq!(a.layers, vec![Some(0)], "not before the hold");
    let a = ladder.choose(at(hold), roomy, 100_000, &videos, Some(vec![Some(0)]));
    assert_eq!(a.layers, vec![Some(1)], "after it");
    // A dip below the margin restarts the hold.
    let mut ladder = Ladder::default();
    ladder.choose(at(0), roomy, 100_000, &videos, Some(vec![Some(0)]));
    ladder.choose(
        at(hold / 2),
        roomy - 1,
        100_000,
        &videos,
        Some(vec![Some(0)]),
    );
    let a = ladder.choose(at(hold), roomy, 100_000, &videos, Some(vec![Some(0)]));
    assert_eq!(a.layers, vec![Some(0)], "the hold started again");
}

/// The layers a [`Ladder`] chooses every half second (as the core
/// chooses) for a receiver of one `THREE` camera beside 100 kbit/s of
/// audio, starting on `layer`, whose estimate takes each of `estimates`
/// in turn.
fn ride(estimates: &[u64], layer: usize) -> Vec<Option<usize>> {
    let t0 = Instant::now();
    let videos = [cam(&THREE)];
    let mut ladder = Ladder::default();
    let mut current = Some(layer);
    let mut chosen = Vec::new();
    for (i, available) in (0_u64..).zip(estimates) {
        let at = t0 + Duration::from_millis(500 * i);
        let a = ladder.choose(at, *available, 100_000, &videos, Some(vec![current]));
        current = a.layers[0];
        chosen.push(current);
    }
    chosen
}

/// A single low sample of the estimate, however low, does not step the
/// receiver down; a shortfall beyond the margin at two choices in a row
/// does, at the second, within a second of the drop: to what fits,
/// pausing video and keeping the audio when nothing does.
#[test]
fn a_far_shortfall_steps_down_at_its_second_choice() {
    let top = need(2);
    let far = need(1);
    // A dip, alone: the layer is kept.
    assert_eq!(ride(&[top, far, top, top], 2), [Some(2); 4]);
    assert_eq!(ride(&[top, 100_000, top], 2), [Some(2); 3]);
    // Two apart are two dips, not a shortfall held.
    assert_eq!(ride(&[top, far, top, far, top], 2), [Some(2); 5]);
    // A sustained drop: down at the second choice that sees it.
    assert_eq!(
        ride(&[top, far, far, far], 2),
        [Some(2), Some(2), Some(1), Some(1)]
    );
    assert_eq!(
        ride(&[top, 100_000, 100_000], 2),
        [Some(2), Some(2), None],
        "paused, the audio kept"
    );
}

/// After a step up, what the receiver is sent sits close to its
/// estimate, and one delay-based decrease (str0m: 0.85 times the rate
/// acknowledged) puts the estimate just under it. The layer rides that
/// out while the estimate climbs back, and steps down only when the
/// slight shortfall lasts [`STEP_DOWN_SLIGHT_HOLD`].
#[test]
fn a_slight_shortfall_steps_down_only_when_it_lasts() {
    let top = need(2);
    let decreased = top * 85 / 100;
    assert!(top * 100 <= decreased * (100 + STEP_DOWN_MARGIN_PERCENT));
    // Down, then climbing back within the hold: kept.
    let mut estimates = vec![top, decreased, decreased * 104 / 100, decreased * 108 / 100];
    estimates.extend([top; 3]);
    assert_eq!(ride(&estimates, 2), vec![Some(2); 7]);
    // Down and staying there: stepped down once the hold has passed.
    let hold = usize::try_from(STEP_DOWN_SLIGHT_HOLD.as_millis() / 500).unwrap();
    let mut estimates = vec![top];
    estimates.extend(vec![decreased; hold + 2]);
    let chosen = ride(&estimates, 2);
    assert_eq!(chosen[..=hold], vec![Some(2); hold + 1], "{chosen:?}");
    assert_eq!(chosen[hold + 1..], [Some(1), Some(1)], "{chosen:?}");
    // Slightly short, then far short: down at the second far choice.
    let far = need(1);
    assert_eq!(
        ride(&[top, decreased, far, far], 2),
        [Some(2), Some(2), Some(2), Some(1)]
    );
}

/// A track new to the receiver, or a layer gone, is chosen for afresh,
/// as everything fits now.
#[test]
fn an_unknown_choice_is_made_afresh() {
    let t0 = Instant::now();
    let videos = [cam(&THREE), cam(&THREE)];
    let mut ladder = Ladder::default();
    let a = ladder.choose(t0, MEDIA_BUDGET_BPS, 0, &videos, None);
    assert_eq!(a.layers, vec![Some(2), Some(2)]);
    // One known, one not: the lengths differ.
    let a = ladder.choose(t0, MEDIA_BUDGET_BPS, 0, &videos, Some(vec![Some(0)]));
    assert_eq!(a.layers, vec![Some(2), Some(2)]);
}

/// Before its first estimate, a receiver's layers are chosen within the
/// initial estimate, not its whole budget.
#[test]
fn the_initial_estimate_holds_until_the_first() {
    assert_eq!(available(None, 1_000_000, MEDIA_BUDGET_BPS), 1_000_000);
    assert_eq!(
        available(Some(3_000_000), 1_000_000, MEDIA_BUDGET_BPS),
        3_000_000
    );
    assert_eq!(
        available(Some(9_000_000), 1_000_000, MEDIA_BUDGET_BPS),
        MEDIA_BUDGET_BPS
    );
    assert_eq!(available(None, 1_000_000, 300_000), 300_000);
}
