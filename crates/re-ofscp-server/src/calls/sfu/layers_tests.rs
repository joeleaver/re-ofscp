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
    let mut m = Meter::new(t0, 1_000);
    // Before its first window ends: over at least MIN_SPAN.
    assert_eq!(m.rate(t0), Some(80_000));
    assert_eq!(m.rate(ms(200)), Some(40_000));
    for i in 1..=50 {
        m.record(ms(i * 20), 1_000);
    }
    // The first window closed at 1 s with 50 records of 1000 bytes (the
    // first included, the one at 1000 ms not): 50 kB in 1 s.
    assert_eq!(m.rate(ms(1_000)), Some(400_000));
    assert_eq!(m.rate(ms(1_000) + STALE), Some(400_000));
    assert_eq!(m.rate(ms(1_001) + STALE), None, "silent: no longer sent");
}
