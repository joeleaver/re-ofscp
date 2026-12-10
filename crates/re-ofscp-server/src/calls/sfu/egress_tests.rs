use super::*;

fn want(floor: u64, demand: u64) -> Want {
    Want { floor, demand }
}

#[test]
fn the_media_share_is_three_quarters_of_the_budget_in_bits() {
    // The default 24 MiB/s: 201 326 592 bit/s, of which media 150 994 944.
    assert_eq!(media_budget_bps(24 * 1024 * 1024), 150_994_944);
    assert_eq!(media_budget_bps(1_000), 6_000);
    assert_eq!(media_budget_bps(u64::MAX), u64::MAX, "saturates");
}

#[test]
fn nobody_is_held_back_while_every_demand_fits() {
    let wants = [want(100, 1_000), want(100, 2_000)];
    assert_eq!(caps(&wants, 3_000), vec![None, None]);
    assert_eq!(caps(&[], 0), Vec::<Option<u64>>::new());
}

/// Under pressure the upper layers go first: every receiver keeps its
/// floor, and what is left is shared max-min among the extras.
#[test]
fn layers_degrade_first_everyone_keeping_their_floor() {
    // Floors 100 + 200 + 300 = 600 of 1 600; 1 000 left for extras of
    // 100, 1 800 and 2 700: the small one is met, the others get 450.
    let wants = [want(100, 200), want(200, 2_000), want(300, 3_000)];
    let c = caps(&wants, 1_600);
    assert_eq!(c, vec![Some(200), Some(650), Some(750)]);
    let total: u64 = c.iter().flatten().sum();
    assert_eq!(total, 1_600, "the whole budget is used");
    for (cap, w) in c.iter().zip(&wants) {
        assert!(cap.unwrap() >= w.floor, "{cap:?} keeps the floor {w:?}");
    }
}

/// Only once the floors themselves do not fit are they shared, which
/// pauses video for the receivers with the largest floors first.
#[test]
fn floors_are_shared_only_when_they_do_not_fit() {
    let wants = [want(100, 500), want(400, 900), want(800, 1_000)];
    // Floors 1 300 over 900: level 400 → 100, 400, 400.
    assert_eq!(caps(&wants, 900), vec![Some(100), Some(400), Some(400)]);
}

/// A floor above the receiver's own demand (its estimate is under its
/// floor) counts only as the demand: it cannot use more.
#[test]
fn a_floor_never_counts_above_the_demand() {
    let wants = [want(500, 300), want(100, 2_000)];
    // Floors 300 + 100; 600 left for the second one's extra of 1 900.
    assert_eq!(caps(&wants, 1_000), vec![Some(300), Some(700)]);
}

#[test]
fn the_water_level_is_the_largest_that_fits() {
    assert_eq!(level(&[1, 2, 3], 6), u64::MAX, "all fit");
    assert_eq!(level(&[1, 2, 3], 5), 2);
    assert_eq!(level(&[10, 10, 10], 15), 5);
    assert_eq!(level(&[0, 7], 3), 3);
    assert_eq!(level(&[5], 0), 0);
}

#[test]
fn reservations_count_until_the_receiver_is_measured_above_them() {
    let measured: HashMap<&str, u64> = [("a", 300), ("b", 50)].into();
    let reserved: HashMap<&str, u64> = [("b", 100), ("c", 64)].into();
    // a: 300; b: max(50, 100) = 100; c: not measured yet, 64.
    assert_eq!(committed(&measured, &reserved), 464);
    assert_eq!(committed(&measured, &HashMap::new()), 350);
    assert_eq!(committed(&HashMap::new(), &reserved), 164);
}

#[test]
fn a_receiver_is_admitted_only_while_its_floor_fits() {
    assert!(admits(900, 100, 1_000));
    assert!(!admits(901, 100, 1_000));
    assert!(!admits(u64::MAX, 1, u64::MAX - 1), "saturates, never wraps");
}
