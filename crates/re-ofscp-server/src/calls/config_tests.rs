use ofscp_core::wire::CallsCapabilities;

use super::*;

const TOKEN: &str = "cf-api-token-not-for-printing";
const SECRET: &str = "coturn-shared-secret-xyz";

fn load(pairs: &[(&str, &str)]) -> Result<CallsConfig, ConfigError> {
    let pairs: Vec<(String, String)> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    CallsConfig::from_lookup(&move |k: &str| {
        pairs.iter().find(|(pk, _)| pk == k).map(|(_, v)| v.clone())
    })
}

fn invalid_name(r: Result<CallsConfig, ConfigError>) -> &'static str {
    match r {
        Err(ConfigError::Invalid { name, .. }) => name,
        other => panic!("expected an invalid value, got {other:?}"),
    }
}

const CF: [(&str, &str); 2] = [
    ("CALLS_TURN_CLOUDFLARE_KEY_ID", "0123abcd"),
    ("CALLS_TURN_CLOUDFLARE_API_TOKEN", TOKEN),
];
const COTURN: [(&str, &str); 2] = [
    ("CALLS_TURN_COTURN_SECRET", SECRET),
    (
        "CALLS_TURN_COTURN_URLS",
        "turn:turn.example.com:3478?transport=udp, turns:turn.example.com:443",
    ),
];

/// `pairs` with calls switched on.
fn on<'a>(pairs: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    let mut v = pairs.to_vec();
    v.push(("CALLS_ENABLED", "true"));
    v
}

#[test]
fn nothing_set_means_no_provider_and_the_defaults() {
    let c = load(&[]).unwrap();
    assert!(!c.enabled);
    assert_eq!(c.ice, None);
    assert_eq!(c.turn_ttl_secs, 14_400);
    assert!(!c.sfu.enabled);
    assert_eq!(c.sfu.public_addr, None);
    assert_eq!(c.sfu.guest_port, 24_000);
    assert_eq!(c.sfu.max_participants, 25);
    assert_eq!(c.sfu.max_video_tracks, 16);
    assert_eq!(c.sfu.egress_bytes_per_sec, 25_165_824);
    assert_eq!(c.sfu.monthly_bytes, 64_424_509_440);
    assert_eq!(c.capabilities(), None);
}

#[test]
fn cloudflare_is_read() {
    let c = load(&CF).unwrap();
    assert_eq!(
        c.ice,
        Some(IceConfig::Cloudflare {
            key_id: "0123abcd".into(),
            api_token: Redacted(TOKEN.into()),
        })
    );
}

#[test]
fn coturn_is_read_and_its_urls_split() {
    let Some(IceConfig::Coturn { secret, urls }) = load(&COTURN).unwrap().ice else {
        panic!("coturn expected");
    };
    assert_eq!(secret.0, SECRET);
    let urls: Vec<&str> = urls.iter().map(TurnUrl::as_str).collect();
    assert_eq!(
        urls,
        [
            "turn:turn.example.com:3478?transport=udp",
            "turns:turn.example.com:443"
        ]
    );
}

#[test]
fn cloudflare_wins_over_coturn_but_coturn_is_still_checked() {
    let both: Vec<_> = CF.iter().chain(COTURN.iter()).copied().collect();
    assert!(matches!(
        load(&both).unwrap().ice,
        Some(IceConfig::Cloudflare { .. })
    ));
    let mut broken = CF.to_vec();
    broken.push(("CALLS_TURN_COTURN_SECRET", SECRET));
    broken.push(("CALLS_TURN_COTURN_URLS", "stun:x"));
    assert_eq!(invalid_name(load(&broken)), "CALLS_TURN_COTURN_URLS");
}

#[test]
fn half_a_pair_names_the_missing_half() {
    for (set, missing) in [
        (
            "CALLS_TURN_CLOUDFLARE_KEY_ID",
            "CALLS_TURN_CLOUDFLARE_API_TOKEN",
        ),
        (
            "CALLS_TURN_CLOUDFLARE_API_TOKEN",
            "CALLS_TURN_CLOUDFLARE_KEY_ID",
        ),
        ("CALLS_TURN_COTURN_SECRET", "CALLS_TURN_COTURN_URLS"),
        ("CALLS_TURN_COTURN_URLS", "CALLS_TURN_COTURN_SECRET"),
        ("CALLS_SFU_PUBLIC_IP", "CALLS_SFU_PUBLIC_PORT"),
        ("CALLS_SFU_PUBLIC_PORT", "CALLS_SFU_PUBLIC_IP"),
    ] {
        let value = match set {
            "CALLS_TURN_COTURN_URLS" => "turn:t.example",
            "CALLS_TURN_COTURN_SECRET" => SECRET,
            "CALLS_SFU_PUBLIC_IP" => "192.0.2.1",
            "CALLS_SFU_PUBLIC_PORT" => "24000",
            _ => "abc",
        };
        match load(&[(set, value)]) {
            Err(ConfigError::Missing(name)) => assert_eq!(name, missing, "{set}"),
            other => panic!("{set}: {other:?}"),
        }
    }
}

#[test]
fn provider_values_are_validated() {
    for (pairs, name) in [
        (
            vec![CF[0], ("CALLS_TURN_CLOUDFLARE_API_TOKEN", "has space")],
            "CALLS_TURN_CLOUDFLARE_API_TOKEN",
        ),
        (
            vec![("CALLS_TURN_CLOUDFLARE_KEY_ID", "../x"), CF[1]],
            "CALLS_TURN_CLOUDFLARE_KEY_ID",
        ),
        (
            vec![("CALLS_TURN_CLOUDFLARE_KEY_ID", "  "), CF[1]],
            "CALLS_TURN_CLOUDFLARE_KEY_ID",
        ),
        (
            vec![("CALLS_TURN_COTURN_SECRET", "short"), COTURN[1]],
            "CALLS_TURN_COTURN_SECRET",
        ),
        (
            vec![COTURN[0], ("CALLS_TURN_COTURN_URLS", "turn:a.example,")],
            "CALLS_TURN_COTURN_URLS",
        ),
    ] {
        assert_eq!(invalid_name(load(&pairs)), name, "{pairs:?}");
    }
}

#[test]
fn the_ttl_is_bounded() {
    assert_eq!(
        load(&[("CALLS_TURN_TTL", "600")]).unwrap().turn_ttl_secs,
        600
    );
    assert_eq!(
        load(&[("CALLS_TURN_TTL", " 86400 ")])
            .unwrap()
            .turn_ttl_secs,
        86_400
    );
    for bad in ["599", "86401", "0", "-1", "4h", ""] {
        assert_eq!(
            invalid_name(load(&[("CALLS_TURN_TTL", bad)])),
            "CALLS_TURN_TTL",
            "{bad:?}"
        );
    }
}

#[test]
fn the_sfu_address_takes_ipv4_and_ipv6() {
    let c = load(&[
        ("CALLS_SFU_PUBLIC_IP", "54.39.17.150"),
        ("CALLS_SFU_PUBLIC_PORT", "24000"),
    ])
    .unwrap();
    assert_eq!(
        c.sfu.public_addr,
        Some("54.39.17.150:24000".parse().unwrap())
    );
    let c = load(&[
        ("CALLS_SFU_PUBLIC_IP", "2001:db8::7"),
        ("CALLS_SFU_PUBLIC_PORT", "24000"),
    ])
    .unwrap();
    assert_eq!(
        c.sfu.public_addr,
        Some("[2001:db8::7]:24000".parse().unwrap())
    );
    for (ip, port, name) in [
        ("sfu.example.com", "24000", "CALLS_SFU_PUBLIC_IP"),
        ("192.0.2.1", "0", "CALLS_SFU_PUBLIC_PORT"),
        ("192.0.2.1", "65536", "CALLS_SFU_PUBLIC_PORT"),
    ] {
        let r = load(&[("CALLS_SFU_PUBLIC_IP", ip), ("CALLS_SFU_PUBLIC_PORT", port)]);
        assert_eq!(invalid_name(r), name);
    }
}

#[test]
fn the_sfu_guest_port_is_read_and_bounded() {
    let c = load(&[("CALLS_SFU_GUEST_PORT", "24100")]).unwrap();
    assert_eq!(c.sfu.guest_port, 24_100);
    for bad in ["0", "65536", "udp"] {
        let r = load(&[("CALLS_SFU_GUEST_PORT", bad)]);
        assert_eq!(invalid_name(r), "CALLS_SFU_GUEST_PORT");
    }
}

#[test]
fn sfu_caps_and_budgets_are_read_and_bounded() {
    let c = load(&[
        ("CALLS_SFU_MAX_PARTICIPANTS", "50"),
        ("CALLS_SFU_MAX_VIDEO_TRACKS", "25"),
        ("CALLS_SFU_EGRESS_BPS", "1000000"),
        ("CALLS_SFU_MONTHLY_BYTES", "1099511627776"),
    ])
    .unwrap();
    assert_eq!(c.sfu.max_participants, 50);
    assert_eq!(c.sfu.max_video_tracks, 25);
    assert_eq!(c.sfu.egress_bytes_per_sec, 1_000_000);
    assert_eq!(c.sfu.monthly_bytes, 1_099_511_627_776);
    for (name, bad) in [
        ("CALLS_SFU_MAX_PARTICIPANTS", "1"),
        ("CALLS_SFU_MAX_PARTICIPANTS", "1001"),
        ("CALLS_SFU_MAX_VIDEO_TRACKS", "0"),
        ("CALLS_SFU_MAX_VIDEO_TRACKS", "1001"),
        ("CALLS_SFU_EGRESS_BPS", "0"),
        ("CALLS_SFU_EGRESS_BPS", "24MiB"),
        ("CALLS_SFU_MONTHLY_BYTES", "0"),
        ("CALLS_SFU_MONTHLY_BYTES", "-5"),
        ("CALLS_SFU_MONTHLY_BYTES", ""),
    ] {
        assert_eq!(invalid_name(load(&[(name, bad)])), name, "{bad:?}");
    }
}

#[test]
fn the_switch_is_a_boolean_that_defaults_off() {
    assert!(load(&[("CALLS_ENABLED", "true")]).unwrap().enabled);
    assert!(!load(&[("CALLS_ENABLED", "false")]).unwrap().enabled);
    for bad in ["yes", "1", "TRUE", "on", " "] {
        assert_eq!(
            invalid_name(load(&[("CALLS_ENABLED", bad)])),
            "CALLS_ENABLED",
            "{bad:?}"
        );
    }
}

/// An ICE provider alone hosts nothing until the operator switches calls
/// on (0028, *Capability gate*): §9.1 makes a call host host direct calls
/// too, whose pushes are not built yet. Production has the Cloudflare
/// secrets set, so this is what keeps a deploy from advertising calls
/// early.
#[test]
fn capabilities_need_the_switch() {
    assert_eq!(load(&CF).unwrap().capabilities(), None);
    assert_eq!(load(&COTURN).unwrap().capabilities(), None);
    let off: Vec<_> = CF
        .iter()
        .copied()
        .chain([("CALLS_ENABLED", "false")])
        .collect();
    assert_eq!(load(&off).unwrap().capabilities(), None);
    assert_eq!(
        load(&[("CALLS_ENABLED", "true")]).unwrap().capabilities(),
        None,
        "the switch without an ICE provider hosts nothing either"
    );
    assert!(load(&on(&CF)).unwrap().capabilities().is_some());
    assert!(load(&on(&COTURN)).unwrap().capabilities().is_some());
}

#[test]
fn debug_never_prints_a_secret() {
    for pairs in [&CF[..], &COTURN[..]] {
        let printed = format!("{:?}", load(pairs).unwrap());
        assert!(!printed.contains(TOKEN), "{printed}");
        assert!(!printed.contains(SECRET), "{printed}");
        assert!(printed.contains("<redacted>"), "{printed}");
    }
}

#[test]
fn capabilities_follow_the_configured_infrastructure() {
    let sfu = [
        ("CALLS_ENABLED", "true"),
        ("CALLS_SFU_PUBLIC_IP", "54.39.17.150"),
        ("CALLS_SFU_PUBLIC_PORT", "24000"),
    ];
    let mesh_only = load(&on(&CF)).unwrap().capabilities();
    assert_eq!(
        mesh_only,
        Some(CallsCapabilities {
            mesh: Some(MESH_CAPS),
            sfu: None,
            direct_calls: Some(true),
            ring_seconds: Some(RING_SECONDS),
        })
    );
    let both: Vec<_> = COTURN.iter().chain(sfu.iter()).copied().collect();
    assert!(load(&both).unwrap().enabled, "`sfu` carries the switch");
    // A configured SFU is read, but never advertised until the operator
    // switches it on (0028, *Delivery*): the capabilities are mesh's alone.
    let both = load(&both).unwrap();
    assert!(both.sfu.public_addr.is_some(), "the SFU is configured");
    assert!(!both.sfu.enabled, "the SFU switch defaults off");
    assert_eq!(both.capabilities(), mesh_only);
    assert!(!both.hosts_sfu());
    // Nor does an SFU without an ICE provider advertise anything.
    assert_eq!(load(&sfu).unwrap().capabilities(), None);
}

const SFU_ON: [(&str, &str); 4] = [
    ("CALLS_ENABLED", "true"),
    ("CALLS_SFU_ENABLED", "true"),
    ("CALLS_SFU_PUBLIC_IP", "54.39.17.150"),
    ("CALLS_SFU_PUBLIC_PORT", "24000"),
];

/// `CALLS_SFU_ENABLED=true` with calls hosted and the public address
/// configured advertises `sfu`, with its caps and `simulcast` (0028,
/// *Delivery*, stage 4b); every condition is needed.
#[test]
fn the_sfu_switch_advertises_sfu_beside_mesh() {
    let on: Vec<_> = COTURN.iter().chain(SFU_ON.iter()).copied().collect();
    let config = load(&on).unwrap();
    assert!(config.sfu.enabled);
    assert!(config.hosts_sfu());
    assert_eq!(
        config.capabilities(),
        Some(CallsCapabilities {
            mesh: Some(MESH_CAPS),
            sfu: Some(config.sfu.caps()),
            direct_calls: Some(true),
            ring_seconds: Some(RING_SECONDS),
        })
    );
    // Calls switched off: nothing, the SFU switch notwithstanding.
    let calls_off: Vec<_> = on
        .iter()
        .copied()
        .filter(|(k, _)| *k != "CALLS_ENABLED")
        .collect();
    let off = load(&calls_off).unwrap();
    assert_eq!(off.capabilities(), None);
    assert!(!off.hosts_sfu());
    // No ICE provider: no calls at all.
    let no_ice = load(&SFU_ON).unwrap();
    assert_eq!(no_ice.capabilities(), None);
    assert!(!no_ice.hosts_sfu());
    // Explicitly off is off.
    let explicit: Vec<_> = on
        .iter()
        .map(|(k, v)| {
            (
                *k,
                if *k == "CALLS_SFU_ENABLED" {
                    "false"
                } else {
                    *v
                },
            )
        })
        .collect();
    assert_eq!(
        load(&explicit).unwrap().capabilities().and_then(|c| c.sfu),
        None
    );
}

/// The switch without the public address is refused at startup: the
/// unit could be advertised and reached by nobody.
#[test]
fn the_sfu_switch_needs_the_public_address() {
    let no_addr: Vec<_> = COTURN
        .iter()
        .copied()
        .chain([("CALLS_ENABLED", "true"), ("CALLS_SFU_ENABLED", "true")])
        .collect();
    assert!(
        matches!(
            load(&no_addr),
            Err(ConfigError::Missing("CALLS_SFU_PUBLIC_IP"))
        ),
        "{:?}",
        load(&no_addr)
    );
    assert_eq!(
        invalid_name(load(&[("CALLS_SFU_ENABLED", "yes")])),
        "CALLS_SFU_ENABLED"
    );
}

/// In production the media socket binds loopback at the guest port,
/// where jkbase's `[l4.sfu]` forwards (0028, *Infrastructure*).
#[test]
fn the_unit_binds_loopback_at_the_guest_port() {
    let c = load(&[]).unwrap();
    assert_eq!(c.sfu.bind_addr(), "127.0.0.1:24000".parse().unwrap());
    let c = load(&[("CALLS_SFU_GUEST_PORT", "24123")]).unwrap();
    assert_eq!(c.sfu.bind_addr(), "127.0.0.1:24123".parse().unwrap());
}

/// `sfu` is advertised with the forwarding unit's caps and `simulcast`
/// (§9.1: "`true` when the forwarding unit accepts simulcast"), which
/// lives inside `sfu`, so it is never advertised without it.
#[test]
fn sfu_caps_carry_simulcast() {
    let pairs: Vec<_> = COTURN
        .iter()
        .copied()
        .chain([
            ("CALLS_ENABLED", "true"),
            ("CALLS_SFU_PUBLIC_IP", "54.39.17.150"),
            ("CALLS_SFU_PUBLIC_PORT", "24000"),
            ("CALLS_SFU_MAX_PARTICIPANTS", "20"),
            ("CALLS_SFU_MAX_VIDEO_TRACKS", "12"),
        ])
        .collect();
    let config = load(&pairs).unwrap();
    let caps = config.sfu.caps();
    assert_eq!(
        caps,
        ofscp_core::wire::SfuCaps {
            max_participants: 20,
            max_video_tracks: 12,
            simulcast: Some(true),
        }
    );
    let wire = serde_json::to_value(caps).unwrap();
    assert_eq!(wire["simulcast"], true);
    // Not switched on: no `sfu`, so no `simulcast` either.
    assert_eq!(config.capabilities().and_then(|c| c.sfu), None);
    // Switched on, `sfu` carries it.
    let on: Vec<_> = pairs
        .iter()
        .copied()
        .chain([("CALLS_SFU_ENABLED", "true")])
        .collect();
    let sfu = load(&on).unwrap().capabilities().and_then(|c| c.sfu);
    assert_eq!(sfu.and_then(|s| s.simulcast), Some(true));
}
