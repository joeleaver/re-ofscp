//! Tests of [`super::Config::from_lookup`].

use super::*;

/// A test seed (bytes 0..32), base64.
const SEED: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

/// `pairs`, plus a valid `PROVIDER_SIGNING_KEY` and `DB_QUERY_BUDGET_MS`
/// unless `pairs` sets them.
fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let pairs: Vec<(String, String)> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |k| match pairs.iter().find(|(pk, _)| pk == k) {
        Some((_, v)) => Some(v.clone()),
        None if k == "PROVIDER_SIGNING_KEY" => Some(SEED.to_owned()),
        None if k == db_budget::NAME => Some("30000".to_owned()),
        None => None,
    }
}

#[test]
fn provider_signing_key_is_required_and_validated() {
    let only_domain = |k: &str| match k {
        "DOMAIN" => Some("a.example".to_owned()),
        db_budget::NAME => Some("30000".to_owned()),
        _ => None,
    };
    assert!(matches!(
        Config::from_lookup(only_domain),
        Err(ConfigError::Missing("PROVIDER_SIGNING_KEY"))
    ));
    for bad in ["", "c2hvcnQ=", "not base64!"] {
        let r = Config::from_lookup(env(&[
            ("DOMAIN", "a.example"),
            ("PROVIDER_SIGNING_KEY", bad),
        ]));
        assert!(matches!(
            r,
            Err(ConfigError::Invalid {
                name: "PROVIDER_SIGNING_KEY",
                ..
            })
        ));
    }
    let c = Config::from_lookup(env(&[("DOMAIN", "a.example")])).unwrap();
    let expected = ProviderKey::from_seed(&std::array::from_fn(|i| i as u8));
    assert_eq!(c.provider_key.key_id(), expected.key_id());
    // Debug output names the key id, never the seed.
    assert!(!format!("{c:?}").contains(SEED));
}

#[test]
fn contact_defaults_to_the_domain_host_and_is_validated() {
    let contact = |domain: &str, v: Option<&str>| {
        let mut pairs = vec![("DOMAIN", domain)];
        if let Some(v) = v {
            pairs.push(("PROVIDER_CONTACT", v));
        }
        Config::from_lookup(env(&pairs)).map(|c| c.contact)
    };
    assert_eq!(
        contact("a.example", None).unwrap(),
        "mailto:admin@a.example"
    );
    assert_eq!(
        contact("a.example:8443", None).unwrap(),
        "mailto:admin@a.example"
    );
    assert_eq!(
        contact("a.example", Some(" https://a.example/about ")).unwrap(),
        "https://a.example/about"
    );
    assert_eq!(
        contact("a.example", Some("MAILTO:ops@a.example")).unwrap(),
        "MAILTO:ops@a.example"
    );
    for bad in [
        "",
        "  ",
        "mailto:a@b\nX: y",
        "foo bar",
        "ops@example.com",
        "http://a.example",
        "mailto:",
        "https://",
    ] {
        assert!(matches!(
            contact("a.example", Some(bad)),
            Err(ConfigError::Invalid {
                name: "PROVIDER_CONTACT",
                ..
            })
        ));
    }
}

#[test]
fn domain_is_required() {
    assert!(matches!(
        Config::from_lookup(env(&[])),
        Err(ConfigError::Missing("DOMAIN"))
    ));
}

#[test]
fn defaults_and_normalisation() {
    let c = Config::from_lookup(env(&[("DOMAIN", " Social.Example ")])).unwrap();
    assert_eq!(c.domain.as_str(), "social.example");
    assert_eq!(
        c.replay,
        ReplayLimits {
            local_total: 250_000,
            remote_total: 250_000,
            per_signer: 6_000,
            per_remote_domain: 25_000,
            handshakes: 50_000,
        }
    );
    assert_eq!(c.bind.to_string(), "0.0.0.0:8080");
    assert_eq!(c.rhypedb_addr, "127.0.0.1:4201");
    assert_eq!(c.registration, RegistrationMode::Invite);
    assert_eq!(c.guest_lifetime_secs, 30 * SECS_PER_DAY);
    assert_eq!(c.db_query_budget, std::time::Duration::from_secs(30));
}

#[test]
fn the_database_query_budget_is_required_and_bounded() {
    let without = |k: &str| match k {
        "DOMAIN" => Some("a.example".to_owned()),
        "PROVIDER_SIGNING_KEY" => Some(SEED.to_owned()),
        _ => None,
    };
    assert!(matches!(
        Config::from_lookup(without),
        Err(ConfigError::Missing(db_budget::NAME))
    ));
    for refused in ["0", "50001"] {
        assert!(matches!(
            Config::from_lookup(env(&[("DOMAIN", "a.example"), (db_budget::NAME, refused)])),
            Err(ConfigError::Invalid {
                name: db_budget::NAME,
                ..
            })
        ));
    }
}

#[test]
fn guest_lifetime_is_one_to_365_days() {
    let life = |v: &str| {
        Config::from_lookup(env(&[("DOMAIN", "a.example"), ("GUEST_LIFETIME_DAYS", v)]))
            .map(|c| c.guest_lifetime_secs)
    };
    assert_eq!(life(" 1 ").unwrap(), SECS_PER_DAY);
    assert_eq!(life("365").unwrap(), 365 * SECS_PER_DAY);
    for bad in ["0", "366", "-1", "7d", ""] {
        assert!(matches!(
            life(bad),
            Err(ConfigError::Invalid {
                name: "GUEST_LIFETIME_DAYS",
                ..
            })
        ));
    }
}

#[test]
fn registration_mode_is_invite_open_or_closed() {
    let mode = |v: &str| {
        Config::from_lookup(env(&[("DOMAIN", "a.example"), ("REGISTRATION", v)]))
            .map(|c| c.registration)
    };
    assert_eq!(mode("closed").unwrap(), RegistrationMode::Closed);
    assert_eq!(mode(" invite ").unwrap(), RegistrationMode::Invite);
    assert_eq!(mode("open").unwrap(), RegistrationMode::Open);
    for bad in ["Open", "Invite", "", "anyone"] {
        assert!(matches!(
            mode(bad),
            Err(ConfigError::Invalid {
                name: "REGISTRATION",
                ..
            })
        ));
    }
}

#[test]
fn bad_domain_and_capacity_are_rejected() {
    let r = Config::from_lookup(env(&[("DOMAIN", "not a host")]));
    assert!(matches!(
        r,
        Err(ConfigError::Invalid { name: "DOMAIN", .. })
    ));
    let r = Config::from_lookup(env(&[("DOMAIN", "a.example"), ("REPLAY_PER_SIGNER", "0")]));
    assert!(matches!(
        r,
        Err(ConfigError::Invalid {
            name: "REPLAY_PER_SIGNER",
            ..
        })
    ));
}

#[test]
fn the_vapid_key_is_optional_validated_and_never_printed() {
    let load = |v: Option<&str>| {
        let mut pairs = vec![("DOMAIN", "a.example")];
        pairs.extend(v.map(|v| ("VAPID_PRIVATE_KEY", v)));
        Config::from_lookup(env(&pairs))
    };
    assert!(load(None).unwrap().vapid.is_none());
    let key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    let c = load(Some(key)).unwrap();
    let again = load(Some(key)).unwrap();
    let public = c.vapid.as_ref().unwrap().public_key();
    assert_eq!(public, again.vapid.as_ref().unwrap().public_key());
    let printed = format!("{c:?}");
    assert!(!printed.contains(key) && !printed.contains("0, 1, 2, 3"));
    // Too short, not base64, zero, and above the curve's order.
    let zero = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let high = "//////////////////////////////////////////8=";
    for bad in ["", "c2hvcnQ=", "not base64!", zero, high] {
        let Err(ConfigError::Invalid { name, reason }) = load(Some(bad)) else {
            panic!("{bad:?} accepted");
        };
        assert_eq!(name, "VAPID_PRIVATE_KEY");
        assert!(bad.is_empty() || !reason.contains(bad));
    }
}

#[test]
fn admin_secrets_are_validated_and_never_printed() {
    let key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    let c = Config::from_lookup(env(&[
        ("DOMAIN", "a.example"),
        ("ADMIN_SECRET_KEY", key),
        ("ADMIN_SETUP_TOKEN", &"t".repeat(32)),
        ("ADMIN_BASE_URL", "https://admin.a.example"),
    ]))
    .unwrap();
    let k = c.admin_secret_key.clone().unwrap().0;
    assert_eq!(k[1], 1);
    assert_eq!(k[31], 31);
    let printed = format!("{c:?}");
    assert!(!printed.contains(key) && !printed.contains(&"t".repeat(32)));
    let defaults = Config::from_lookup(env(&[("DOMAIN", "a.example")])).unwrap();
    assert!(defaults.admin_secret_key.is_none() && defaults.admin_setup_token.is_none());
    for (name, value) in [
        ("ADMIN_SECRET_KEY", "c2hvcnQ="),
        ("ADMIN_SECRET_KEY", "not base64!"),
        ("ADMIN_SETUP_TOKEN", "short"),
    ] {
        let r = Config::from_lookup(env(&[("DOMAIN", "a.example"), (name, value)]));
        assert!(
            matches!(r, Err(ConfigError::Invalid { name: n, .. }) if n == name),
            "{name}={value}"
        );
    }
}

#[test]
fn sharing_known_providers_is_opt_in() {
    let lookup = |flag: Option<&str>| {
        let mut pairs = vec![("DOMAIN", "a.example")];
        if let Some(f) = flag {
            pairs.push(("SHARE_KNOWN_PROVIDERS", f));
        }
        Config::from_lookup(env(&pairs)).map(|c| c.share_known_providers)
    };
    assert!(!lookup(None).unwrap());
    assert!(!lookup(Some("false")).unwrap());
    assert!(lookup(Some(" true ")).unwrap());
    assert!(matches!(
        lookup(Some("yes")),
        Err(ConfigError::Invalid {
            name: "SHARE_KNOWN_PROVIDERS",
            ..
        })
    ));
}

#[test]
fn the_console_and_attachments_never_share_a_host() {
    let read = |admin: &str, media: &str| {
        Config::from_lookup(env(&[
            ("DOMAIN", "a.example"),
            ("ADMIN_BASE_URL", admin),
            ("MEDIA_BASE_URL", media),
        ]))
    };
    assert!(read("https://admin.a.example", "https://files.a.example").is_ok());
    assert!(read("https://a.example", "https://a.example").is_ok());
    for files in ["https://Admin.a.example/", "https://admin.a.example:8443"] {
        assert!(
            matches!(
                read("https://admin.a.example", files),
                Err(ConfigError::Invalid {
                    name: "MEDIA_BASE_URL",
                    ..
                })
            ),
            "{files}"
        );
    }
}

#[test]
fn outbound_allow_hosts_are_canonical_authorities() {
    let hosts = |v: Option<&str>| {
        let mut pairs = vec![("DOMAIN", "a.example")];
        if let Some(v) = v {
            pairs.push(("OUTBOUND_ALLOW_HOSTS", v));
        }
        Config::from_lookup(env(&pairs)).map(|c| {
            c.outbound_allow_hosts
                .iter()
                .map(|a| a.as_str().to_owned())
                .collect::<Vec<_>>()
        })
    };
    assert!(hosts(None).unwrap().is_empty());
    assert!(hosts(Some("")).unwrap().is_empty());
    assert_eq!(
        hosts(Some(" Peer.Internal , localhost:8443,,b.example:443 ")).unwrap(),
        ["peer.internal", "localhost:8443", "b.example"]
    );
    for bad in [
        "http://peer.internal",
        "peer internal",
        "a.example:0x50",
        "[::1]:8443",
    ] {
        assert!(
            matches!(
                hosts(Some(bad)),
                Err(ConfigError::Invalid {
                    name: "OUTBOUND_ALLOW_HOSTS",
                    ..
                })
            ),
            "{bad}"
        );
    }
}

#[test]
fn bad_bind_is_rejected() {
    let r = Config::from_lookup(env(&[("DOMAIN", "a.example"), ("BIND", "nope")]));
    assert!(matches!(r, Err(ConfigError::Invalid { name: "BIND", .. })));
}
