use super::*;

fn url(s: &str) -> TurnUrl {
    TurnUrl::parse(s).unwrap()
}

fn session(s: &str) -> SessionId {
    SessionId::new(s).unwrap()
}

/// 2025-12-07T12:00:00Z.
const NOW: i64 = 1_765_108_800;

#[test]
fn the_credential_matches_an_independent_hmac() {
    // printf '%s' '1765123200:sess_abc' \
    //   | openssl dgst -sha1 -hmac 'north-wind-secret-0123' -binary | base64
    let c = Coturn::new(
        "north-wind-secret-0123",
        vec![url("turn:turn.example.com:3478")],
        14_400,
    );
    let servers = c.ice_servers(&session("sess_abc"), NOW);
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].username.as_deref(), Some("1765123200:sess_abc"));
    assert_eq!(
        servers[0].credential.as_deref(),
        Some("qjNOrMjAefeDNNFeTHiHSKtniTg=")
    );
}

#[test]
fn a_secret_longer_than_a_block_is_hashed_first() {
    // The same, with `-mac HMAC -macopt key:` and 100 × 'k'.
    let c = Coturn::new(&"k".repeat(100), vec![url("turn:t.example")], 14_400);
    let servers = c.ice_servers(&session("sess_abc"), NOW);
    assert_eq!(
        servers[0].credential.as_deref(),
        Some("ZaNT5QiNtoaRcHNlFSdgIsTSlr8=")
    );
}

#[test]
fn the_expiry_is_now_plus_the_ttl_and_the_urls_are_as_configured() {
    let urls = vec![
        url("turn:turn.example.com:3478?transport=udp"),
        url("turns:turn.example.com:443?transport=tcp"),
    ];
    let c = Coturn::new("0123456789abcdef", urls, 600);
    let s = &c.ice_servers(&session("s1"), 1_000)[0];
    assert_eq!(s.username.as_deref(), Some("1600:s1"));
    assert_eq!(
        s.urls,
        IceUrls::Many(vec![
            "turn:turn.example.com:3478?transport=udp".to_owned(),
            "turns:turn.example.com:443?transport=tcp".to_owned(),
        ])
    );
}

#[test]
fn each_session_gets_its_own_credential() {
    let c = Coturn::new("0123456789abcdef", vec![url("turn:t.example")], 600);
    let a = &c.ice_servers(&session("a"), NOW)[0];
    let b = &c.ice_servers(&session("b"), NOW)[0];
    assert_ne!(a.credential, b.credential);
}

#[test]
fn debug_never_prints_the_secret_or_a_credential() {
    let c = Coturn::new("north-wind-secret-0123", vec![url("turn:t.example")], 600);
    assert!(!format!("{c:?}").contains("north-wind"));
    let s = &c.ice_servers(&session("sess_abc"), NOW)[0];
    let cred = s.credential.clone().unwrap();
    assert!(!format!("{s:?}").contains(&cred));
}

#[test]
fn turn_urls_are_checked() {
    for good in [
        "turn:turn.example.com",
        "turns:turn.example.com:443",
        "turn:192.0.2.7:3478?transport=udp",
        "turn:[2001:db8::1]:3478?transport=tcp",
        "turns:[2001:db8::1]",
        "turns:turn.example.com:443?transport=tcp",
    ] {
        assert_eq!(url(good).as_str(), good);
    }
    for bad in [
        "",
        "stun:stun.example.com",
        "https://turn.example.com",
        "turn:",
        "turn::3478",
        "turn:turn.example.com:0",
        "turn:turn.example.com:99999",
        "turn:turn.example.com:x",
        "turn:turn.example.com?transport=sctp",
        "turn:turn.example.com?foo=bar",
        "turn:user@turn.example.com",
        "turn:turn.example.com/path",
        "turn:[2001:db8::1",
        "turn:[not-v6]:3478",
        "turn:[2001:db8::1]3478",
        "turn:turn example.com",
        "turns:turn.example.com:443?transport=udp",
    ] {
        assert!(TurnUrl::parse(bad).is_err(), "{bad:?}");
    }
}
