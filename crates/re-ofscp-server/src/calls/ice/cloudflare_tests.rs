use serde_json::json;

use super::*;

const USER: &str = "a1b2c3";
const CRED: &str = "s3cr3t-credential";

fn parse(v: &serde_json::Value) -> Result<Vec<IceServer>, IceError> {
    parse_ice_servers(v.to_string().as_bytes())
}

fn documented() -> serde_json::Value {
    json!({
        "iceServers": [
            { "urls": ["stun:stun.cloudflare.com:3478", "stun:stun.cloudflare.com:443"] },
            {
                "urls": [
                    "turn:turn.cloudflare.com:3478?transport=udp",
                    "turn:turn.cloudflare.com:3478?transport=tcp",
                    "turns:turn.cloudflare.com:5349?transport=tcp",
                    "turns:turn.cloudflare.com:443?transport=tcp"
                ],
                "username": USER,
                "credential": CRED
            }
        ]
    })
}

#[test]
fn the_documented_answer_maps_entry_for_entry() {
    let servers = parse(&documented()).unwrap();
    assert_eq!(servers.len(), 2);
    assert_eq!(servers[0].username, None);
    assert_eq!(servers[1].username.as_deref(), Some(USER));
    assert_eq!(servers[1].credential.as_deref(), Some(CRED));
    assert_eq!(
        serde_json::to_value(&servers).unwrap(),
        documented()["iceServers"]
    );
}

#[test]
fn the_older_single_object_shape_is_accepted() {
    let v = json!({ "iceServers": {
        "urls": ["stun:stun.cloudflare.com:3478", "turn:turn.cloudflare.com:3478"],
        "username": USER,
        "credential": CRED
    }});
    assert_eq!(parse(&v).unwrap().len(), 1);
}

#[test]
fn a_list_without_turn_is_refused() {
    let v = json!({ "iceServers": [{ "urls": "stun:stun.cloudflare.com:3478" }] });
    assert_eq!(parse(&v), Err(IceError::NoTurn));
    assert_eq!(parse(&json!({ "iceServers": [] })), Err(IceError::NoTurn));
}

#[test]
fn malformed_entries_are_refused() {
    for v in [
        json!({ "iceServers": [{ "urls": [] }] }),
        json!({ "iceServers": [{ "urls": [""] }] }),
        json!({ "iceServers": [{ "urls": "https://x" }] }),
        json!({ "iceServers": [{ "urls": "turn:t", "username": USER }] }),
        json!({ "iceServers": [{ "urls": "turn:t", "username": "", "credential": CRED }] }),
    ] {
        assert!(matches!(parse(&v), Err(IceError::Malformed(_))), "{v}");
    }
}

#[test]
fn an_unparsable_answer_is_reported_without_quoting_it() {
    let v = json!({ "iceServers": [{ "urls": 7, "credential": CRED }] });
    let e = parse(&v).unwrap_err();
    assert!(matches!(e, IceError::MalformedAt { .. }), "{e:?}");
    assert!(!e.to_string().contains(CRED));
    let e = parse_ice_servers(format!("not json {CRED}").as_bytes()).unwrap_err();
    assert!(!e.to_string().contains(CRED));
    assert!(!format!("{e:?}").contains(CRED));
}
