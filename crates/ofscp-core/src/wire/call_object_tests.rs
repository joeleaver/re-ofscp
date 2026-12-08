use serde_json::{Value, json};

use super::*;
use crate::wire::{CallSnapshot, IceCandidate, Signal, SignalPeer};

fn participant(session: &str, user: &str) -> Value {
    json!({
        "session": session, "user": user, "role": "participant",
        "joinedAt": "2026-12-07T16:02:00Z", "muted": false, "deafened": false,
        "camera": false, "screen": false, "serverMuted": false, "serverDeafened": false
    })
}

fn channel_call() -> Value {
    json!({
        "id": "call_1", "kind": "channel", "groupId": "grp_1", "channelId": "chn_1",
        "state": "active", "topology": "sfu", "startedBy": "jane@a.com",
        "startedAt": "2026-12-07T16:02:00Z",
        "limits": { "maxParticipants": 25, "maxVideoTracks": 16 },
        "participants": [participant("cps_1", "jane@a.com")], "metadata": []
    })
}

#[test]
fn a_session_id_is_never_empty_or_sfu() {
    assert!(SessionId::new("cps_1").is_ok());
    for bad in ["", "sfu"] {
        assert_eq!(SessionId::new(bad), Err(InvalidSessionId));
        assert!(serde_json::from_value::<SessionId>(json!(bad)).is_err());
    }
}

#[test]
fn a_signal_peer_is_sfu_or_a_session() {
    let sfu: SignalPeer = serde_json::from_value(json!("sfu")).unwrap();
    assert_eq!(sfu, SignalPeer::Sfu);
    let peer: SignalPeer = serde_json::from_value(json!("cps_2")).unwrap();
    assert_eq!(peer.to_string(), "cps_2");
    assert!(serde_json::from_value::<SignalPeer>(json!("")).is_err());
    assert_eq!(serde_json::to_value(SignalPeer::Sfu).unwrap(), json!("sfu"));
}

#[test]
fn a_call_round_trips_with_its_scope() {
    let call: Call = serde_json::from_value(channel_call()).unwrap();
    assert_eq!(
        call.scope,
        CallScope::Channel {
            group_id: LocalId::new("grp_1").unwrap(),
            channel_id: LocalId::new("chn_1").unwrap(),
        }
    );
    assert_eq!(serde_json::to_value(&call).unwrap(), channel_call());
}

#[test]
fn a_call_whose_kind_and_ids_disagree_is_refused() {
    let dm = "dm_c2a3a0d4bc7aa54700d2f412c42fc0155df6071e502977e4988933eef7e46868";
    let mut bad = Vec::new();
    for (field, value) in [
        ("kind", json!("direct")),
        ("kind", json!("group")),
        ("dmId", json!(dm)),
        ("state", json!("ringing")),
        ("participants", json!([])),
    ] {
        let mut call = channel_call();
        call[field] = value;
        bad.push(call);
    }
    let mut no_channel = channel_call();
    no_channel.as_object_mut().unwrap().remove("channelId");
    bad.push(no_channel);
    for call in bad {
        assert!(
            serde_json::from_value::<Call>(call.clone()).is_err(),
            "{call}"
        );
    }

    let mut direct = channel_call();
    let obj = direct.as_object_mut().unwrap();
    obj.remove("groupId");
    obj.remove("channelId");
    obj.insert("kind".into(), json!("direct"));
    obj.insert("dmId".into(), json!(dm));
    obj.insert("state".into(), json!("ringing"));
    let call: Call = serde_json::from_value(direct.clone()).unwrap();
    assert!(matches!(call.scope, CallScope::Direct { .. }));
    assert_eq!(serde_json::to_value(&call).unwrap(), direct);
}

#[test]
fn a_snapshot_is_the_call_or_inactive() {
    let inactive: CallSnapshot = serde_json::from_value(json!({"state": "inactive"})).unwrap();
    assert_eq!(inactive, CallSnapshot::Inactive);
    assert_eq!(
        serde_json::to_value(&inactive).unwrap(),
        json!({"state": "inactive"})
    );
    let active: CallSnapshot = serde_json::from_value(channel_call()).unwrap();
    assert!(matches!(active, CallSnapshot::Call(_)));
    assert_eq!(serde_json::to_value(&active).unwrap(), channel_call());
}

#[test]
fn an_ice_server_hides_its_credential() {
    let server: IceServer = serde_json::from_value(json!({
        "urls": ["turn:turn.a.com:3478?transport=udp"],
        "username": "1765000000:cps_1",
        "credential": "s3cret-hmac"
    }))
    .unwrap();
    let shown = format!("{server:?}");
    assert!(!shown.contains("s3cret-hmac"), "{shown}");
    assert!(shown.contains("cps_1"), "{shown}");
    let one: IceServer = serde_json::from_value(json!({"urls": "stun:a.com"})).unwrap();
    assert_eq!(one.urls, IceUrls::One("stun:a.com".into()));
}

#[test]
fn a_signal_must_fit_its_kind() {
    let decode = |v: Value| -> Result<Signal, String> {
        let raw: crate::wire::RawSignal = serde_json::from_value(v).map_err(|e| e.to_string())?;
        Signal::try_from(raw).map_err(|e| e.to_string())
    };
    let tracks = json!([{ "mid": "0", "source": "microphone" }]);
    let offer = json!({"kind": "offer", "description": {"type": "offer", "sdp": "v=0"},
                       "tracks": tracks});
    assert!(matches!(decode(offer).unwrap(), Signal::Offer { .. }));
    for bad in [
        json!({"kind": "offer", "description": {"type": "answer", "sdp": "v=0"}, "tracks": tracks}),
        json!({"kind": "answer", "description": {"type": "answer", "sdp": "v=0"}}),
        json!({"kind": "offer", "tracks": tracks}),
        json!({"kind": "ice"}),
        json!({"kind": "renegotiate", "candidate": {"candidate": ""}}),
    ] {
        assert!(decode(bad.clone()).is_err(), "{bad}");
    }
    let end = decode(json!({"kind": "ice", "candidate": {"candidate": ""}})).unwrap();
    assert_eq!(
        end,
        Signal::Ice {
            candidate: IceCandidate {
                candidate: String::new(),
                sdp_mid: None,
                sdp_m_line_index: None,
                username_fragment: None,
            }
        }
    );
}
