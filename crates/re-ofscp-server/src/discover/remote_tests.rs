use serde_json::json;

use super::*;

fn auth(s: &str) -> Authority {
    Authority::parse_canonical(s).unwrap()
}

fn pointers(items: Vec<Value>) -> Vec<(String, String)> {
    own_items(&auth("peer.example"), &auth("home.example"), items)
}

const CHANNEL: &str = "https://peer.example/api/groups/grp_1/channels/chn_1";
const GROUP: &str = "https://peer.example/api/groups/grp_1";

#[test]
fn keeps_the_peers_own_channels() {
    let got = pointers(vec![
        json!({ "channel": CHANNEL }),
        json!({ "channel": CHANNEL, "groupId": GROUP, "provider": "peer.example" }),
        json!({
            "channel": "https://peer.example/api/groups/grp_1/channels/chn_2",
            "groupId": "grp_1",
            "sample": { "id": "msg_1", "content": { "text": "dropped" } },
        }),
    ]);
    assert_eq!(
        got,
        vec![
            (CHANNEL.to_owned(), GROUP.to_owned()),
            (
                "https://peer.example/api/groups/grp_1/channels/chn_2".to_owned(),
                GROUP.to_owned()
            ),
        ],
        "deduplicated, as URIs"
    );
}

#[test]
fn a_bare_channel_id_needs_its_group() {
    assert_eq!(
        pointers(vec![json!({ "channel": "chn_1", "groupId": "grp_1" })]),
        vec![(CHANNEL.to_owned(), GROUP.to_owned())]
    );
    assert_eq!(
        pointers(vec![json!({ "channel": "chn_1", "groupId": GROUP })]),
        vec![(CHANNEL.to_owned(), GROUP.to_owned())]
    );
    assert!(pointers(vec![json!({ "channel": "chn_1" })]).is_empty());
}

#[test]
fn drops_items_pointing_anywhere_else() {
    let got = pointers(vec![
        // Another provider's channel.
        json!({ "channel": "https://third.example/api/groups/grp_1/channels/chn_1" }),
        // This provider's own channel.
        json!({ "channel": "https://home.example/api/groups/grp_1/channels/chn_1" }),
        // A provider that is not the peer.
        json!({ "channel": CHANNEL, "provider": "third.example" }),
        // A group that is not the channel's.
        json!({ "channel": CHANNEL, "groupId": "grp_2" }),
        json!({ "channel": CHANNEL, "groupId": "https://third.example/api/groups/grp_1" }),
        // A bare id in a group on another provider.
        json!({ "channel": "chn_1", "groupId": "https://third.example/api/groups/grp_1" }),
        // Malformed.
        json!({ "channel": 5 }),
        json!({ "channel": CHANNEL, "groupId": 5 }),
        json!({ "channel": CHANNEL, "provider": 5 }),
        json!({ "channel": "https://peer.example/not/a/channel" }),
        json!("not an object"),
    ]);
    assert!(got.is_empty(), "{got:?}");
}

#[test]
fn keeps_at_most_one_page() {
    let items = (0..MAX_ITEMS_PER_PEER + 10)
        .map(|i| json!({ "channel": format!("https://peer.example/api/groups/grp_1/channels/chn_{i}") }))
        .collect();
    assert_eq!(pointers(items).len(), MAX_ITEMS_PER_PEER);
}
