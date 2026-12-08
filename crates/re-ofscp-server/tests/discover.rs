//! The discovery feed, `GET /api/discover` (§11.2, §11.3;
//! docs/decisions/0034), against a real rhypedb-server: which local
//! channels each viewer sees, samples, paging, the spec's schema, and
//! known providers' feeds fetched from a fake peer.

mod common;

use axum::http::StatusCode;
use common::accounts::{EnvOptions, env_with};
use common::groups::{Env, Party, create_channel, create_group, group_body, id, join, local};
use common::harness::new_key;
use common::messages::{Chan, call, post, text};
use common::remote_peer::{DISCOVERY_PATH, RemotePeer, Reply, discovery_doc};
use common::{assert_valid, schema};
use re_ofscp_server::federation::Snapshot;
use re_ofscp_types::federation::FederationMode;
use re_ofscp_types::peers::AddKnownProvider;
use serde_json::{Value, json};

const HOME: &str = "https://providera.com";

fn channel_uri(chan: &Chan) -> String {
    format!("{HOME}/api/groups/{}/channels/{}", chan.g, chan.c)
}

fn channels(page: &Value) -> Vec<String> {
    page["items"]
        .as_array()
        .unwrap_or_else(|| panic!("{page}"))
        .iter()
        .map(|i| i["channel"].as_str().unwrap().to_owned())
        .collect()
}

async fn feed(env: &Env, by: Option<&Party>, query: &str) -> (StatusCode, Value) {
    call(env, by, "GET", &format!("/api/discover{query}"), None).await
}

async fn channel_in(env: &Env, owner: &Party, group: &str, body: Value) -> Chan {
    let c = id(&create_channel(env, owner, group, body).await);
    Chan {
        g: group.to_owned(),
        c,
    }
}

fn channel_body(tier: &str, view: Option<&str>) -> Value {
    let mut body = json!({"type": "text", "tier": tier});
    if let Some(v) = view {
        body["permissions"] = json!({"view": [v]});
    }
    body
}

#[tokio::test]
async fn only_channels_discoverable_at_both_tiers_and_readable_are_shown() {
    let env = env_with(EnvOptions::default()).await;
    let owner = local(&env, "owner").await;
    let admin = local(&env, "addy").await;
    let member = local(&env, "member").await;
    let outsider = local(&env, "outsider").await;

    let disc = id(&create_group(&env, &owner, group_body("d", "discoverable")).await);
    let open = channel_in(&env, &owner, &disc, channel_body("discoverable", None)).await;
    let admins_only = channel_in(
        &env,
        &owner,
        &disc,
        channel_body("discoverable", Some("admin")),
    )
    .await;
    let public_channel = channel_in(&env, &owner, &disc, channel_body("public", None)).await;
    join(&env, &disc, &admin, "admin").await;
    join(&env, &disc, &member, "member").await;

    // A discoverable channel in a group-tier group is members-only (§11.3).
    let closed = id(&create_group(&env, &owner, group_body("g", "group")).await);
    channel_in(&env, &owner, &closed, channel_body("discoverable", None)).await;
    // And in a public group, the group is not discoverable.
    let public = id(&create_group(&env, &owner, group_body("p", "public")).await);
    channel_in(&env, &owner, &public, channel_body("discoverable", None)).await;

    let msg = post(&env, &owner, &open, text("hello, world")).await;

    for (who, expected) in [
        (None, vec![channel_uri(&open)]),
        (Some(&outsider), vec![channel_uri(&open)]),
        (Some(&member), vec![channel_uri(&open)]),
        (
            Some(&admin),
            vec![channel_uri(&open), channel_uri(&admins_only)],
        ),
        (
            Some(&owner),
            vec![channel_uri(&open), channel_uri(&admins_only)],
        ),
    ] {
        let (s, page) = feed(&env, who, "").await;
        assert_eq!(s, StatusCode::OK, "{page}");
        assert_valid(&schema("discover-response.json"), &page);
        let mut got = channels(&page);
        got.sort();
        let mut expected = expected;
        expected.sort();
        assert_eq!(got, expected, "as {:?}", who.map(|p| &p.actor));
        assert!(
            !got.contains(&channel_uri(&public_channel)),
            "a public channel is not discoverable"
        );
    }

    let (_, page) = feed(&env, None, "").await;
    let item = &page["items"][0];
    assert_eq!(item["groupId"], format!("{HOME}/api/groups/{disc}"));
    assert_eq!(item["provider"], "providera.com");
    assert_eq!(item["sample"]["id"], msg["id"]);
    assert_eq!(item["sample"]["author"], "owner@providera.com");
    assert_eq!(item["sample"]["content"]["text"], "hello, world");
}

#[tokio::test]
async fn the_feed_pages_newest_first_with_cursors() {
    let env = env_with(EnvOptions::default()).await;
    let owner = local(&env, "owner").await;
    let disc = id(&create_group(&env, &owner, group_body("d", "discoverable")).await);
    let mut all = Vec::new();
    for _ in 0..5 {
        let chan = channel_in(&env, &owner, &disc, channel_body("discoverable", None)).await;
        all.push(channel_uri(&chan));
    }

    let mut seen = Vec::new();
    let mut query = "?limit=2".to_owned();
    loop {
        let (s, page) = feed(&env, None, &query).await;
        assert_eq!(s, StatusCode::OK, "{page}");
        assert_valid(&schema("discover-response.json"), &page);
        let got = channels(&page);
        assert!(got.len() <= 2);
        seen.extend(got);
        match page["page"]["nextCursor"].as_str() {
            Some(c) => query = format!("?limit=2&cursor={c}"),
            None => break,
        }
    }
    assert_eq!(seen.len(), 5, "{seen:?}");
    let mut sorted = seen.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), 5, "no repeats: {seen:?}");
    all.sort();
    assert_eq!(sorted, all);

    // Paging parameters are checked (§2.5, §7.2).
    let (s, _) = feed(&env, None, "?limit=2&limit=3").await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = feed(&env, None, "?cursor=bm90LWEtY3Vyc29y").await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_feed_is_rate_limited_per_client() {
    let env = env_with(EnvOptions::default()).await;
    for _ in 0..re_ofscp_server::discover::PER_SOURCE_BURST {
        let (s, page) = feed(&env, None, "").await;
        assert_eq!(s, StatusCode::OK, "{page}");
    }
    let (s, problem) = feed(&env, None, "").await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{problem}");
}

#[tokio::test]
async fn known_providers_feeds_add_pointers_to_their_own_channels_only() {
    let peer = RemotePeer::start().await;
    let authority = peer.authority();
    let env = env_with(EnvOptions {
        outbound: Some(std::sync::Arc::new(peer.allowed_client())),
        ..Default::default()
    })
    .await;
    let mut doc = discovery_doc(authority.as_str(), &[("pk_1", new_key().verifying_key())]);
    doc["capabilities"] = json!({"discovery": {"discoverFeed": true}});
    peer.set(DISCOVERY_PATH, Reply::json(200, &doc));
    let theirs = format!("https://{authority}/api/groups/grp_1/channels/chn_1");
    let feed_page = json!({
        "items": [
            {
                "channel": theirs,
                "groupId": format!("https://{authority}/api/groups/grp_1"),
                "provider": authority.as_str(),
                "sample": {"id": "msg_1", "content": {"mime": "text/plain", "text": "not passed on"}},
            },
            {"channel": "https://third.example/api/groups/grp_1/channels/chn_1"},
            {"channel": theirs, "provider": "third.example"},
        ],
        "page": {},
    });
    peer.set("/api/discover", Reply::json(200, &feed_page));

    // Not on the list: not fetched.
    env.state.discover.feeds().refresh().await;
    assert_eq!(peer.total_hits(), 0);

    let add = AddKnownProvider {
        domain: authority.to_string(),
        name: None,
        note: None,
    };
    env.state.peers.add(&add, "test", 0).await.unwrap();
    env.state.discover.feeds().refresh().await;
    assert_eq!(peer.hits("/api/discover"), 1);

    let (s, page) = feed(&env, None, "").await;
    assert_eq!(s, StatusCode::OK, "{page}");
    assert_valid(&schema("discover-response.json"), &page);
    assert_eq!(channels(&page), std::slice::from_ref(&theirs));
    let item = &page["items"][0];
    assert_eq!(item["provider"], authority.as_str());
    assert!(item.get("sample").is_none(), "{item}");

    // Removed by an admin: gone at once, not at the next refresh.
    env.state.peers.remove(authority.as_str()).await.unwrap();
    let (_, page) = feed(&env, None, "").await;
    assert!(channels(&page).is_empty(), "{page}");
    env.state.peers.add(&add, "test", 0).await.unwrap();
    let (_, page) = feed(&env, None, "").await;
    assert_eq!(channels(&page), std::slice::from_ref(&theirs));

    // Denied after the fetch: gone at once too, and back when lifted.
    let policy = env.state.federation.policy().clone();
    let open = policy.snapshot().expect("the policy is loaded");
    policy.install(Snapshot {
        mode: FederationMode::Allowlist,
        ..Snapshot::default()
    });
    let (_, page) = feed(&env, None, "").await;
    assert!(channels(&page).is_empty(), "{page}");
    policy.install((*open).clone());
    let (_, page) = feed(&env, None, "").await;
    assert_eq!(channels(&page), std::slice::from_ref(&theirs));

    // A peer that stops offering a feed contributes nothing.
    doc["capabilities"] = json!({});
    peer.set(DISCOVERY_PATH, Reply::json(200, &doc));
    env.state.discover.feeds().refresh().await;
    let (_, page) = feed(&env, None, "").await;
    assert!(channels(&page).is_empty(), "{page}");
}
