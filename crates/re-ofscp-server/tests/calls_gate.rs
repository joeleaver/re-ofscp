//! A provider that does not advertise `capabilities.calls` hosts no calls
//! (§9.1, §12): it refuses to create a `call` channel, answers every call
//! command as an unsupported standard command, and answers every call REST
//! route with `404`. A `call` channel an earlier release created still
//! carries its (always inactive) `call` summary (§9.6).
//! (docs/decisions/0028.)

mod common;

use axum::http::StatusCode;
use common::calls::World;
use common::groups::{Env, call, create_group, env_with_remotes, group_body, id, local};
use common::ws::{Provider, fast_config};
use common::{assert_valid, schema};
use re_ofscp_server::groups::model::{ChannelDoc, ChannelFields};
use re_ofscp_server::timefmt::unix;
use re_ofscp_server::ws::Seams;
use re_ofscp_types::groups::{ChannelType, Tier};
use serde_json::{Value, json};

/// Write an active `call` channel straight to the store, as a release
/// before the §9.1 gate could have; its id.
async fn stored_call_channel(env: &Env, group: &str) -> String {
    let store = &env.state.groups.store;
    let fields = ChannelFields {
        tier: Tier::Public,
        doc: ChannelDoc {
            name: Some("voice".into()),
            ..ChannelDoc::default()
        },
        call_limit: None,
    };
    let now = unix(common::accounts::NOW).unwrap();
    let c = store
        .create_channel(group, ChannelType::Call, &fields, now)
        .await
        .unwrap();
    assert!(store.activate_channel(group, &c.id).await.unwrap());
    c.id
}

#[tokio::test]
async fn a_call_channel_cannot_be_created() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let g = create_group(&env, &alice, group_body("G", "public")).await;
    let path = format!("/api/groups/{}/channels", id(&g));
    let (s, body) = call(
        &env,
        Some(&alice),
        "POST",
        &path,
        Some(json!({"type": "call", "name": "voice"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["errorCode"], "bad_request");
    let (_, list) = call(&env, Some(&alice), "GET", &path, None).await;
    assert_eq!(list["items"], json!([]), "nothing was created");
}

#[tokio::test]
async fn a_stored_call_channel_reads_with_an_inactive_summary() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let g = create_group(&env, &alice, group_body("G", "public")).await;
    let gid = id(&g);
    let cid = stored_call_channel(&env, &gid).await;
    let base = format!("/api/groups/{gid}/channels");
    let channel = schema("channel.json");

    let (s, got) = call(&env, None, "GET", &format!("{base}/{cid}"), None).await;
    assert_eq!(s, StatusCode::OK, "{got}");
    assert_valid(&channel, &got);
    assert_eq!(got["call"], json!({"state": "inactive"}));

    let (_, list) = call(&env, Some(&alice), "GET", &base, None).await;
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_valid(&channel, &items[0]);
    assert_eq!(items[0]["call"], json!({"state": "inactive"}));

    // Still editable; the summary is a projection, never a stored field.
    let (s, u) = call(
        &env,
        Some(&alice),
        "PATCH",
        &format!("{base}/{cid}"),
        Some(json!({"topic": "standup"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{u}");
    assert_valid(&channel, &u);
    assert_eq!(u["call"], json!({"state": "inactive"}));
}

/// `callLimit` belongs to `call` channels (§9.6): on a `text` channel it is
/// refused whatever its value, `null` included (§5.5), and while no calls
/// are hosted it cannot be set on a stored `call` channel either. Nothing
/// changes on a refusal.
#[tokio::test]
async fn a_call_limit_is_refused() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let g = create_group(&env, &alice, group_body("G", "public")).await;
    let gid = id(&g);
    let base = format!("/api/groups/{gid}/channels");

    let text = json!({"type": "text", "name": "general", "callLimit": 5});
    let (s, body) = call(&env, Some(&alice), "POST", &base, Some(text)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["errorCode"], "bad_request");
    let (s, list) = call(&env, Some(&alice), "GET", &base, None).await;
    assert_eq!(s, StatusCode::OK, "{list}");
    assert_eq!(list["items"], json!([]), "nothing was created");

    let (s, text) = call(
        &env,
        Some(&alice),
        "POST",
        &base,
        Some(json!({"type": "text", "name": "general"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{text}");
    let voice = stored_call_channel(&env, &gid).await;
    for (cid, limit) in [
        (id(&text), json!(5)),
        (id(&text), Value::Null),
        (voice.clone(), json!(5)),
        (voice, Value::Null),
    ] {
        let path = format!("{base}/{cid}");
        let (s, before) = call(&env, Some(&alice), "GET", &path, None).await;
        assert_eq!(s, StatusCode::OK, "{cid}: {before}");
        let patch = json!({"topic": "changed", "callLimit": limit});
        let (s, body) = call(&env, Some(&alice), "PATCH", &path, Some(patch)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{cid} {limit}: {body}");
        assert_eq!(body["errorCode"], "bad_request");
        let (s, after) = call(&env, Some(&alice), "GET", &path, None).await;
        assert_eq!(s, StatusCode::OK, "{cid}: {after}");
        assert_eq!(after, before, "{cid} {limit}: unchanged");
        assert!(after.get("callLimit").is_none());
    }
}

#[tokio::test]
async fn every_call_route_is_not_found() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let g = create_group(&env, &alice, group_body("G", "public")).await;
    let gid = id(&g);
    let cid = stored_call_channel(&env, &gid).await;
    let call_path = format!("/api/groups/{gid}/channels/{cid}/call");
    let who = "alice@providera.com";
    let routes: [(&str, String, Option<Value>); 6] = [
        ("GET", call_path.clone(), None),
        ("GET", "/api/dms/dm_0123456789abcdef/call".into(), None),
        (
            "PATCH",
            format!("{call_path}/participants/{who}"),
            Some(json!({"serverMuted": true})),
        ),
        ("DELETE", format!("{call_path}/participants/{who}"), None),
        (
            "POST",
            format!("{call_path}/participants/{who}/move"),
            Some(json!({"channelId": cid})),
        ),
        ("POST", format!("{call_path}/end"), None),
    ];
    for (method, path, body) in routes {
        for by in [None, Some(&alice)] {
            let (s, _) = call(&env, by, method, &path, body.clone()).await;
            assert_eq!(
                s,
                StatusCode::NOT_FOUND,
                "{method} {path} signed={}",
                by.is_some()
            );
        }
    }
}

#[tokio::test]
async fn every_call_command_is_an_unsupported_standard_command() {
    let p = Provider::with_alice(fast_config(), Seams::default()).await;
    let mut c = p.alice("10.0.0.1").await;
    let error = schema("ws/error.json");
    let commands = [
        (
            "call.join",
            json!({"groupId": "grp_1", "channelId": "chn_voice", "muted": false}),
        ),
        ("call.leave", json!({"call": "call_1"})),
        ("call.update", json!({"call": "call_1", "muted": true})),
        (
            "call.signal",
            json!({"call": "call_1", "to": "cps_1", "kind": "ice",
                   "candidate": {"candidate": ""}}),
        ),
        ("call.decline", json!({"call": "call_1"})),
    ];
    for (kind, data) in commands {
        let id = c.command(kind, data).await;
        let e = c.event().await;
        assert_valid(&error, &e);
        assert_eq!(
            (e["correlationId"].as_str(), &e["data"]["code"]),
            (Some(id.as_str()), &json!("bad_request")),
            "{kind}"
        );
    }
    // The connection is still usable.
    let ping = c.command("ping", json!({})).await;
    assert_eq!(c.event().await["correlationId"], ping);
}

/// An ICE provider without `CALLS_ENABLED` hosts nothing: the TURN secrets
/// being set must not by itself turn calls on, since §9.1 makes a call host
/// host direct calls too, which are not built yet (0028, *Capability
/// gate*). Every surface keeps the refusals above.
#[tokio::test]
async fn an_ice_provider_without_the_switch_hosts_no_calls() {
    let w = World::ice_without_switch().await;
    let channels = format!("/api/groups/{}/channels", w.g);
    let (s, body) = call(
        &w.env,
        Some(&w.alice),
        "POST",
        &channels,
        Some(json!({"type": "call", "name": "voice"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");

    let cid = stored_call_channel(&w.env, &w.g).await;
    let snapshot = format!("{channels}/{cid}/call");
    let (s, body) = call(&w.env, Some(&w.alice), "GET", &snapshot, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{body}");

    let mut c = w.connect(&w.alice, "10.0.0.1").await;
    let id = c
        .command(
            "call.join",
            json!({"groupId": w.g, "channelId": cid, "muted": false}),
        )
        .await;
    let e = c.event().await;
    assert_valid(&schema("ws/error.json"), &e);
    assert_eq!(e["correlationId"], id);
    assert_eq!(e["data"]["code"], "bad_request", "{e}");
}
