//! Guest claim and merge (tests/guest_claim.rs, tests/guest_merge.rs;
//! §4.8.1, docs/decisions/0032): a guest who has posted, reacted, followed
//! and read in a channel, accounts with passwords, and the two endpoints.

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value, json};

use super::accounts::{EnvOptions, env_with};
use super::groups::{Env, Party, call, env_with_remotes, local};
use super::guests::provision;
use super::harness::{SIGNED_AT, new_key};
use super::invites::{create_invite, token};
use super::messages::{Chan, group_and_channel, post, raw, text, text_with_id};
use re_ofscp_server::upgrade::record::{self, Stage};

/// The password of every account made here.
pub const PASSWORD: &str = "correct horse battery staple";

/// A full account `handle@providera.com` with [`PASSWORD`] and one device
/// key.
pub async fn account(env: &Env, handle: &str) -> Party {
    let accounts = &env.state.accounts;
    let now = SIGNED_AT.unix_timestamp();
    let user = accounts
        .create_account(handle, "Full Account", PASSWORD, now)
        .await
        .unwrap();
    let key = new_key();
    let dk = accounts
        .store
        .add_device_key(
            &user,
            &B64.encode(key.verifying_key().to_bytes()),
            "Ed25519",
            "test",
            now,
        )
        .await
        .unwrap();
    Party {
        actor: format!("{handle}@providera.com"),
        key,
        key_id: dk.key_id,
    }
}

/// A fresh account invite's token.
pub async fn account_invite(env: &Env) -> String {
    env.state
        .accounts
        .create_invite(None, None, "admin", SIGNED_AT.unix_timestamp())
        .await
        .unwrap()
        .token
}

/// `who`'s device, signing as `actor` (what a claim or merge makes of it).
pub fn signing_as(who: &Party, actor: &str) -> Party {
    Party {
        actor: actor.to_owned(),
        key: who.key.clone(),
        key_id: who.key_id.clone(),
    }
}

/// `POST /api/me/claim` signed by `by`.
pub async fn claim(env: &Env, by: &Party, body: Value) -> (StatusCode, Value) {
    call(env, Some(by), "POST", "/api/me/claim", Some(body)).await
}

/// `POST /api/me/merge` signed by `by`.
pub async fn merge(env: &Env, by: &Party, handle: &str, password: &str) -> (StatusCode, Value) {
    let body = json!({"handle": handle, "password": password});
    call(env, Some(by), "POST", "/api/me/merge", Some(body)).await
}

/// A provider; alice, owner of a public group whose guests may post, and
/// its public text channel; and a guest provisioned into the group.
pub async fn setup() -> (Env, Party, Chan, Party) {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let (chan, guest) = guest_of(&env, &alice).await;
    (env, alice, chan, guest)
}

/// [`setup`] on a provider built with `opts`, `built` run on it before
/// anyone signs a request.
pub async fn setup_with(opts: EnvOptions, built: impl FnOnce(&Env)) -> (Env, Party, Chan, Party) {
    let env = env_with(opts).await;
    built(&env);
    let alice = local(&env, "alice").await;
    let (chan, guest) = guest_of(&env, &alice).await;
    (env, alice, chan, guest)
}

/// A public group of `owner`'s whose guests may post, its public text
/// channel, and a guest provisioned into the group.
pub async fn guest_of(env: &Env, owner: &Party) -> (Chan, Party) {
    let posting = json!({"permissions": {"post": ["admin", "member", "guest"]}});
    let chan = group_and_channel(
        env,
        owner,
        "public",
        posting,
        json!({"type": "text", "tier": "public"}),
    )
    .await;
    let invite = create_invite(env, owner, &chan.g, json!({"grantsGuest": true})).await;
    let (guest, _) = provision(env, &token(&invite)).await;
    (chan, guest)
}

/// Post `t` as `by`, with `clientMessageId` `cmid` when given; its id.
pub async fn say(env: &Env, by: &Party, chan: &Chan, t: &str, cmid: Option<&str>) -> String {
    let body = match cmid {
        Some(c) => text_with_id(t, c),
        None => text(t),
    };
    post(env, by, chan, body).await["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// React to message `m` with `key` as `by`; panics unless `201`.
pub async fn react(env: &Env, by: &Party, chan: &Chan, m: &str, key: &str) {
    let (s, r) = raw(env, Some(by), "PUT", &chan.reaction(m, key), "").await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
}

/// The channel's messages, oldest first: `(id, author, clientMessageId)`.
pub async fn timeline(env: &Env, chan: &Chan) -> Vec<(String, String, Option<String>)> {
    let (s, page) = call(env, None, "GET", &chan.messages(), None).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    let mut out: Vec<(String, String, Option<String>)> = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            (
                m["id"].as_str().unwrap().to_owned(),
                m["author"].as_str().unwrap().to_owned(),
                m["clientMessageId"].as_str().map(str::to_owned),
            )
        })
        .collect();
    out.reverse();
    out
}

/// The authors of message `m`'s reactions, sorted, with their keys.
pub async fn reactions(env: &Env, chan: &Chan, m: &str) -> Vec<(String, String)> {
    let (s, page) = call(env, None, "GET", &chan.reactions(m), None).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    let mut out: Vec<(String, String)> = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["author"].as_str().unwrap().to_owned(),
                r["key"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect();
    out.sort();
    out
}

/// The stage of `guest`'s upgrade record, if it has one.
pub async fn stage(env: &Env, guest: &str) -> Option<Stage> {
    record::get(&env.state.db, guest)
        .await
        .unwrap()
        .map(|r| r.stage)
}

/// The handle of `p`'s actor.
pub fn handle_of(p: &Party) -> &str {
    p.actor.split_once('@').unwrap().0
}

/// Apply `q`, a write naming a guest, as a release before
/// docs/decisions/0040 did: unguarded, straight to the database. This
/// release's own writes are guarded, and refused once the guest's
/// re-keying has begun (tests/guest_guard.rs).
pub async fn unguarded(env: &Env, q: &re_ofscp_server::db::Ql) {
    let client = rhypedb_client::AsyncClient::connect(env.state.config.rhypedb_addr.as_str())
        .await
        .unwrap();
    client.query(q.as_str()).await.unwrap();
}

/// A read marker of `owner` in `scope` at message `m`, written the way the
/// read-marker store writes one: declaring the actor it stores, so this
/// release guards it on a local guest.
pub fn marker(owner: &str, scope: &str, m: &str, now: i64) -> re_ofscp_server::db::Ql {
    re_ofscp_server::db::Ql::new("ReadMarker.create({ key: ")
        .str(&format!("{owner} {scope}"))
        .raw(", owner: ")
        .actor(owner)
        .raw(", scope_id: ")
        .str(scope)
        .raw(", message_id: ")
        .str(m)
        .raw(", n: 1, own: 0, updated_at: ")
        .unix_seconds(now)
        .raw(" })")
}

/// How many read markers `owner` holds.
pub async fn markers_of(env: &Env, owner: &str) -> usize {
    let q = re_ofscp_server::db::Ql::new("ReadMarker.filter(.owner == ")
        .str(owner)
        .raw(")");
    env.state.db.fetch::<Value>(&q).await.unwrap().len()
}

/// A merge record of `guest` into `target` at `stage`.
pub fn merge_record(guest: &str, target: &str, stage: Stage) -> record::Record {
    record::Record {
        guest: guest.to_owned(),
        kind: record::Kind::Merge,
        target: target.to_owned(),
        stage,
        password_hash: String::new(),
        display_name: None,
        invite_hash: None,
    }
}

/// The re-keying lease's holder (docs/decisions/0040, *Re-keying is
/// serialized*): `None` before its first use, `""` when free.
pub async fn lease_holder(env: &Env) -> Option<String> {
    let q = re_ofscp_server::db::Ql::new("RekeyLease.filter(.key == \"rekey\")");
    let rows = env.state.db.fetch::<Value>(&q).await.unwrap();
    rows.first()
        .map(|r| r.data["holder"].as_str().unwrap().to_owned())
}

/// Make the re-keying lease `holder`'s, as a run that took it and died
/// leaves it.
pub async fn set_lease_holder(env: &Env, holder: &str) {
    use re_ofscp_server::db::Ql;
    if lease_holder(env).await.is_none() {
        let q = Ql::new("RekeyLease.create({ key: \"rekey\", holder: \"\", since: 0 })");
        env.state.db.execute(&q).await.unwrap();
    }
    let q = Ql::new("RekeyLease.filter(.key == \"rekey\").update({ holder: ")
        .str(holder)
        .raw(" })");
    env.state.db.execute(&q).await.unwrap();
}
