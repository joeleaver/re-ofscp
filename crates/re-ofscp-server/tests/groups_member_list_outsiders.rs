//! The member list for non-members (spec §5.7 MAY, docs/decisions/0020):
//! a `public` or `discoverable` group lists its owner and the local members
//! whose membership visibility (§6.1, §6.6) admits the viewer; remote
//! members, whose setting we cannot know, are omitted. Any other group's
//! list stays members-only, and the route is never anonymous.

mod common;

use axum::http::StatusCode;
use common::groups::{Env, Party, env_with_remotes, join, local, remote};
use common::joins::group;
use common::members::{members, set_privacy};
use common::{assert_valid, schema};
use serde_json::{Value, json};

/// The users of a listing page, in order, each item valid against the
/// spec's `member.json`.
fn users(page: &Value) -> Vec<String> {
    let member = schema("member.json");
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            assert_valid(&member, m);
            m["user"].as_str().unwrap().to_owned()
        })
        .collect()
}

/// The whole list of `g` as `who` sees it, in one page.
async fn listed(env: &Env, who: &Party, g: &str) -> Vec<String> {
    let (s, page) = members(env, Some(who), g, "?limit=100").await;
    assert_eq!(s, StatusCode::OK, "{page}");
    users(&page)
}

#[tokio::test]
async fn non_members_see_the_owner_and_the_members_who_let_them() {
    let bob = remote("bob", "providerb.example");
    let rita = remote("rita", "providerb.example");
    let env = env_with_remotes(&[&bob, &rita]).await;
    let alice = local(&env, "alice").await;
    let (mia, kim, max) = (
        local(&env, "mia").await,
        local(&env, "kim").await,
        local(&env, "max").await,
    );
    let (otto, olga) = (local(&env, "otto").await, local(&env, "olga").await);
    // Mia hides her memberships from everyone; Kim from all but Otto; Max
    // keeps the default (signed-in viewers, local or remote). Rita is a
    // remote member: her provider's setting is unknown here.
    set_privacy(&env, &mia, json!({"membershipVisibility": "nobody"})).await;
    let only_otto = json!({"membershipVisibility": "nobody", "allowList": [otto.actor]});
    set_privacy(&env, &kim, only_otto).await;
    for tier in ["public", "discoverable"] {
        let g = group(&env, &alice, tier, "open").await;
        for who in [&mia, &kim, &max, &rita] {
            join(&env, &g, who, "member").await;
        }
        let everyone = listed(&env, &alice, &g).await;
        assert_eq!(everyone.len(), 5, "members see everyone: {everyone:?}");
        let seen = |hidden: &[&Party]| -> Vec<String> {
            let hidden: Vec<&str> = hidden.iter().map(|p| p.actor.as_str()).collect();
            everyone
                .iter()
                .filter(|u| !hidden.contains(&u.as_str()))
                .cloned()
                .collect()
        };
        assert_eq!(listed(&env, &max, &g).await, everyone, "{tier}");
        assert_eq!(listed(&env, &rita, &g).await, everyone, "{tier}");
        let olga_sees = seen(&[&mia, &kim, &rita]);
        assert_eq!(listed(&env, &olga, &g).await, olga_sees, "{tier}");
        assert_eq!(
            listed(&env, &otto, &g).await,
            seen(&[&mia, &rita]),
            "{tier}"
        );
        let bob_sees = seen(&[&mia, &kim, &rita]);
        assert_eq!(listed(&env, &bob, &g).await, bob_sees, "{tier}");
        // Not an anonymous-reader route (§5.7): unsigned is still 401.
        let (s, _) = members(&env, None, &g, "").await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{tier}");
    }
}

#[tokio::test]
async fn a_group_or_private_groups_list_stays_members_only() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let otto = local(&env, "otto").await;
    for (tier, policy) in [("group", "open"), ("private", "invite")] {
        let g = group(&env, &alice, tier, policy).await;
        let (s, body) = members(&env, Some(&otto), &g, "").await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{tier}: {body}");
        let (s, _) = members(&env, None, &g, "").await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{tier}");
    }
}

#[tokio::test]
async fn paging_past_hidden_members_is_stable_both_ways() {
    // Runs of omitted members, longer than a page, between shown ones: one
    // run of remote members (every one omitted for every non-member, all
    // or none, §5.7 as of lost-conn/ofscp#67), one of local members who
    // hide their memberships.
    let remotes: Vec<Party> = (1..=3)
        .map(|i| remote(&format!("member{i}"), "providerb.example"))
        .collect();
    let env = env_with_remotes(&remotes.iter().collect::<Vec<_>>()).await;
    let alice = local(&env, "alice").await;
    let otto = local(&env, "otto").await;
    let g = group(&env, &alice, "public", "open").await;
    let mut hidden = Vec::new();
    for i in 0..9 {
        if let 1..=3 = i {
            let p = &remotes[i - 1];
            hidden.push(p.actor.clone());
            join(&env, &g, p, "member").await;
            continue;
        }
        let p = local(&env, &format!("member{i}")).await;
        if let 5..=7 = i {
            set_privacy(&env, &p, json!({"membershipVisibility": "nobody"})).await;
            hidden.push(p.actor.clone());
        }
        join(&env, &g, &p, "member").await;
    }
    let shown: Vec<String> = listed(&env, &alice, &g)
        .await
        .into_iter()
        .filter(|u| !hidden.contains(u))
        .collect();
    assert_eq!(shown.len(), 4, "the owner and three members: {shown:?}");
    assert_eq!(listed(&env, &otto, &g).await, shown);

    // Backward (the default), two at a time, each page from the last
    // one's nextCursor; every page's prevCursor leads back to the one
    // before it.
    let mut walked = Vec::new();
    let mut pages: Vec<Vec<String>> = Vec::new();
    let mut query = "?limit=2".to_owned();
    loop {
        let (s, page) = members(&env, Some(&otto), &g, &query).await;
        assert_eq!(s, StatusCode::OK, "{page}");
        let items = users(&page);
        assert!(!items.is_empty() && items.len() <= 2, "{page}");
        if let Some(previous) = pages.last() {
            let prev = page["page"]["prevCursor"].as_str().unwrap();
            let q = format!("?limit=2&direction=forward&cursor={prev}");
            let (s, back) = members(&env, Some(&otto), &g, &q).await;
            assert_eq!(s, StatusCode::OK, "{back}");
            let mut back = users(&back);
            back.reverse();
            assert_eq!(&back, previous, "prevCursor leads back");
        } else {
            assert!(page["page"].get("prevCursor").is_none(), "{page}");
        }
        walked.extend(items.iter().cloned());
        pages.push(items);
        match page["page"]["nextCursor"].as_str() {
            Some(next) => query = format!("?limit=2&cursor={next}"),
            None => break,
        }
    }
    assert_eq!(walked, shown, "every shown member once, in order");
    assert_eq!(pages.len(), 2, "no empty trailing page");
}
