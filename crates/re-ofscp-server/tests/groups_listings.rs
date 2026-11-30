//! The invite and join-request listings (spec §5.6, §5.7, §7.2;
//! lost-conn/ofscp#44): their order, paging both ways, cursors that outlive
//! the item they were issued at, and what is listed.

mod common;

use axum::http::StatusCode;
use common::groups::{Env, Party, call, create_group, env_with_remotes, id, local};
use common::harness::SIGNED_AT;
use common::members::{group_with_policy, join_http};
use common::{assert_valid, schema};
use re_ofscp_server::groups::MAX_PENDING_REQUESTS_PER_GROUP;
use re_ofscp_server::groups::invite_model;
use re_ofscp_server::groups::invites::MAX_INVITES_PER_GROUP;
use re_ofscp_types::Actor;
use re_ofscp_types::wire::InviteCreateRequest;
use serde_json::{Value, json};

/// The two listings, which page alike.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Listing {
    Invites,
    Requests,
}

const BOTH: [Listing; 2] = [Listing::Invites, Listing::Requests];

impl Listing {
    fn path(self, g: &str) -> String {
        match self {
            Self::Invites => format!("/api/groups/{g}/invites"),
            Self::Requests => format!("/api/groups/{g}/requests"),
        }
    }

    fn schema(self) -> &'static str {
        match self {
            Self::Invites => "invites-page.json",
            Self::Requests => "join-requests-page.json",
        }
    }

    fn time(self) -> &'static str {
        match self {
            Self::Invites => "createdAt",
            Self::Requests => "requestedAt",
        }
    }

    fn cap(self) -> usize {
        match self {
            Self::Invites => MAX_INVITES_PER_GROUP,
            Self::Requests => MAX_PENDING_REQUESTS_PER_GROUP,
        }
    }

    /// Store the `n`th item of `g`, made at `at`; its id.
    async fn add(self, env: &Env, g: &str, n: usize, at: i64) -> String {
        let store = &env.state.groups.store;
        let who = Actor::parse_canonical(&format!("asker{n}@providerb.example")).unwrap();
        match self {
            Self::Invites => {
                let terms = invite_model::terms(&InviteCreateRequest::default(), at).unwrap();
                let token = invite_model::new_token().unwrap();
                let hash = invite_model::token_hash(&token).unwrap();
                let made = store.create_invite(g, &who, &terms, &hash, at).await;
                made.unwrap().id
            }
            Self::Requests => {
                let made = store.create_request(g, &who, None, at).await.unwrap();
                made.unwrap().id
            }
        }
    }

    /// Take `item` off the list through the API (revoke, or deny).
    async fn remove(self, env: &Env, by: &Party, g: &str, item: &str) {
        let (method, path) = match self {
            Self::Invites => ("DELETE", format!("{}/{item}", self.path(g))),
            Self::Requests => ("POST", format!("{}/{item}/deny", self.path(g))),
        };
        let (s, p) = call(env, Some(by), method, &path, None).await;
        assert_eq!(s, StatusCode::NO_CONTENT, "{p}");
    }

    /// A page as `by`; `200` and valid.
    async fn page(self, env: &Env, by: &Party, g: &str, query: &str) -> Page {
        let path = format!("{}{query}", self.path(g));
        let (s, body) = call(env, Some(by), "GET", &path, None).await;
        assert_eq!(s, StatusCode::OK, "{path}: {body}");
        assert_valid(&schema(self.schema()), &body);
        // Present as a string or left out, never null.
        let cursor = |k: &str| body["page"].get(k).map(|c| c.as_str().unwrap().to_owned());
        Page {
            ids: body["items"].as_array().unwrap().iter().map(id).collect(),
            next: cursor("nextCursor"),
            prev: cursor("prevCursor"),
            body,
        }
    }
}

struct Page {
    ids: Vec<String>,
    next: Option<String>,
    prev: Option<String>,
    body: Value,
}

async fn request_group(env: &Env, owner: &Party) -> String {
    id(&create_group(env, owner, group_with_policy("group", "request", json!({}))).await)
}

/// Seven items made in four different seconds, three of them in one; their
/// ids, oldest first (ties by id).
async fn seven(list: Listing, env: &Env, g: &str) -> Vec<String> {
    let now = SIGNED_AT.unix_timestamp();
    let mut made = Vec::new();
    // Not in the order of their times.
    for (n, age) in [20, 0, 10, 10, 30, 10, 20].into_iter().enumerate() {
        let at = now - age;
        made.push((at, list.add(env, g, n, at).await));
    }
    made.sort();
    made.into_iter().map(|(_, id)| id).collect()
}

fn reversed(ids: &[String]) -> Vec<String> {
    ids.iter().rev().cloned().collect()
}

#[tokio::test]
async fn listings_are_ordered_by_time_then_id() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    for list in BOTH {
        let g = request_group(&env, &alice).await;
        let none = list.page(&env, &alice, &g, "").await;
        assert_eq!(none.body, json!({ "items": [], "page": {} }), "{list:?}");

        let oldest_first = seven(list, &env, &g).await;
        let newest_first = reversed(&oldest_first);
        for query in ["", "?direction=backward", "?direction=up"] {
            let p = list.page(&env, &alice, &g, query).await;
            assert_eq!(p.ids, newest_first, "{list:?} {query}");
            assert_eq!(p.body["page"], json!({}), "{list:?} {query}");
        }
        let p = list.page(&env, &alice, &g, "?direction=forward").await;
        assert_eq!(p.ids, oldest_first, "{list:?}");
        let times: Vec<&str> = p.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i[list.time()].as_str().unwrap())
            .collect();
        assert!(times.is_sorted(), "{times:?}");
        // Lenient limits (§7.2).
        for (limit, n) in [("2", 2), ("2.9", 2), ("0", 7), ("x", 7), ("900", 7)] {
            let q = format!("?limit={limit}");
            let p = list.page(&env, &alice, &g, &q).await;
            assert_eq!(p.ids, newest_first[..n], "{list:?} {limit}");
        }
    }
}

#[tokio::test]
async fn listings_page_both_ways() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    for list in BOTH {
        let g = request_group(&env, &alice).await;
        let oldest_first = seven(list, &env, &g).await;
        let newest_first = reversed(&oldest_first);
        for (dir, back, want) in [
            ("backward", "forward", &newest_first),
            ("forward", "backward", &oldest_first),
        ] {
            // Pages of two, cutting through the items of one second.
            let mut seen = Vec::new();
            let mut cursor = String::new();
            loop {
                let q = format!("?limit=2&direction={dir}{cursor}");
                let p = list.page(&env, &alice, &g, &q).await;
                assert_eq!(p.prev.is_some(), !seen.is_empty(), "{list:?} {q}");
                if let Some(prev) = p.prev {
                    // The other way from the page's first item: what came
                    // before it, nearest first.
                    let q = format!("?direction={back}&cursor={prev}");
                    let before = list.page(&env, &alice, &g, &q).await;
                    assert_eq!(before.ids, reversed(&seen), "{list:?} {q}");
                }
                seen.extend(p.ids);
                match p.next {
                    Some(next) => cursor = format!("&cursor={next}"),
                    None => break,
                }
            }
            assert_eq!(&seen, want, "{list:?} {dir}");
        }
    }
}

#[tokio::test]
async fn a_cursor_outlives_the_item_it_was_issued_at() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    for list in BOTH {
        for (dir, back) in [("backward", "forward"), ("forward", "backward")] {
            let g = request_group(&env, &alice).await;
            let mut want = seven(list, &env, &g).await;
            if dir == "backward" {
                want.reverse();
            }
            let q = format!("?limit=3&direction={dir}");
            let first = list.page(&env, &alice, &g, &q).await;
            assert_eq!(first.ids, want[..3]);
            // The item the cursor was issued at goes, and one before it.
            for gone in [&want[2], &want[0]] {
                list.remove(&env, &alice, &g, gone).await;
            }
            let next = first.next.unwrap();
            let q = format!("?limit=3&direction={dir}&cursor={next}");
            let second = list.page(&env, &alice, &g, &q).await;
            assert_eq!(second.ids, want[3..6], "{list:?} {dir}");
            // The item prevCursor marks goes as well.
            list.remove(&env, &alice, &g, &want[3]).await;
            let q = format!("?direction={back}&cursor={}", second.prev.unwrap());
            let before = list.page(&env, &alice, &g, &q).await;
            assert_eq!(before.ids, want[1..2], "{list:?} {dir}");
        }
    }
}

#[tokio::test]
async fn a_cursor_is_valid_only_on_its_own_listing() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let g = request_group(&env, &alice).await;
    let other = request_group(&env, &alice).await;
    for list in BOTH {
        seven(list, &env, &g).await;
    }
    for (list, unlike) in [
        (Listing::Invites, Listing::Requests),
        (Listing::Requests, Listing::Invites),
    ] {
        let p = list.page(&env, &alice, &g, "?limit=1").await;
        let cursor = p.next.unwrap();
        for path in [
            format!("{}?cursor={cursor}", unlike.path(&g)),
            format!("{}?cursor={cursor}", list.path(&other)),
            format!("{}?cursor=bm90LWEtY3Vyc29y", list.path(&g)),
            format!("{}?cursor=!!", list.path(&g)),
        ] {
            let (s, b) = call(&env, Some(&alice), "GET", &path, None).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{path}: {b}");
            assert_eq!(b["errorCode"], json!("bad_request"), "{path}");
        }
    }
}

/// A listing walks every item even where a race or a crash left more than
/// the provider's limit: none is cut off unseen.
#[tokio::test]
async fn listings_skip_nothing_past_the_limit() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let now = SIGNED_AT.unix_timestamp();
    for list in BOTH {
        let g = request_group(&env, &alice).await;
        let total = list.cap() + 2;
        let mut made = Vec::new();
        for n in 0..total {
            let at = now - ((total - n) as i64);
            made.push(list.add(&env, &g, n, at).await);
        }
        let mut seen = Vec::new();
        let mut q = "?limit=100".to_owned();
        loop {
            let p = list.page(&env, &alice, &g, &q).await;
            seen.extend(p.ids);
            match p.next {
                Some(next) => q = format!("?limit=100&cursor={next}"),
                None => break,
            }
        }
        assert_eq!(seen, reversed(&made), "{list:?}");
    }
}

#[tokio::test]
async fn only_pending_requests_are_listed() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let g = request_group(&env, &alice).await;
    let mut made = Vec::new();
    for h in ["bob", "carol", "dave"] {
        let who = local(&env, h).await;
        let (s, r) = join_http(&env, &who, &g, Some(json!({ "message": h }))).await;
        assert_eq!(s, StatusCode::ACCEPTED, "{r}");
        made.push(r);
    }
    for (r, verb) in [(&made[0], "approve"), (&made[1], "deny")] {
        let path = format!("/api/groups/{g}/requests/{}/{verb}", id(r));
        let (s, b) = call(&env, Some(&alice), "POST", &path, None).await;
        assert!(s.is_success(), "{verb}: {b}");
    }
    let p = Listing::Requests.page(&env, &alice, &g, "").await;
    assert_eq!(p.body["items"], json!([made[2]]));
    assert_eq!(p.body["items"][0]["state"], json!("pending"));
}
