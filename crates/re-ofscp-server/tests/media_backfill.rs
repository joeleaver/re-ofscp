//! Upgrading from media PR 1 data (docs/decisions/0029 *Upgrading from PR 1
//! data*): `Upload` rows written without `claims`, and reactions whose
//! image is one of this provider's attachment URLs but which have no
//! `UploadUse` row. The backfill must give every such upload `claims` and
//! every such reaction its author's reference before the sweeper or a
//! claim reads them.

mod common;

use common::accounts::Env;
use common::groups::{Party, local};
use common::media::media_env;
use common::media_refs::{HOUR, at, holders, id, media, png, removed, row, served, sweep_at};
use common::messages::{Chan, call, post, public_channel};
use re_ofscp_server::db::{DbError, Ql};
use re_ofscp_server::media::Holder;
use re_ofscp_server::media::backfill::Backfilled;
use re_ofscp_server::media::rows::LIVE;
use serde_json::{Value, json};

/// Rewrite upload `att`'s row as media PR 1 wrote it: no `claims`, and a
/// `sweep_at` a day after it was made, which PR 1 never cleared.
async fn as_pr1(env: &Env, att: &Value) {
    let find = Ql::new("Upload.filter(.upload_id == ")
        .str(id(att))
        .raw(")");
    let r = env.state.db.fetch::<Value>(&find).await.unwrap().remove(0);
    let r = r.data;
    let s = |k: &str| r[k].as_str().unwrap().to_owned();
    let n = |k: &str| r[k].as_i64().unwrap();
    let del = Ql::new("Upload.filter(.upload_id == ")
        .str(id(att))
        .raw(").delete()");
    env.state.db.execute(&del).await.unwrap();
    let create = Ql::new("Upload.create({ upload_id: ")
        .str(&s("upload_id"))
        .raw(", uploader: ")
        .str(&s("uploader"))
        .raw(", target: ")
        .str(&s("target"))
        .raw(", local: ")
        .bool(r["local"].as_bool().unwrap())
        .raw(", doc: ")
        .str(&s("doc"))
        .raw(", state: ")
        .str(&s("state"))
        .raw(", bytes: ")
        .int(n("bytes"))
        .raw(", sweep_at: ")
        .int(n("created_at") + 24 * HOUR)
        .raw(", created_at: ")
        .int(n("created_at"))
        .raw(" })");
    env.state.db.write_one_object(&create).await.unwrap();
}

/// A reaction as media PR 1 stored one: by `by` on message `m`, with
/// `image`, and no use row. Its id.
async fn pr1_reaction(env: &Env, chan: &Chan, m: &str, by: &Party, n: i64, image: &str) -> String {
    let reaction_id = format!("rct_pr1{n}");
    let key = format!("k{n}");
    let q = Ql::new("Reaction.create({ key: ")
        .str(&format!("{m} {} {key}", by.actor))
        .raw(", rpos: ")
        .str(&format!("{m}:{}", 1000 + n))
        .raw(", reaction_id: ")
        .str(&reaction_id)
        .raw(", message_id: ")
        .str(m)
        .raw(", channel_id: ")
        .str(&chan.c)
        .raw(", group_id: ")
        .str(&chan.g)
        .raw(", author: ")
        .str(&by.actor)
        .raw(", rkey: ")
        .str(&key)
        .raw(", unicode: \"\", image: ")
        .str(image)
        .raw(", created_at: ")
        .unix_seconds(at(env, 60))
        .raw(" })");
    env.state.db.write_one_object(&q).await.unwrap();
    reaction_id
}

fn url(att: &Value) -> &str {
    att["url"].as_str().unwrap()
}

/// The `claimed_at` of every use row of upload `upload_id`.
async fn claimed_at(env: &Env, upload_id: &str) -> Vec<i64> {
    let q = Ql::new("UploadUse.filter(.upload_id == ")
        .str(upload_id)
        .raw(")");
    let mut out: Vec<i64> = env
        .state
        .db
        .fetch::<Value>(&q)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.data["claimed_at"].as_i64().unwrap())
        .collect();
    out.sort_unstable();
    out
}

/// A provider upgraded from PR 1: alice's message, her upload she reacted
/// with, bob's upload she also reacted with, and an upload of hers nothing
/// uses, all written as PR 1 wrote them.
struct Pr1 {
    env: Env,
    /// The channel log the reactions are in.
    scope: String,
    mine: Value,
    bobs: Value,
    lone: Value,
    reaction: String,
}

async fn pr1_provider() -> Pr1 {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let chan = public_channel(&env, &alice).await;
    let m = post(
        &env,
        &alice,
        &chan,
        json!({"content": {"mime": "text/plain", "text": "hi"}}),
    )
    .await;
    let mine = png(&env, &alice, "mine.png").await;
    let bobs = png(&env, &bob, "bobs.png").await;
    let lone = png(&env, &alice, "lone.png").await;
    for att in [&mine, &bobs, &lone] {
        as_pr1(&env, att).await;
    }
    let reaction = pr1_reaction(&env, &chan, id(&m), &alice, 1, url(&mine)).await;
    pr1_reaction(&env, &chan, id(&m), &alice, 2, url(&bobs)).await;
    Pr1 {
        env,
        scope: chan.c.clone(),
        mine,
        bobs,
        lone,
        reaction,
    }
}

#[tokio::test]
async fn pr1_rows_are_made_whole_and_only_the_authors_own_image_is_kept() {
    let Pr1 {
        env,
        mine,
        bobs,
        lone,
        reaction,
        ..
    } = pr1_provider().await;
    // As PR 1 left it, an upload row cannot be read as a reference.
    let unread = media(&env).rows().upload_row(id(&mine)).await;
    assert!(matches!(unread, Err(DbError::Decode(_))), "{unread:?}");

    at(&env, 120);
    let done = media(&env).backfill().await.unwrap();
    assert_eq!(
        done,
        Backfilled {
            reactions: 1,
            uploads: 3
        }
    );
    for att in [&mine, &bobs, &lone] {
        assert_eq!(row(&env, id(att)).await.unwrap().claims, 0);
    }
    // The reaction holds its author's own upload; someone else's upload is
    // only a URL (§5.8 *Revocation*), and nothing holds the lone one.
    assert_eq!(holders(&env, id(&mine)).await, [format!("r {reaction}")]);
    assert!(holders(&env, id(&bobs)).await.is_empty());
    assert!(holders(&env, id(&lone)).await.is_empty());

    // Running it again is a no-op: nothing written, the use not refreshed.
    let before = claimed_at(&env, id(&mine)).await;
    at(&env, 180);
    assert_eq!(media(&env).backfill().await.unwrap(), Backfilled::default());
    assert_eq!(claimed_at(&env, id(&mine)).await, before);
    assert_eq!(holders(&env, id(&mine)).await, [format!("r {reaction}")]);

    // The sweeper gets through the old rows, all due: the unheld ones go,
    // the reaction's image stays.
    let swept = sweep_at(&env, 25 * HOUR).await;
    assert_eq!((swept.visited, swept.removed), (3, 2), "{swept:?}");
    assert!(removed(&env, &lone).await);
    assert!(removed(&env, &bobs).await);
    assert!(served(&env, &mine).await);

    // Its use (made by the backfill, long stale by now) was checked
    // against the reaction, which still holds it: kept, and not visited
    // again.
    let kept = row(&env, id(&mine)).await.unwrap();
    assert_eq!((kept.state.as_str(), kept.sweep_at), (LIVE, 0));
    assert_eq!(sweep_at(&env, 50 * HOUR).await.visited, 0);
    assert!(served(&env, &mine).await);
}

#[tokio::test]
async fn the_first_sweep_makes_pr1_rows_whole_before_it_visits_them() {
    let Pr1 {
        env,
        mine,
        bobs,
        lone,
        reaction,
        ..
    } = pr1_provider().await;
    // No backfill called: the sweeper's own pass runs it first, rather
    // than stopping at a row it cannot read.
    let swept = sweep_at(&env, 25 * HOUR).await;
    assert_eq!((swept.visited, swept.removed), (3, 2), "{swept:?}");
    assert!(removed(&env, &lone).await);
    assert!(removed(&env, &bobs).await);
    assert!(served(&env, &mine).await);
    assert_eq!(holders(&env, id(&mine)).await, [format!("r {reaction}")]);
    // And it is not run again.
    assert_eq!(media(&env).backfill().await.unwrap(), Backfilled::default());
}

#[tokio::test]
async fn a_request_meeting_pr1_rows_makes_them_whole_first() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let chan = public_channel(&env, &alice).await;
    let m = post(
        &env,
        &alice,
        &chan,
        json!({"content": {"mime": "text/plain", "text": "hi"}}),
    )
    .await;
    let mine = png(&env, &alice, "mine.png").await;
    as_pr1(&env, &mine).await;

    // A new reaction with the PR 1 upload claims it like any other.
    let body = json!({ "image": url(&mine) });
    let (s, r) = call(
        &env,
        Some(&alice),
        "PUT",
        &chan.reaction(id(&m), "pic"),
        Some(body),
    )
    .await;
    assert!(s.is_success(), "{s} {r}");
    let claimed = row(&env, id(&mine)).await.unwrap();
    assert_eq!(claimed.claims, 1);
    assert_eq!(holders(&env, id(&mine)).await, [format!("r {}", id(&r))]);
}

/// An `Upload` row that step 3 cannot read: an id and nothing else.
const UNREADABLE: &str = "upl_unreadable";

async fn write_unreadable(env: &Env, delete: bool) {
    let q = Ql::new("Upload");
    let q = if delete {
        q.raw(".filter(.upload_id == ")
            .str(UNREADABLE)
            .raw(").delete()")
    } else {
        q.raw(".create({ upload_id: ").str(UNREADABLE).raw(" })")
    };
    env.state.db.execute(&q).await.unwrap();
}

#[tokio::test]
async fn a_failed_backfill_is_retried_in_the_background_after_its_backoff() {
    let (env, _) = media_env(&[]).await;
    let m = media(&env);
    write_unreadable(&env, false).await;

    at(&env, 0);
    let failed = m.run_backfill().await;
    assert!(matches!(failed, Err(DbError::Decode(_))), "{failed:?}");
    // A request does not run it again: it is refused at once (503), and
    // so is everything that waits on it.
    let refused = m.ready().await;
    assert!(
        matches!(refused, Err(DbError::Unavailable(_))),
        "{refused:?}"
    );
    let hosted = m.hosted("upl_anything").await;
    assert!(matches!(hosted, Err(DbError::Unavailable(_))), "{hosted:?}");

    // Mended, but the background waits out its backoff of a minute.
    write_unreadable(&env, true).await;
    at(&env, 59);
    let early = m.run_backfill().await;
    assert!(matches!(early, Err(DbError::Unavailable(_))), "{early:?}");
    assert!(matches!(m.ready().await, Err(DbError::Unavailable(_))));

    at(&env, 60);
    m.run_backfill().await.unwrap();
    m.ready().await.unwrap();
    assert!(m.hosted("upl_anything").await.unwrap().is_none());
}

#[tokio::test]
async fn a_second_failure_doubles_the_backoff() {
    let (env, _) = media_env(&[]).await;
    let m = media(&env);
    write_unreadable(&env, false).await;
    at(&env, 0);
    assert!(m.run_backfill().await.is_err());
    at(&env, 60);
    let again = m.run_backfill().await;
    assert!(matches!(again, Err(DbError::Decode(_))), "{again:?}");

    write_unreadable(&env, true).await;
    at(&env, 60 + 119);
    assert!(matches!(
        m.run_backfill().await,
        Err(DbError::Unavailable(_))
    ));
    at(&env, 60 + 120);
    m.run_backfill().await.unwrap();
}

#[tokio::test]
async fn releasing_a_pr1_holder_makes_its_rows_whole_first() {
    let Pr1 {
        env,
        mine,
        reaction,
        scope,
        ..
    } = pr1_provider().await;
    // No backfill run: the release waits on it, so the reaction's use row
    // exists to be released, and the upload has `claims` to bump.
    let now = at(&env, 120);
    let holder = Holder::Reaction {
        id: &reaction,
        scope: &scope,
    };
    media(&env).release_holder(holder, &[], now).await.unwrap();
    let released = row(&env, id(&mine)).await.unwrap();
    assert_eq!((released.claims, released.sweep_at), (1, now));
}

#[tokio::test]
async fn releasing_a_pr1_scope_makes_its_rows_whole_first() {
    let Pr1 {
        env, mine, scope, ..
    } = pr1_provider().await;
    let now = at(&env, 120);
    media(&env).release_scope(&scope, now).await.unwrap();
    let released = row(&env, id(&mine)).await.unwrap();
    assert_eq!((released.claims, released.sweep_at), (1, now));
}

#[tokio::test]
async fn settling_claims_leaves_an_upload_that_has_them_alone() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let att = png(&env, &alice, "mine.png").await;
    let m = media(&env);
    // Make it claimed, as a message holding it would.
    let before = row(&env, id(&att)).await.unwrap();
    assert!(
        m.rows()
            .swap_claims(id(&att), before.claims, None, None)
            .await
            .unwrap()
    );
    let claimed = row(&env, id(&att)).await.unwrap();
    assert_eq!(claimed.claims, before.claims + 1);

    assert!(!m.settle_claims(id(&att)).await.unwrap());
    assert_eq!(row(&env, id(&att)).await.unwrap(), claimed);
    // And a row that is gone is not made.
    assert!(!m.settle_claims("upl_gone").await.unwrap());
    assert!(row(&env, "upl_gone").await.is_none());
}
