//! An invite for the role `owner` (spec §5.6, lost-conn/ofscp#55). None can
//! be created; one stored all the same (by hand, say) grants it to no one.

mod common;

use axum::http::StatusCode;
use common::groups::{create_group, env_with_remotes, id, join, local};
use common::invites::{create_invite, redeem, rows_of_group, token, uses};
use common::members::{group_with_policy, roster};
use re_ofscp_server::db::Ql;
use serde_json::json;

#[tokio::test]
async fn a_stored_owner_invite_admits_no_one_and_answers_members() {
    for terms in [json!({}), json!({"maxUses": 1})] {
        let env = env_with_remotes(&[]).await;
        let alice = local(&env, "alice").await;
        let bob = local(&env, "bob").await;
        let mia = local(&env, "mia").await;
        let req = group_with_policy("private", "invite", json!({}));
        let g = id(&create_group(&env, &alice, req).await);
        join(&env, &g, &mia, "member").await;
        let inv = create_invite(&env, &alice, &g, terms.clone()).await;
        let (inv, t) = (id(&inv), token(&inv));
        let q = Ql::new("GroupInvite.filter(.invite_id == ")
            .str(&inv)
            .raw(").update({ role: \"owner\" })");
        env.state.db.execute(&q).await.unwrap();
        let stored = env.state.groups.store.invite(&g, &inv).await.unwrap();
        assert_eq!(stored.unwrap().role, "owner");
        let before = roster(&env, &alice, &g).await;

        let (s, b) = redeem(&env, Some(&bob), &t).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{terms}: {b}");
        assert_eq!(b["errorCode"], "forbidden", "{terms}");
        assert_eq!(roster(&env, &alice, &g).await, before, "{terms}");
        let row = env.state.groups.store.member_row(&g, &bob.id()).await;
        assert_eq!(row.unwrap(), None, "{terms}");
        for (who, role) in [(&mia, "member"), (&alice, "owner")] {
            let (s, b) = redeem(&env, Some(who), &t).await;
            assert_eq!(s, StatusCode::OK, "{terms}: {b}");
            assert_eq!(b["role"], role, "{terms}: {b}");
        }
        assert_eq!(roster(&env, &alice, &g).await, before, "{terms}");
        assert_eq!(uses(&env, &alice, &g, &inv).await, 0, "{terms}");
        assert_eq!(
            rows_of_group(&env, "GroupInviteUse", &g).await,
            0,
            "{terms}"
        );
    }
}
