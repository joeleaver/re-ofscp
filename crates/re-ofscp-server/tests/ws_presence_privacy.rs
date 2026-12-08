//! Real-time presence filtered per viewer (spec §7.5 *Privacy-filtered
//! fan-out*, §6.1; docs/decisions/0037), on a real rhypedb-server: every
//! `presence.update` follows the subject's presence visibility, its allow
//! and deny lists, and shared groups, as the REST presence endpoint does
//! for the same viewer; a privacy or membership change re-sends what each
//! subscriber may now see, including every way shared membership ends
//! (leaving, being removed, the group's deletion); remote viewers
//! subscribe by their full actor.

mod common;

use common::groups::{call, create_group, env_with_remotes, group_body, id, join, local, remote};
use common::presence::{
    QUIET, connect, error, event, hidden, put_privacy, rest_presence, serve_env, subscribe,
    update_of,
};
use serde_json::json;

const ALICE: &str = "alice@providera.com";

#[tokio::test]
async fn each_viewer_gets_what_the_lists_let_them_see() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let dave = local(&env, "dave").await;
    put_privacy(
        &env,
        &alice,
        json!({"presenceVisibility": "nobody", "allowList": ["bob@providera.com"]}),
    )
    .await;
    let addr = serve_env(&env).await;
    let mut a = connect(addr, &alice).await;
    let mut b = connect(addr, &bob).await;
    let mut d = connect(addr, &dave).await;
    let online = json!({"availability": "online", "metadata": []});
    assert_eq!(subscribe(&mut b, &[ALICE]).await[0], online);
    assert_eq!(subscribe(&mut d, &[ALICE]).await, [hidden()]);
    // The subject always sees their own.
    assert_eq!(subscribe(&mut a, &[ALICE]).await[0], online);

    a.command(
        "presence.set",
        json!({"availability": "dnd", "status": "busy"}),
    )
    .await;
    let dnd = json!({"availability": "dnd", "status": "busy", "metadata": []});
    assert_eq!(update_of(&mut b, ALICE).await, dnd);
    assert_eq!(update_of(&mut a, ALICE).await, dnd);
    // Dave's view did not change: still the uniform offline, so nothing.
    assert!(d.silent_for(QUIET).await);
    for (viewer, sees) in [(&bob, &dnd), (&dave, &hidden())] {
        assert_eq!(&rest_presence(&env, viewer, "alice").await, sees);
    }

    // A privacy change re-sends what each viewer may now see: bob, now
    // denied, sees offline; dave, now admitted, the real presence.
    put_privacy(
        &env,
        &alice,
        json!({"presenceVisibility": "public", "allowList": [], "denyList": ["bob@providera.com"]}),
    )
    .await;
    assert_eq!(update_of(&mut b, ALICE).await, hidden());
    assert_eq!(update_of(&mut d, ALICE).await, dnd);
    assert!(a.silent_for(QUIET).await);
    for (viewer, sees) in [(&bob, &hidden()), (&dave, &dnd), (&alice, &dnd)] {
        assert_eq!(&rest_presence(&env, viewer, "alice").await, sees);
    }

    // Denied, bob sees no change at all, even going offline.
    drop(a);
    let off = update_of(&mut d, ALICE).await;
    assert_eq!(off["availability"], "offline");
    assert!(off["lastSeen"].is_string(), "{off}");
    assert!(b.silent_for(QUIET).await);
    assert_eq!(rest_presence(&env, &bob, "alice").await, hidden());
}

#[tokio::test]
async fn shared_groups_follow_membership_changes() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let erin = local(&env, "erin").await;
    // `sharedGroups` is the default presence visibility.
    let gid = id(&create_group(&env, &alice, group_body("G", "public")).await);
    let addr = serve_env(&env).await;
    let _a = connect(addr, &alice).await;
    let mut e = connect(addr, &erin).await;
    assert_eq!(subscribe(&mut e, &[ALICE]).await, [hidden()]);

    // Erin joins a group alice is in: she may see alice now, and is told.
    // Her own `groups.updated` for the join comes too, in either order.
    join(&env, &gid, &erin, "member").await;
    let online = json!({"availability": "online", "metadata": []});
    let (first, second) = (event(&mut e).await, event(&mut e).await);
    let shown = [first, second]
        .into_iter()
        .filter(|ev| ev["type"] != "groups.updated")
        .collect::<Vec<_>>();
    assert_eq!(shown.len(), 1, "{shown:?}");
    assert_eq!(shown[0]["type"], "presence.update", "{shown:?}");
    assert_eq!(shown[0]["data"]["user"], ALICE);
    assert_eq!(shown[0]["data"]["presence"], online);
    assert_eq!(rest_presence(&env, &erin, "alice").await, online);
}

/// How alice and erin stop sharing their one group.
#[derive(Debug, Clone, Copy)]
enum Parting {
    ErinLeaves,
    AliceRemovesErin,
    AliceDeletesTheGroup,
}

/// Alice (`sharedGroups`, the default) and erin share only one group;
/// erin is subscribed to alice and sees her online. When they stop
/// sharing it, erin is sent the hidden presence at once, not at the next
/// periodic re-check (minutes away under the default config).
async fn losing_the_shared_group(parting: Parting) {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let erin = local(&env, "erin").await;
    let gid = id(&create_group(&env, &alice, group_body("G", "public")).await);
    join(&env, &gid, &erin, "member").await;
    let addr = serve_env(&env).await;
    let _a = connect(addr, &alice).await;
    let mut e = connect(addr, &erin).await;
    let online = json!({"availability": "online", "metadata": []});
    assert_eq!(subscribe(&mut e, &[ALICE]).await, [online]);

    let (by, method, path) = match parting {
        Parting::ErinLeaves => (&erin, "POST", format!("/api/groups/{gid}/leave")),
        Parting::AliceRemovesErin => (
            &alice,
            "DELETE",
            format!("/api/groups/{gid}/members/erin@providera.com"),
        ),
        Parting::AliceDeletesTheGroup => (&alice, "DELETE", format!("/api/groups/{gid}")),
    };
    let (status, body) = call(&env, Some(by), method, &path, None).await;
    assert!(status.is_success(), "{parting:?}: {status} {body}");
    // Erin's own group-list events come too; the presence is what counts.
    let shown = e.next_of("presence.update").await;
    assert_eq!(shown["data"]["user"], ALICE, "{parting:?}");
    assert_eq!(shown["data"]["presence"], hidden(), "{parting:?}");
    assert_eq!(rest_presence(&env, &erin, "alice").await, hidden());
}

#[tokio::test]
async fn leaving_the_shared_group_hides_presence_at_once() {
    losing_the_shared_group(Parting::ErinLeaves).await;
}

#[tokio::test]
async fn being_removed_from_the_shared_group_hides_presence_at_once() {
    losing_the_shared_group(Parting::AliceRemovesErin).await;
}

#[tokio::test]
async fn the_shared_group_being_deleted_hides_presence_at_once() {
    losing_the_shared_group(Parting::AliceDeletesTheGroup).await;
}

#[tokio::test]
async fn remote_viewers_are_their_full_actor() {
    let rbob = remote("bob", "providerb.com");
    let env = env_with_remotes(&[&rbob]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    // Only local bob is admitted; remote bob@providerb.com is another
    // person (security requirement 1).
    put_privacy(
        &env,
        &alice,
        json!({"presenceVisibility": "nobody", "allowList": ["bob@providera.com"]}),
    )
    .await;
    let addr = serve_env(&env).await;
    let _a = connect(addr, &alice).await;
    let mut local_bob = connect(addr, &bob).await;
    let mut remote_bob = connect(addr, &rbob).await;
    let online = json!({"availability": "online", "metadata": []});
    assert_eq!(subscribe(&mut local_bob, &[ALICE]).await[0], online);
    assert_eq!(subscribe(&mut remote_bob, &[ALICE]).await, [hidden()]);

    // Admitting the remote actor by name, and denying the local one.
    put_privacy(
        &env,
        &alice,
        json!({
            "presenceVisibility": "authenticated",
            "allowList": [],
            "denyList": ["bob@providera.com"],
        }),
    )
    .await;
    assert_eq!(update_of(&mut remote_bob, ALICE).await, online);
    assert_eq!(update_of(&mut local_bob, ALICE).await, hidden());

    // A remote actor has no presence here to set.
    let cmd = remote_bob
        .command("presence.set", json!({"availability": "away"}))
        .await;
    assert_eq!(error(&mut remote_bob, &cmd).await["code"], "forbidden");
    // Nor does this provider serve its presence: it is not hosted here.
    let cmd = local_bob
        .command(
            "presence.subscribe",
            json!({"users": ["bob@providerb.com"]}),
        )
        .await;
    assert_eq!(error(&mut local_bob, &cmd).await["code"], "not_found");
}
