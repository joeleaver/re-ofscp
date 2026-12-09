//! §9.5 *Enforcement* in `sfu` calls end to end (decision 0028, *How it
//! forwards*): the flags the forwarding unit enforces are the call
//! machine's, as the hub writes them into its roster. Real str0m client
//! peers over real WebSockets; a participant mutes itself with
//! `call.update`, a moderator server-mutes and server-deafens through the
//! §9.6 participant route, and the audio stops and resumes accordingly
//! while video keeps flowing; a self-muted presenter's screen audio keeps
//! flowing until a server mute (lost-conn/ofscp#75). An offer sending on too many sections is
//! refused with `bad_request`.

mod common;
#[path = "common/sfu_member.rs"]
#[allow(dead_code)]
mod sfu_member;
#[path = "common/sfu_peer.rs"]
#[allow(dead_code)]
mod sfu_peer;

use std::time::Duration;

use axum::http::StatusCode;
use common::calls::{World, error_for};
use common::groups::{Party, call};
use ofscp_core::wire::SessionId;
use ofscp_core::wire::TrackSource;
use re_ofscp_server::calls::sfu::MAX_SENDING_SECTIONS;
use serde_json::{Value, json};
use sfu_member::{CAM, MIC, Member, hears, run_for, run_until};

const SCREEN: TrackSource = TrackSource::Screen;
const SCREEN_AUDIO: TrackSource = TrackSource::ScreenAudio;

/// Long enough for media already in flight when a flag changed to land.
const LAND: Duration = Duration::from_millis(300);
/// How long a stopped stream is watched.
const HOLD: Duration = Duration::from_millis(700);

/// What member `to` has had from `from`: (audio, video) payloads.
fn got(m: &Member, from: &SessionId) -> (usize, usize) {
    (m.peer.got(from, MIC), m.peer.got(from, CAM))
}

/// Over [`HOLD`], after [`LAND`]: for each `(receiver index, sender)`,
/// whether its audio grew and whether its video grew.
async fn flows(
    call: &str,
    ms: &mut [&mut Member],
    pairs: &[(usize, &SessionId)],
) -> Vec<(bool, bool)> {
    run_for(call, ms, LAND).await;
    let before: Vec<_> = pairs.iter().map(|(i, s)| got(ms[*i], s)).collect();
    run_for(call, ms, HOLD).await;
    pairs
        .iter()
        .zip(before)
        .map(|((i, s), (audio, video))| {
            let (a, v) = got(ms[*i], s);
            (a > audio, v > video)
        })
        .collect()
}

/// Run until each `(receiver index, sender)` hears audio again.
async fn resumes(call: &str, ms: &mut [&mut Member], pairs: &[(usize, &SessionId)]) {
    let before: Vec<_> = pairs.iter().map(|(i, s)| got(ms[*i], s).0).collect();
    run_until(call, ms, |ms| {
        pairs
            .iter()
            .zip(&before)
            .all(|((i, s), b)| got(ms[*i], s).0 > *b)
    })
    .await;
}

/// `who`'s `call.update` with `data`, acknowledged.
async fn update(call: &str, ms: &mut [&mut Member], who: usize, data: Value) {
    let mut body = json!({"call": call});
    if let (Some(b), Some(d)) = (body.as_object_mut(), data.as_object()) {
        b.extend(d.clone());
    }
    let id = ms[who].ws.command("call.update", body).await;
    run_until(call, ms, |ms| ms[who].answered(&id)).await;
}

/// The owner sets `state` on `target` through the §9.6 participant route.
async fn moderate(w: &World, target: &Party, state: Value) {
    let path = w.participant_path(target, "");
    let (s, p) = call(&w.env, Some(&w.alice), "PATCH", &path, Some(state)).await;
    assert_eq!(s, StatusCode::OK, "{p}");
}

#[tokio::test]
async fn mute_server_mute_and_server_deafen_are_enforced_through_the_hub() {
    let w = World::sfu().await;
    let (mut alice, call) = Member::join(&w, &w.alice, "10.4.2.1").await;
    let (mut mia, _) = Member::join(&w, &w.mia, "10.4.2.2").await;
    let (mut max, _) = Member::join(&w, &w.max, "10.4.2.3").await;
    let (a, m, x) = (
        alice.session.clone(),
        mia.session.clone(),
        max.session.clone(),
    );
    let ms = &mut [&mut alice, &mut mia, &mut max];
    run_until(&call, ms, |ms| {
        hears(ms[0], &[&m, &x]) && hears(ms[1], &[&a, &x]) && hears(ms[2], &[&a, &m])
    })
    .await;

    // alice mutes herself: nobody hears her; her video and everyone
    // else's audio still flow.
    update(&call, ms, 0, json!({"muted": true})).await;
    let f = flows(&call, ms, &[(1, &a), (2, &a), (0, &m)]).await;
    assert_eq!(f, vec![(false, true), (false, true), (true, true)], "muted");
    update(&call, ms, 0, json!({"muted": false})).await;
    resumes(&call, ms, &[(1, &a), (2, &a)]).await;

    // The owner server-mutes mia.
    moderate(&w, &w.mia, json!({"serverMuted": true})).await;
    let f = flows(&call, ms, &[(0, &m), (2, &m), (2, &a)]).await;
    assert_eq!(
        f,
        vec![(false, true), (false, true), (true, true)],
        "server-muted"
    );
    moderate(&w, &w.mia, json!({"serverMuted": false})).await;
    resumes(&call, ms, &[(0, &m), (2, &m)]).await;

    // The owner server-deafens max: he hears nobody and nobody hears him,
    // and video still flows both ways.
    moderate(&w, &w.max, json!({"serverDeafened": true})).await;
    let f = flows(&call, ms, &[(2, &a), (2, &m), (0, &x), (1, &a)]).await;
    assert_eq!(
        f,
        vec![(false, true), (false, true), (false, true), (true, true)],
        "server-deafened"
    );
    moderate(&w, &w.max, json!({"serverDeafened": false})).await;
    resumes(&call, ms, &[(2, &a), (2, &m), (0, &x)]).await;
}

/// §9.5 as amended by lost-conn/ofscp#75: `muted` drops only the
/// microphone, so a self-muted presenter's screen audio still reaches the
/// call; a moderator's server mute drops it too.
#[tokio::test]
async fn a_self_muted_presenter_keeps_screen_audio_until_server_muted() {
    let w = World::sfu().await;
    let (mut alice, call) = Member::join(&w, &w.alice, "10.4.4.1").await;
    let (mut mia, _) = Member::join_with(
        &w,
        &w.mia,
        "10.4.4.2",
        json!({"camera": true}),
        &[MIC, CAM, SCREEN, SCREEN_AUDIO],
    )
    .await;
    let m = mia.session.clone();
    let ms = &mut [&mut alice, &mut mia];
    // `call.join` takes no `screen` (§9.3): mia shares once she has joined.
    update(&call, ms, 1, json!({"screen": true})).await;
    run_until(&call, ms, |ms| {
        hears(ms[0], &[&m]) && ms[0].peer.got(&m, SCREEN_AUDIO) > 0
    })
    .await;
    // What alice has had from mia: (microphone, screen audio, screen).
    let had = |ms: &[&mut Member]| {
        let p = &ms[0].peer;
        (p.got(&m, MIC), p.got(&m, SCREEN_AUDIO), p.got(&m, SCREEN))
    };

    update(&call, ms, 1, json!({"muted": true})).await;
    run_for(&call, ms, LAND).await;
    let before = had(ms);
    run_for(&call, ms, HOLD).await;
    let after = had(ms);
    assert_eq!(after.0, before.0, "muted: no microphone");
    assert!(after.1 > before.1, "muted: screen audio still flows");
    assert!(after.2 > before.2, "muted: the screen still flows");

    moderate(&w, &w.mia, json!({"serverMuted": true})).await;
    run_for(&call, ms, LAND).await;
    let before = had(ms);
    run_for(&call, ms, HOLD).await;
    let after = had(ms);
    assert_eq!(after.1, before.1, "server-muted: no screen audio");
    assert!(after.2 > before.2, "server-muted: the screen still flows");
}

#[tokio::test]
async fn an_offer_sending_on_too_many_sections_is_refused() {
    let w = World::sfu().await;
    let (mut alice, call) = Member::join(&w, &w.alice, "10.4.3.1").await;
    run_until(&call, &mut [&mut alice], |ms| ms[0].peer.connected).await;
    let offer = alice.peer.offer(&[MIC; MAX_SENDING_SECTIONS]);
    let id = alice.signal(&call, offer).await;
    let e = error_for(&mut alice.ws, &id).await;
    assert_eq!(e["data"]["code"], "bad_request", "{e}");
}
