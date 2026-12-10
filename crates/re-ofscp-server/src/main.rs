use anyhow::Context;
use re_ofscp_server::{AppState, Config, router, shutdown};
use tracing_subscriber::EnvFilter;

/// How long startup waits for the replay ledger and the federation policy
/// before serving (both keep retrying in the background after that).
const STARTUP_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

fn main() -> anyhow::Result<()> {
    // Run again as the poster-frame worker (docs/decisions/0039), this
    // binary is that and nothing else: no runtime, logging or config.
    if let Some(status) = re_ofscp_server::media::poster::worker::run_if_asked() {
        std::process::exit(status);
    }
    serve()
}

#[tokio::main]
async fn serve() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .json()
        .init();

    let config = Config::from_env().context("loading configuration")?;
    let listener = tokio::net::TcpListener::bind(config.bind)
        .await
        .with_context(|| format!("binding {}", config.bind))?;
    tracing::info!(domain = %config.domain, bind = %config.bind, "re-ofscp listening");

    if !config.outbound_allow_hosts.is_empty() {
        let hosts: Vec<&str> = config
            .outbound_allow_hosts
            .iter()
            .map(|a| a.as_str())
            .collect();
        tracing::warn!(
            hosts = %hosts.join(","),
            "OUTBOUND_ALLOW_HOSTS is set: these peers may be on internal addresses"
        );
    }
    // Local accounts' keys come from rhypedb; remote signers' keys are
    // fetched through the SSRF-safe outbound client (docs/decisions/0006).
    let state = AppState::builder(config)
        .build()
        .context("building application state")?;
    // The managed database may not be listening yet. The replay restore
    // retries until it loads (ending the warm-up then) and the federation
    // policy load likewise; serving waits for both, together, up to
    // STARTUP_WAIT, then starts while they keep trying.
    let deadline = tokio::time::Instant::now() + STARTUP_WAIT;
    let (restored_tx, restored_rx) = tokio::sync::oneshot::channel();
    let replay = tokio::spawn(state.clone().maintain_replay(restored_tx));
    let stop_replay = replay.abort_handle();
    // A panic after startup stopped waiting would otherwise go unlogged.
    tokio::spawn(async move {
        if let Err(e) = replay.await
            && e.is_panic()
        {
            tracing::error!(
                error = %e,
                "replay maintenance panicked: the ledger purge has stopped, and an \
                 unfinished restore leaves the warm-up to run its course"
            );
        }
    });
    let wait_replay = async {
        match tokio::time::timeout_at(deadline, restored_rx).await {
            // The outcome is logged by the restore itself.
            Ok(Ok(_)) => {}
            Ok(Err(_)) => tracing::error!(
                "replay restore task ended without a result; signed requests get 503 \
                 for one skew window"
            ),
            Err(_) => tracing::warn!(
                "replay ledger not restored yet; serving in warm-up while the restore retries"
            ),
        }
    };
    // Federation stays refused (503, nothing sent) until the policy loads.
    let load_policy = async {
        match tokio::time::timeout_at(deadline, state.load_federation()).await {
            Ok(Ok(())) => {
                tracing::info!("federation policy loaded");
                None
            }
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "federation policy unavailable at startup; retrying");
                Some(tokio::spawn(state.federation.clone().load_until_loaded()))
            }
            Err(_) => {
                tracing::warn!("federation policy load timed out at startup; retrying");
                Some(tokio::spawn(state.federation.clone().load_until_loaded()))
            }
        }
    };
    // Rows from media PR 1 are made whole before anything uses an upload
    // as a reference (docs/decisions/0029 *Upgrading from PR 1 data*).
    // Requests that need them wait for it briefly and answer 503 while it
    // has not run; the sweeper retries a failed run, backing off
    // (media/ready.rs, which logs how a run went). Serving waits for it
    // too, up to STARTUP_WAIT, while it runs on in its own task.
    let backfill_media = state
        .media
        .clone()
        .map(|media| tokio::spawn(async move { media.run_backfill().await }));
    let wait_media = async {
        let Some(task) = backfill_media else { return };
        match tokio::time::timeout_at(deadline, task).await {
            Ok(Ok(_)) => {}
            // A panic in the task leaves the backfill pending, uncounted:
            // the next use of the media runs it again.
            Ok(Err(e)) => tracing::error!(
                error = %e,
                "making uploads from media PR 1 whole panicked; its next use retries it"
            ),
            Err(_) => {
                tracing::warn!("uploads from media PR 1 not made whole yet; serving while it runs");
            }
        }
    };
    let ((), load_policy, ()) = tokio::join!(wait_replay, load_policy, wait_media);
    if state.admins.enabled() {
        tracing::info!("admin console enabled");
        if state.config.admin_origin.loopback_http {
            tracing::warn!(
                "ADMIN_LOOPBACK_HTTP is on: the admin console also accepts http://{} \
                 (local development only)",
                state.config.admin_origin.authority()
            );
        }
    } else {
        tracing::warn!("ADMIN_SECRET_KEY is not set; the admin API is off");
    }
    if state.push.is_none() {
        tracing::warn!("VAPID_PRIVATE_KEY is not set; Web Push is off");
    }
    if !state.recovery.enabled() {
        tracing::warn!(
            "MAIL_TRANSPORT is not set; password recovery is off (503) and not advertised"
        );
    }
    let purge_sessions = tokio::spawn(
        state
            .admins
            .clone()
            .purge_expired_forever(std::sync::Arc::new(re_ofscp_server::signing::SystemClock)),
    );
    let sweep_groups = tokio::spawn(state.groups.clone().sweep_forever());
    let sweep_guests = tokio::spawn(
        state
            .accounts
            .clone()
            .sweep_guests_forever(std::sync::Arc::new(re_ofscp_server::signing::SystemClock)),
    );
    let sweep_messages = tokio::spawn(state.messages.clone().sweep_forever());
    // Uploads nothing references any more (docs/decisions/0029).
    let sweep_media = state.media.clone().map(|m| tokio::spawn(m.sweep_forever()));
    // Media usage corrected from the uploads (docs/decisions/0029 *Quota*).
    let recount_media = state
        .media
        .clone()
        .map(|media| tokio::spawn(media.recount_forever()));
    // Channels from before message ordinals, numbered in the background
    // (docs/decisions/0022).
    let number_messages = tokio::spawn(state.messages.clone().number_forever());
    // Guest upgrades whose request failed or whose process died part-way
    // (docs/decisions/0032).
    let resume_upgrades = tokio::spawn(re_ofscp_server::upgrade::Upgrades::sweep_forever(
        state.clone(),
    ));
    // Writes that land under an upgraded guest's name (docs/decisions/0032,
    // *Writes that land late*).
    let fence_upgrades = tokio::spawn(re_ofscp_server::upgrade::Upgrades::fence_forever(
        state.clone(),
    ));
    let ws_recheck = tokio::spawn(state.ws.clone().recheck_forever());
    // Known providers' discovery feeds (docs/decisions/0034).
    let peer_feeds = tokio::spawn(state.discover.feeds().clone().refresh_forever());
    // The forwarding unit's monthly egress meter: restored, then written
    // every few seconds (docs/decisions/0028, *Monthly quota*).
    let calls = state.calls.clone();
    let sfu_meter = calls.clone().map(|c| tokio::spawn(c.meter_forever()));
    let hub = state.ws.clone();
    let groups = state.groups.clone();
    let notifications = state.notifications.clone();
    let push = state.push.clone();
    let recovery = state.recovery.clone();
    let fence_state = state.clone();
    let app = router(state);
    let (began_tx, began_rx) = tokio::sync::oneshot::channel();
    let server = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown_signal().await;
        let _ = began_tx.send(tokio::time::Instant::now());
        // Upgraded sockets are not drained by axum: close them first.
        hub.shutdown().await;
    });
    let (ended, began) = shutdown::serve(server.into_future(), began_rx).await;
    // What the forwarding unit sent since the meter's last write, on every
    // way out, the server's failure included: those bytes count toward the
    // month whatever ended the process.
    if let Some(task) = sfu_meter {
        task.abort();
    }
    if let Some(calls) = &calls {
        let flush = async {
            if let Err(e) = calls.flush_meter().await {
                tracing::warn!(error = %e, "writing the sfu egress meter at shutdown failed");
            }
        };
        if !shutdown::wait(began, shutdown::SFU_METER, flush).await {
            tracing::warn!("shutting down with the sfu egress meter not written");
        }
    }
    ended?;
    // Joins and redemptions whose requests are gone (docs/decisions/0020):
    // each is announced or taken back.
    if !shutdown::wait(began, shutdown::JOINS, groups.flush()).await {
        tracing::warn!(
            joins = groups.unfinished(),
            "shutting down with joins not settled"
        );
    }
    // Messages the drained requests queued for their `message` feed
    // entries (docs/decisions/0023), given a bounded time; what is still
    // queued after it is lost, and counted here.
    if !shutdown::wait(began, shutdown::NOTIFICATIONS, notifications.flush()).await {
        tracing::warn!(
            messages = notifications.background().unfinished(),
            "shutting down with messages whose `message` notification entries were not made"
        );
    }
    // The `missedCall` entries of rings that ended as the server stopped
    // (docs/decisions/0028), within the same bound; their pushes are
    // flushed with the others below.
    if let Some(calls) = &calls
        && !shutdown::wait(began, shutdown::NOTIFICATIONS, calls.flush_notices()).await
    {
        tracing::warn!("shutting down with missedCall entries not made");
    }
    // Recovery mail for requests already answered `202` (docs/decisions/0033),
    // given a bounded time; what is not sent is counted here.
    if !shutdown::wait(began, shutdown::MAIL, recovery.idle()).await {
        tracing::warn!(
            requests = recovery.unfinished(),
            "shutting down with recovery requests not finished"
        );
    }
    // The pushes those entries and earlier ones are still owed
    // (docs/decisions/0024), likewise. Ring pushes put off until their
    // callee's rest ends are dropped rather than waited for: their rings
    // end with the process.
    if let Some(push) = push {
        push.stop_delaying();
        if !shutdown::wait(began, shutdown::PUSHES, push.flush()).await {
            tracing::warn!(
                pushes = push.unfinished(),
                "shutting down with pushes not sent"
            );
        }
        // Dead subscriptions whose deletion failed are left to the
        // database: a dead endpoint answers `410` again to the next push.
        push.stop_removing();
    }
    // The fence's last round: the queues just flushed wrote rows naming
    // guests, and the notes of those writes live only in memory. Its
    // background task is stopped first (what it had taken is put back),
    // and so is everything else that writes, then what is noted is fenced,
    // in bounded time. What this does not reach is left in the settling
    // records the fence keeps, for the next process's sweeper.
    fence_upgrades.abort();
    let _ = fence_upgrades.await;
    ws_recheck.abort();
    peer_feeds.abort();
    stop_replay.abort();
    if let Some(task) = load_policy {
        task.abort();
    }
    purge_sessions.abort();
    sweep_groups.abort();
    sweep_guests.abort();
    sweep_messages.abort();
    if let Some(task) = sweep_media {
        task.abort();
    }
    if let Some(task) = recount_media {
        task.abort();
    }
    number_messages.abort();
    resume_upgrades.abort();
    let fence = re_ofscp_server::upgrade::Upgrades::fence_at_shutdown(&fence_state);
    if !shutdown::wait(began, shutdown::FENCE, fence).await {
        tracing::warn!("shutting down with late writes of upgraded guests not fenced");
    }
    Ok(())
}

/// Resolve on Ctrl-C or SIGTERM so in-flight requests drain before exit.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! { () = ctrl_c => {}, () = term => {} }
    tracing::info!("shutting down");
}
