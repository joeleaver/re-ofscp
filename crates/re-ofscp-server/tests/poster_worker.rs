//! The poster worker and the server's side of it (src/media/poster/;
//! docs/decisions/0039 *The worker*): the real binary decodes an H.264
//! MP4, and whatever a worker does wrong (hang, flood, garble, fail,
//! overrun its caps) the answer is no frame, promptly.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use bytes::Bytes;
use re_ofscp_server::media::poster::process::{LIMITS, ProcessPoster};
use re_ofscp_server::media::poster::worker::{self, Limits};
use re_ofscp_server::media::poster::{PosterDecoder, wire};

mod common;

use common::web::capture_logs;

const H264: &[u8] = include_bytes!("fixtures/media/clip-h264.mp4");
const MPEG4: &[u8] = include_bytes!("fixtures/media/clip.mp4");
const WEBM: &[u8] = include_bytes!("fixtures/media/clip.webm");

const BIN: &str = env!("CARGO_BIN_EXE_re-ofscp");

/// One of the misbehaving stand-in workers in `fixtures/poster`.
fn script(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/poster")
        .join(name)
}

async fn frame_of(poster: &ProcessPoster, mime: &str, video: &'static [u8]) -> Option<(u32, u32)> {
    poster
        .first_frame(mime, Bytes::from_static(video))
        .await
        .map(|f| (f.width(), f.height()))
}

/// Run the real worker by hand with `limits` on `video`: its exit status
/// and its stdout.
fn run_worker(limits: Limits, video: &[u8]) -> (Option<i32>, Vec<u8>) {
    let mut child = Command::new(BIN)
        .arg(worker::FLAG)
        .args(limits.to_args())
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // A worker that refuses early closes its stdin; that is not an error
    // here.
    let _ = child.stdin.take().unwrap().write_all(video);
    let out = child.wait_with_output().unwrap();
    (out.status.code(), out.stdout)
}

#[tokio::test]
async fn the_worker_decodes_an_h264_mp4_to_a_thumbnail_sized_frame() {
    let poster = ProcessPoster::new(BIN);
    assert!(poster.covers("video/mp4") && poster.covers("video/quicktime"));
    // 640 × 360, shrunk to fit 480 × 480.
    assert_eq!(frame_of(&poster, "video/mp4", H264).await, Some((480, 270)));
    // QuickTime is read the same way.
    assert_eq!(
        frame_of(&poster, "video/quicktime", H264).await,
        Some((480, 270))
    );
}

#[tokio::test]
async fn other_codecs_containers_and_garbage_give_no_frame() {
    let poster = ProcessPoster::new(BIN);
    // MPEG-4 Part 2 in MP4: the worker runs and finds no H.264 track.
    assert_eq!(frame_of(&poster, "video/mp4", MPEG4).await, None);
    // WebM is not covered at all, so no worker runs.
    assert!(!poster.covers("video/webm"));
    assert_eq!(frame_of(&poster, "video/webm", WEBM).await, None);
    assert_eq!(frame_of(&poster, "video/mp4", b"garbage").await, None);
    assert_eq!(
        frame_of(&poster, "video/mp4", &H264[..H264.len() / 2]).await,
        None
    );
}

#[tokio::test]
async fn a_video_over_the_input_cap_is_not_sent() {
    let small = Limits {
        max_input: 1000,
        ..LIMITS
    };
    let poster = ProcessPoster::new(BIN).with_limits(small);
    assert_eq!(frame_of(&poster, "video/mp4", H264).await, None);
}

#[test]
fn the_worker_refuses_input_over_its_own_cap() {
    let small = Limits {
        max_input: 1000,
        ..LIMITS
    };
    let (status, out) = run_worker(small, H264);
    assert_eq!(status, Some(worker::EXIT_TOO_LARGE));
    assert!(out.is_empty());
    // At its cap exactly, it reads it all and answers.
    let exact = Limits {
        max_input: H264.len() as u64,
        ..LIMITS
    };
    let (status, out) = run_worker(exact, H264);
    assert_eq!(status, Some(worker::EXIT_REPLIED));
    let frame = wire::decode(&out).unwrap().unwrap();
    assert_eq!((frame.width(), frame.height()), (480, 270));
}

#[test]
fn the_worker_is_held_to_its_memory_cap() {
    // With room, a frame; with 16 MiB of address space (less than the
    // binary alone maps), none: the worker fails, or the decoder cannot
    // allocate and says so.
    let (status, out) = run_worker(LIMITS, H264);
    assert_eq!(status, Some(worker::EXIT_REPLIED));
    assert!(wire::decode(&out).unwrap().is_some());
    let tight = Limits {
        max_memory: 16 * 1024 * 1024,
        ..LIMITS
    };
    let (status, out) = run_worker(tight, H264);
    // The limits themselves were set: it is the cap that stopped it.
    assert_ne!(status, Some(worker::EXIT_LIMITS));
    let frame = (status == Some(worker::EXIT_REPLIED))
        .then(|| wire::decode(&out).ok().flatten())
        .flatten();
    assert!(frame.is_none(), "{status:?}");
}

#[test]
fn the_worker_refuses_bad_arguments() {
    let out = Command::new(BIN)
        .args([worker::FLAG, "1", "2"])
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(worker::EXIT_USAGE));
    assert!(out.stdout.is_empty());
}

#[tokio::test]
async fn a_worker_that_hangs_is_killed_at_the_timeout() {
    // A copy of the stand-in, in a directory of its own, so that the pid
    // it writes beside itself is this run's. `cp` makes the copy so that
    // no descriptor open for writing it is in this process, where a
    // concurrent spawn could inherit it and make running it fail with
    // ETXTBSY.
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("poster-hangs-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let hangs = dir.join("hangs.sh");
    let pid_file = dir.join("hangs.sh.pid");
    let _ = std::fs::remove_file(&pid_file);
    let copied = Command::new("cp")
        .arg(script("hangs.sh"))
        .arg(&hangs)
        .status()
        .unwrap();
    assert!(copied.success());

    let poster = ProcessPoster::new(&hangs).with_timeout(Duration::from_millis(500));
    let started = Instant::now();
    assert_eq!(frame_of(&poster, "video/mp4", H264).await, None);
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(500), "{took:?}");
    assert!(took < Duration::from_secs(10), "{took:?}");

    // It ran, and it is gone: killed and reaped (a zombie would still
    // have its /proc entry).
    let pid = std::fs::read_to_string(&pid_file).unwrap();
    let pid: u32 = pid.trim().parse().unwrap();
    assert!(
        !PathBuf::from(format!("/proc/{pid}")).exists(),
        "worker {pid} still exists"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn a_worker_that_misbehaves_gives_no_frame() {
    for name in ["floods.sh", "garbles.sh", "fails.sh"] {
        let poster = ProcessPoster::new(script(name)).with_timeout(Duration::from_secs(10));
        let started = Instant::now();
        assert_eq!(frame_of(&poster, "video/mp4", H264).await, None, "{name}");
        // Refused on what it said, not left to the timeout.
        assert!(started.elapsed() < Duration::from_secs(5), "{name}");
    }
    let missing = ProcessPoster::new(script("no-such-worker"));
    assert_eq!(frame_of(&missing, "video/mp4", H264).await, None);
}

/// Put the stand-in at `to`: written apart and copied into place by
/// `cp`, so no descriptor open for writing it is in this process (see
/// the hang test).
fn place(script_text: &str, to: &std::path::Path) {
    let src = to.with_extension("src");
    std::fs::write(&src, script_text).unwrap();
    std::fs::set_permissions(&src, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let copied = Command::new("cp").arg(&src).arg(to).status().unwrap();
    assert!(copied.success());
}

/// After a worker could not start, none is started until the hold-off
/// is over; then one is tried again. A worker that starts ends the
/// outage, so the next failure is a new outage, warned about again.
#[tokio::test]
async fn a_worker_that_could_not_start_is_tried_again_after_the_hold_off() {
    let (logs, _guard) = capture_logs();
    let dir = tempfile::tempdir().unwrap();
    let worker = dir.path().join("worker");
    let poster = ProcessPoster::new(&worker).with_retry_after(Duration::from_millis(500));
    assert_eq!(frame_of(&poster, "video/mp4", H264).await, None);
    let ran = dir.path().join("ran");
    place(
        &format!("#!/bin/sh\n: > '{}'\nexit 1\n", ran.display()),
        &worker,
    );
    assert_eq!(frame_of(&poster, "video/mp4", H264).await, None);
    assert!(!ran.exists(), "started during the hold-off");
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(frame_of(&poster, "video/mp4", H264).await, None);
    assert!(ran.exists(), "not tried again after the hold-off");
    // The real worker, in its place, makes a frame.
    std::fs::remove_file(&worker).unwrap();
    std::os::unix::fs::symlink(BIN, &worker).unwrap();
    assert_eq!(frame_of(&poster, "video/mp4", H264).await, Some((480, 270)));
    // Gone again: a new outage, so a new warning, at once.
    std::fs::remove_file(&worker).unwrap();
    assert_eq!(frame_of(&poster, "video/mp4", H264).await, None);
    let text = logs.text();
    let count = |what: &str| text.lines().filter(|l| l.contains(what)).count();
    assert_eq!(
        count("no poster frames: the worker could not start"),
        2,
        "{text}"
    );
    assert_eq!(count("poster frames: a worker started again"), 1, "{text}");
}
