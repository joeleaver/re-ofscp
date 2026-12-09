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

// ---- When the worker cannot start (docs/decisions/0039) ----

/// How long the outage tests hold off. Generous, so that a loaded CI
/// host still makes the next call well inside it.
const HOLD_OFF: Duration = Duration::from_secs(2);

/// Longer than [`HOLD_OFF`], with room to spare.
const PAST_HOLD_OFF: Duration = Duration::from_millis(2_600);

const SPAWN_FAILED: &str = "no poster frames: the worker could not start";
const LIMITS_FAILED: &str = "no poster frames: the worker could not set its resource limits";
const STILL_FAILING: &str = "a poster worker still cannot start";
const STARTED_AGAIN: &str = "poster frames: a worker started again";

/// A worker path in a directory of its own, whose program the test
/// swaps: missing (it cannot be spawned), a stand-in script, or the real
/// binary.
struct Slot {
    dir: tempfile::TempDir,
    worker: PathBuf,
}

impl Slot {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let worker = dir.path().join("worker");
        Self { dir, worker }
    }

    /// The file the stand-ins touch when they run.
    fn ran(&self) -> PathBuf {
        self.dir.path().join("ran")
    }

    /// Whether a stand-in ran since the last call, forgetting it.
    fn took_ran(&self) -> bool {
        std::fs::remove_file(self.ran()).is_ok()
    }

    /// Nothing at the worker's path, so spawning it fails.
    fn gone(&self) {
        match std::fs::remove_file(&self.worker) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => panic!("{e}"),
        }
    }

    /// A stand-in that notes it ran and exits with `code`. It uses only
    /// shell builtins: the worker runs with an empty environment.
    fn exits(&self, code: i32) {
        // Removed first, so that `cp` never writes through a link to the
        // real binary.
        self.gone();
        let ran = self.ran();
        place(
            &format!("#!/bin/sh\n: > '{}'\nexit {code}\n", ran.display()),
            &self.worker,
        );
    }

    /// The real worker.
    fn real(&self) {
        self.gone();
        std::os::unix::fs::symlink(BIN, &self.worker).unwrap();
    }

    fn poster(&self, retry_after: Duration) -> ProcessPoster {
        ProcessPoster::new(&self.worker).with_retry_after(retry_after)
    }
}

/// How many captured events at `level` say `message`.
fn logged(text: &str, level: &str, message: &str) -> usize {
    let level = format!("\"level\":\"{level}\"");
    text.lines()
        .filter(|l| l.contains(&level) && l.contains(message))
        .count()
}

/// During the hold-off after a worker could not be spawned, none is
/// started, and the failure is warned about once.
#[tokio::test]
async fn no_worker_is_started_during_the_hold_off() {
    let (logs, _guard) = capture_logs();
    let slot = Slot::new();
    let poster = slot.poster(Duration::from_secs(3600));
    assert_eq!(frame_of(&poster, "video/mp4", H264).await, None);
    slot.exits(1);
    assert_eq!(frame_of(&poster, "video/mp4", H264).await, None);
    assert!(!slot.took_ran(), "started during the hold-off");
    let text = logs.text();
    assert_eq!(logged(&text, "WARN", SPAWN_FAILED), 1, "{text}");
}

/// After the hold-off one worker is tried. If it cannot start either,
/// that is logged at debug, not warned about again, and the hold-off
/// starts over.
#[tokio::test]
async fn a_worker_that_could_not_start_is_tried_again_after_the_hold_off() {
    let (logs, _guard) = capture_logs();
    let slot = Slot::new();
    let poster = slot.poster(HOLD_OFF);
    assert_eq!(frame_of(&poster, "video/mp4", H264).await, None);
    tokio::time::sleep(PAST_HOLD_OFF).await;
    // Tried again, and still missing.
    assert_eq!(frame_of(&poster, "video/mp4", H264).await, None);
    let text = logs.text();
    assert_eq!(logged(&text, "WARN", SPAWN_FAILED), 1, "{text}");
    assert_eq!(logged(&text, "DEBUG", STILL_FAILING), 1, "{text}");
    // The hold-off started over: a worker now in place waits for it.
    slot.exits(1);
    assert_eq!(frame_of(&poster, "video/mp4", H264).await, None);
    assert!(!slot.took_ran(), "started during the renewed hold-off");
    tokio::time::sleep(PAST_HOLD_OFF).await;
    assert_eq!(frame_of(&poster, "video/mp4", H264).await, None);
    assert!(slot.took_ran(), "not tried again after the hold-off");
}

/// A worker that starts and takes its limits ends the outage even when
/// it then fails (here, a bad exit status), so the next failure to start
/// is a new outage, warned about again.
#[tokio::test]
async fn a_worker_that_starts_and_then_fails_ends_the_outage() {
    let (logs, _guard) = capture_logs();
    let slot = Slot::new();
    // No hold-off, so every call starts a worker.
    let poster = slot.poster(Duration::ZERO);
    assert_eq!(frame_of(&poster, "video/mp4", H264).await, None);
    slot.exits(1);
    assert_eq!(frame_of(&poster, "video/mp4", H264).await, None);
    assert!(slot.took_ran());
    slot.gone();
    assert_eq!(frame_of(&poster, "video/mp4", H264).await, None);
    let text = logs.text();
    assert_eq!(logged(&text, "INFO", STARTED_AGAIN), 1, "{text}");
    assert_eq!(logged(&text, "WARN", SPAWN_FAILED), 2, "{text}");
    assert_eq!(logged(&text, "DEBUG", STILL_FAILING), 0, "{text}");
}

/// A worker that starts and replies ends the outage, whether or not it
/// found a frame.
#[tokio::test]
async fn a_worker_that_replies_ends_the_outage() {
    for (video, frame) in [(H264, Some((480, 270))), (b"garbage".as_slice(), None)] {
        let (logs, _guard) = capture_logs();
        let slot = Slot::new();
        let poster = slot.poster(Duration::ZERO);
        assert_eq!(frame_of(&poster, "video/mp4", H264).await, None);
        slot.real();
        assert_eq!(frame_of(&poster, "video/mp4", video).await, frame);
        slot.gone();
        assert_eq!(frame_of(&poster, "video/mp4", H264).await, None);
        let text = logs.text();
        assert_eq!(logged(&text, "INFO", STARTED_AGAIN), 1, "{frame:?}: {text}");
        assert_eq!(logged(&text, "WARN", SPAWN_FAILED), 2, "{frame:?}: {text}");
    }
}

/// A worker that cannot take its limits begins an outage, logged once at
/// error. It started, but did not take its limits, so it does not end the
/// outage either: the next failure is the same outage.
#[tokio::test]
async fn a_worker_that_cannot_take_its_limits_begins_an_outage() {
    let (logs, _guard) = capture_logs();
    let slot = Slot::new();
    let poster = slot.poster(Duration::ZERO);
    slot.exits(worker::EXIT_LIMITS);
    assert_eq!(frame_of(&poster, "video/mp4", H264).await, None);
    assert!(slot.took_ran());
    assert_eq!(frame_of(&poster, "video/mp4", H264).await, None);
    assert!(slot.took_ran());
    slot.gone();
    assert_eq!(frame_of(&poster, "video/mp4", H264).await, None);
    let text = logs.text();
    assert_eq!(logged(&text, "ERROR", LIMITS_FAILED), 1, "{text}");
    assert_eq!(logged(&text, "DEBUG", STILL_FAILING), 2, "{text}");
    assert_eq!(logged(&text, "WARN", SPAWN_FAILED), 0, "{text}");
    assert_eq!(logged(&text, "INFO", STARTED_AGAIN), 0, "{text}");

    // And it holds off the next worker.
    let held = Slot::new();
    let poster = held.poster(Duration::from_secs(3600));
    held.exits(worker::EXIT_LIMITS);
    assert_eq!(frame_of(&poster, "video/mp4", H264).await, None);
    assert!(held.took_ran());
    assert_eq!(frame_of(&poster, "video/mp4", H264).await, None);
    assert!(!held.took_ran(), "started during the hold-off");
}

/// A video over the input cap is refused before any worker is spawned,
/// so it neither begins an outage nor ends one.
#[tokio::test]
async fn a_video_over_the_input_cap_neither_begins_nor_ends_an_outage() {
    let (logs, _guard) = capture_logs();
    let small = Limits {
        max_input: 1000,
        ..LIMITS
    };

    // No outage begins: the next video's worker starts at once.
    let slot = Slot::new();
    let poster = slot.poster(Duration::from_secs(3600)).with_limits(small);
    slot.exits(1);
    assert_eq!(frame_of(&poster, "video/mp4", H264).await, None);
    assert!(!slot.took_ran(), "sent over the cap");
    assert_eq!(frame_of(&poster, "video/mp4", b"garbage").await, None);
    assert!(slot.took_ran(), "held off after a video over the cap");

    // An outage under way goes on: the next failure is not a new one.
    let down = Slot::new();
    let poster = down.poster(Duration::ZERO).with_limits(small);
    assert_eq!(frame_of(&poster, "video/mp4", b"garbage").await, None);
    assert_eq!(frame_of(&poster, "video/mp4", H264).await, None);
    assert_eq!(frame_of(&poster, "video/mp4", b"garbage").await, None);
    let text = logs.text();
    assert_eq!(logged(&text, "WARN", SPAWN_FAILED), 1, "{text}");
    assert_eq!(logged(&text, "DEBUG", STILL_FAILING), 1, "{text}");
    assert_eq!(logged(&text, "INFO", STARTED_AGAIN), 0, "{text}");
}
