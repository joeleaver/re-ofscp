//! [`ProcessPoster`]: poster frames from a worker process
//! (docs/decisions/0039 *The worker*).
//!
//! Each video gets a fresh child: this binary again, with
//! [`worker::FLAG`]. It starts with an empty environment, in `/`, with
//! the video on stdin, the reply on stdout and stderr discarded. The
//! child limits its own memory and CPU time before it reads anything
//! ([`worker::Limits`]); here, the server refuses a video over the input
//! cap without starting one, reads no more than [`wire::MAX_REPLY`]
//! bytes back, and kills the child when it overruns its wall-clock
//! timeout. Whatever goes wrong, the answer is "no frame".

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::{Child, Command};

use super::worker::{self, Limits};
use super::{Frame, ISO_MEDIA_TYPES, PosterDecoder, PosterFuture, wire};

/// How long a worker may run, start to exit.
pub const TIMEOUT: Duration = Duration::from_secs(10);

/// The largest video sent to a worker. A larger one gets no poster frame.
pub const MAX_INPUT: u64 = 64 * 1024 * 1024;

/// A worker's address space: the binary's own mappings, the video, and
/// the decoder's pictures (a frame of 8192 × 8192 is 96 MiB as YUV and
/// 192 MiB as RGB).
pub const MAX_MEMORY: u64 = 1024 * 1024 * 1024;

/// The default limits.
pub const LIMITS: Limits = Limits {
    max_input: MAX_INPUT,
    max_memory: MAX_MEMORY,
    max_cpu_secs: TIMEOUT.as_secs(),
};

/// Why a worker gave no frame.
#[derive(Debug, thiserror::Error)]
enum WorkerError {
    #[error("the video is over the worker's input cap")]
    TooLarge,
    #[error("starting the worker: {0}")]
    Spawn(std::io::Error),
    #[error("the worker took longer than {0:?}")]
    Timeout(Duration),
    #[error("reading the worker's reply: {0}")]
    Read(std::io::Error),
    #[error("the worker's reply is over {} bytes", wire::MAX_REPLY)]
    ReplyTooLarge,
    #[error("the worker could not set its resource limits, so it decoded nothing")]
    Limits,
    #[error("the worker exited with {0}")]
    Exit(ExitStatus),
    #[error("the worker's reply is malformed: {0}")]
    Reply(#[from] wire::WireError),
}

/// Poster frames from H.264 in MP4 or QuickTime, decoded by a worker
/// process (the decoder the server uses).
#[derive(Debug, Clone)]
pub struct ProcessPoster {
    program: PathBuf,
    limits: Limits,
    timeout: Duration,
}

impl ProcessPoster {
    /// Run `program` as the worker, with the default limits. It must be
    /// this crate's `re-ofscp` binary (tests pass
    /// `env!("CARGO_BIN_EXE_re-ofscp")`).
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            limits: LIMITS,
            timeout: TIMEOUT,
        }
    }

    /// Run this process's own executable as the worker; `None` if its
    /// path cannot be found.
    ///
    /// On Linux that is `/proc/self/exe`, which the kernel resolves at
    /// each spawn to the file this process was started from, even if the
    /// path now names a replaced binary. Elsewhere it is the path
    /// [`std::env::current_exe`] gives now.
    pub fn this_binary() -> Option<Self> {
        #[cfg(target_os = "linux")]
        {
            let own = std::path::Path::new("/proc/self/exe");
            if own.exists() {
                return Some(Self::new(own));
            }
        }
        match std::env::current_exe() {
            Ok(path) => Some(Self::new(path)),
            Err(e) => {
                tracing::warn!(error = %e, "no poster frames: this binary's path is unknown");
                None
            }
        }
    }

    /// The same, with `limits` (the input cap applies on both sides).
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// The same, killing a worker after `timeout`.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The frame a worker makes of `video`.
    async fn run(&self, video: Bytes) -> Result<Option<Frame>, WorkerError> {
        if video.len() as u64 > self.limits.max_input {
            return Err(WorkerError::TooLarge);
        }
        let mut args: Vec<OsString> = vec![worker::FLAG.into()];
        args.extend(self.limits.to_args().map(OsString::from));
        let mut child = Command::new(&self.program)
            .args(&args)
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(WorkerError::Spawn)?;
        let outcome = tokio::time::timeout(self.timeout, exchange(&mut child, video)).await;
        let reply = match outcome {
            Ok(Ok(reply)) => reply,
            Ok(Err(e)) => {
                end(&mut child).await;
                return Err(e);
            }
            Err(_) => {
                end(&mut child).await;
                return Err(WorkerError::Timeout(self.timeout));
            }
        };
        Ok(wire::decode(&reply)?)
    }
}

/// Send `video` to `child`, read its reply, and wait for it to exit.
async fn exchange(child: &mut Child, video: Bytes) -> Result<Vec<u8>, WorkerError> {
    // The writer runs apart from the reader, so a child that answers
    // before reading everything (or never reads) cannot stall it. Its
    // error is that of a child that stopped reading, which the reply
    // or the exit status shows.
    if let Some(mut stdin) = child.stdin.take() {
        tokio::spawn(async move {
            let _ = stdin.write_all(&video).await;
        });
    }
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| WorkerError::Read(std::io::ErrorKind::BrokenPipe.into()))?;
    let reply = read_bounded(stdout, wire::MAX_REPLY).await?;
    let status = child.wait().await.map_err(WorkerError::Read)?;
    if status.success() {
        Ok(reply)
    } else if status.code() == Some(worker::EXIT_LIMITS) {
        Err(WorkerError::Limits)
    } else {
        Err(WorkerError::Exit(status))
    }
}

/// Everything `from` gives, refusing more than `max` bytes.
async fn read_bounded(from: impl AsyncRead + Unpin, max: usize) -> Result<Vec<u8>, WorkerError> {
    let mut out = Vec::new();
    let cap = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    from.take(cap)
        .read_to_end(&mut out)
        .await
        .map_err(WorkerError::Read)?;
    if out.len() > max {
        return Err(WorkerError::ReplyTooLarge);
    }
    Ok(out)
}

/// Kill `child`, if it still runs, and reap it. A child already reaped
/// (by [`exchange`], before it found the exit status wanting) needs
/// nothing.
async fn end(child: &mut Child) {
    if let Ok(Some(_)) = child.try_wait() {
        return;
    }
    if let Err(e) = child.kill().await {
        tracing::warn!(error = %e, "could not kill a poster worker");
    }
}

impl PosterDecoder for ProcessPoster {
    fn covers(&self, mime: &str) -> bool {
        ISO_MEDIA_TYPES.contains(&mime)
    }

    fn first_frame<'a>(&'a self, mime: &'a str, video: Bytes) -> PosterFuture<'a> {
        Box::pin(async move {
            if !self.covers(mime) {
                return None;
            }
            match self.run(video).await {
                Ok(frame) => frame,
                Err(e @ WorkerError::Limits) => {
                    // The host refuses the limits: no video will get a
                    // poster frame until an operator looks.
                    tracing::error!(error = %e, mime, "no poster frame: could not set resource limits");
                    None
                }
                Err(e) => {
                    tracing::warn!(error = %e, mime, "no poster frame");
                    None
                }
            }
        })
    }
}
