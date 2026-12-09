//! The poster worker: this binary, started again by [`super::ProcessPoster`]
//! as `re-ofscp --poster-frame-worker <max input> <max memory> <max cpu>`
//! (docs/decisions/0039 *The worker*).
//!
//! `main` hands over to [`run_if_asked`] before it sets up anything else.
//! The worker first limits itself: its address space, its CPU time, no
//! core dump, no file writes and no new processes. Only then does it read the video from
//! stdin (refusing more than its input cap), decode the first keyframe
//! ([`super::h264`]), shrink it to a thumbnail's size, and write the
//! [`super::wire`] reply on stdout. A file that makes the decoder crash,
//! spin or balloon ends this process, not the server.

use std::ffi::OsString;
use std::io::{Read as _, Write as _};

use image::DynamicImage;
use rlimit::Resource;

use super::{Frame, h264, wire};
use crate::media::thumbnail;

/// The argument that makes this binary the poster worker.
pub const FLAG: &str = "--poster-frame-worker";

/// The worker wrote its reply (a frame, or none).
pub const EXIT_REPLIED: i32 = 0;
/// Its arguments were not three positive numbers.
pub const EXIT_USAGE: i32 = 2;
/// A resource limit could not be set, so it did not read the video.
pub const EXIT_LIMITS: i32 = 3;
/// The video was over the input cap.
pub const EXIT_TOO_LARGE: i32 = 4;
/// Reading stdin or writing stdout failed.
pub const EXIT_IO: i32 = 5;

/// What one worker may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The most bytes of video it reads.
    pub max_input: u64,
    /// Its address space (`RLIMIT_AS`), in bytes.
    pub max_memory: u64,
    /// Its CPU time (`RLIMIT_CPU`), in seconds.
    pub max_cpu_secs: u64,
}

impl Limits {
    /// The worker's arguments after [`FLAG`].
    pub fn to_args(self) -> [String; 3] {
        [
            self.max_input.to_string(),
            self.max_memory.to_string(),
            self.max_cpu_secs.to_string(),
        ]
    }

    /// The limits `args` (after [`FLAG`]) give; `None` unless they are
    /// exactly three positive numbers.
    pub fn from_args(args: &[OsString]) -> Option<Self> {
        let number = |a: &OsString| a.to_str()?.parse::<u64>().ok().filter(|n| *n > 0);
        match args {
            [input, memory, cpu] => Some(Self {
                max_input: number(input)?,
                max_memory: number(memory)?,
                max_cpu_secs: number(cpu)?,
            }),
            _ => None,
        }
    }

    /// Hold this process to these limits.
    fn apply(self) -> std::io::Result<()> {
        rlimit::setrlimit(Resource::AS, self.max_memory, self.max_memory)?;
        // SIGXCPU at the soft limit, SIGKILL a second later.
        rlimit::setrlimit(
            Resource::CPU,
            self.max_cpu_secs,
            self.max_cpu_secs.saturating_add(1),
        )?;
        rlimit::setrlimit(Resource::CORE, 0, 0)?;
        // Its only output is the pipe on stdout, which this does not limit.
        rlimit::setrlimit(Resource::FSIZE, 0, 0)?;
        // No fork, no thread: a decoder taken over cannot start a process
        // that outlives the server's kill. RLIMIT_NPROC counts every
        // process of this uid, so 0 refuses this process any new one
        // (clone fails with EAGAIN) without touching the server's own.
        // The kernel ignores it for root and CAP_SYS_RESOURCE.
        rlimit::setrlimit(Resource::NPROC, 0, 0)?;
        Ok(())
    }
}

/// If this process was started as the poster worker, be it, and return
/// the status to exit with; `None` otherwise.
pub fn run_if_asked() -> Option<i32> {
    let mut args = std::env::args_os().skip(1);
    if args.next()? != FLAG {
        return None;
    }
    let rest: Vec<OsString> = args.collect();
    Some(run(&rest))
}

/// The worker, given the arguments after [`FLAG`].
fn run(args: &[OsString]) -> i32 {
    let Some(limits) = Limits::from_args(args) else {
        return EXIT_USAGE;
    };
    if limits.apply().is_err() {
        return EXIT_LIMITS;
    }
    let mut video = Vec::new();
    let read = std::io::stdin()
        .lock()
        .take(limits.max_input.saturating_add(1))
        .read_to_end(&mut video);
    if read.is_err() {
        return EXIT_IO;
    }
    if video.len() as u64 > limits.max_input {
        return EXIT_TOO_LARGE;
    }
    let frame = h264::first_frame(&video).and_then(|picture| {
        let small = thumbnail::fit(DynamicImage::ImageRgb8(picture)).into_rgb8();
        let (width, height) = small.dimensions();
        Frame::new(width, height, small.into_raw())
    });
    let mut out = std::io::stdout().lock();
    match out
        .write_all(&wire::encode(frame.as_ref()))
        .and_then(|()| out.flush())
    {
        Ok(()) => EXIT_REPLIED,
        Err(_) => EXIT_IO,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    #[test]
    fn limits_round_trip_through_arguments() {
        let limits = Limits {
            max_input: 64 << 20,
            max_memory: 1 << 30,
            max_cpu_secs: 10,
        };
        let back = args(&limits.to_args().each_ref().map(String::as_str));
        assert_eq!(Limits::from_args(&back), Some(limits));
    }

    #[test]
    fn bad_arguments_are_refused() {
        for bad in [
            &[][..],
            &["1", "2"][..],
            &["1", "2", "3", "4"][..],
            &["0", "2", "3"][..],
            &["1", "-2", "3"][..],
            &["1", "2", "x"][..],
        ] {
            assert_eq!(Limits::from_args(&args(bad)), None, "{bad:?}");
        }
    }
}
