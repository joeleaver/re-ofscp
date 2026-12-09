//! Poster frames: a thumbnail for an uploaded video, made from its first
//! keyframe (§5.8 *Thumbnail*: "The provider MAY generate one from the
//! stored bytes"; docs/decisions/0039).
//!
//! Probing reaches a decoder only through [`PosterDecoder`], so the one
//! here can be replaced (by ffmpeg, say) without touching the upload
//! paths. A decoder that yields nothing leaves the upload as it was
//! before poster frames: the uploader's `thumbnail` part, or none.
//!
//! * [`process`]: [`ProcessPoster`], the decoder the server uses. It runs
//!   this binary again as a worker, under limits, and reads its reply.
//! * [`outage`]: holding off workers while none can start.
//! * [`worker`]: that worker's side.
//! * [`h264`] and [`annexb`]: what the worker does: demux an MP4, find
//!   the first keyframe, decode it with OpenH264.
//! * [`wire`]: the worker's reply.

pub mod annexb;
pub mod h264;
mod outage;
pub mod process;
pub mod wire;
pub mod worker;

use std::future::Future;
use std::pin::Pin;

use bytes::Bytes;

pub use process::ProcessPoster;

/// A decoded picture: `width` × `height` pixels of 8-bit RGB, row by row.
#[derive(Clone, PartialEq, Eq)]
pub struct Frame {
    width: u32,
    height: u32,
    rgb: Vec<u8>,
}

impl std::fmt::Debug for Frame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Frame")
            .field("width", &self.width)
            .field("height", &self.height)
            .finish_non_exhaustive()
    }
}

impl Frame {
    /// A frame of `rgb`, if it holds exactly `width` × `height` pixels
    /// and neither side is zero.
    pub fn new(width: u32, height: u32, rgb: Vec<u8>) -> Option<Self> {
        let want = usize::try_from(width)
            .ok()?
            .checked_mul(usize::try_from(height).ok()?)?
            .checked_mul(3)?;
        (width > 0 && height > 0 && rgb.len() == want).then_some(Self { width, height, rgb })
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    /// The pixels, row by row, three bytes each.
    pub fn rgb(&self) -> &[u8] {
        &self.rgb
    }

    /// The pixels, given up.
    pub fn into_rgb(self) -> Vec<u8> {
        self.rgb
    }
}

/// What [`PosterDecoder::first_frame`] returns.
pub type PosterFuture<'a> = Pin<Box<dyn Future<Output = Option<Frame>> + Send + 'a>>;

/// Something that can show a video's first picture.
pub trait PosterDecoder: Send + Sync {
    /// Whether it may make a frame from a file recorded as `mime`.
    /// Probing asks first, so a file it would never decode costs nothing.
    fn covers(&self, mime: &str) -> bool;

    /// The first picture of the video in `video`, recorded as `mime` (the
    /// caller scales it to fit a thumbnail, so a decoder may shrink it
    /// first or not); `None` when its
    /// codec is not one this decoder reads, it does not decode, or the
    /// decoder's own limits stop it. It must never hang: a decoder bounds
    /// its own time.
    fn first_frame<'a>(&'a self, mime: &'a str, video: Bytes) -> PosterFuture<'a>;
}

/// The types of the files [`h264`] reads: ISO base media (MP4) and
/// QuickTime, whose `avc1`/`avc3` tracks are H.264.
pub const ISO_MEDIA_TYPES: [&str; 3] = ["video/mp4", "video/quicktime", "video/x-m4v"];
