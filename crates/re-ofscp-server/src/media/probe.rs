//! What an upload's bytes say about it beyond its type (§5.8 *Dimensions
//! and duration*, *Thumbnail*; docs/decisions/0029 *Dimensions, durations
//! and thumbnails*).
//!
//! The provider SHOULD set `width`, `height` and `durationMs` from the
//! stored bytes when it can, and MAY generate a `thumbnail`. Every parser
//! here is pure Rust, reads hostile bytes, and runs on a blocking thread
//! with a bound on how many run at once ([`Media::probe`]); a panic in one
//! costs the upload its metadata, never the request. A video's poster
//! frame is not decoded here at all: a worker process makes it
//! ([`super::poster`]).

use std::sync::Arc;

use bytes::Bytes;
use symphonia::core::codecs::CodecParameters;
use symphonia::core::formats::FormatOptions;
use symphonia::core::formats::probe::Hint;
use symphonia::core::io::{MediaSourceStream, MediaSourceStreamOptions};
use symphonia::core::meta::MetadataOptions;
use symphonia::core::units::{Duration, TimeBase};
use tokio::sync::Semaphore;

use super::poster::PosterDecoder;
use super::{Media, sniff, thumbnail};

/// What the bytes showed. Each field is `None` when they did not show it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Probed {
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub duration_ms: Option<u64>,
    /// A thumbnail made from the file, when one was wanted and could be.
    pub thumbnail: Option<thumbnail::Generated>,
}

/// Probe `bytes`, recorded as `mime`; make a thumbnail too if
/// `want_thumbnail` (the uploader sent none).
pub fn probe(mime: &str, bytes: &Bytes, want_thumbnail: bool) -> Probed {
    if mime.starts_with("image/") {
        let (width, height) = sniff::dimensions(mime, bytes).unzip();
        let thumbnail = match (want_thumbnail, width, height) {
            (true, Some(w), Some(h)) => thumbnail::generate(mime, bytes, w, h),
            _ => None,
        };
        return Probed {
            width,
            height,
            duration_ms: None,
            thumbnail,
        };
    }
    let video = mime.starts_with("video/");
    if !video && !mime.starts_with("audio/") {
        return Probed::default();
    }
    let Some(av) = audio_video(mime, bytes) else {
        return Probed::default();
    };
    Probed {
        width: av.width.filter(|_| video),
        height: av.height.filter(|_| video),
        duration_ms: av.duration_ms,
        thumbnail: None,
    }
}

/// A container's tracks, summed up.
#[derive(Debug, Default)]
struct AudioVideo {
    width: Option<u32>,
    height: Option<u32>,
    duration_ms: Option<u64>,
}

/// Read the container in `bytes` (headers only: nothing is decoded) for
/// its first video track's size, and its duration: the whole media's,
/// where the container states one, or else its longest track's.
fn audio_video(mime: &str, bytes: &Bytes) -> Option<AudioVideo> {
    let source = std::io::Cursor::new(bytes.clone());
    let stream = MediaSourceStream::new(Box::new(source), MediaSourceStreamOptions::default());
    let mut hint = Hint::new();
    hint.mime_type(mime);
    let reader = symphonia::default::get_probe()
        .probe(
            &hint,
            stream,
            FormatOptions::default(),
            MetadataOptions::default(),
        )
        .ok()?;
    let mut out = AudioVideo::default();
    for track in reader.tracks() {
        if out.width.is_none()
            && let Some(CodecParameters::Video(v)) = &track.codec_params
            && let (Some(w), Some(h)) = (v.width, v.height)
            && w > 0
            && h > 0
        {
            out.width = Some(u32::from(w));
            out.height = Some(u32::from(h));
        }
        if let Some(ms) = millis(track.time_base, track.duration) {
            out.duration_ms = Some(out.duration_ms.map_or(ms, |d| d.max(ms)));
        }
    }
    let whole = reader.media_info();
    if let Some(ms) = millis(whole.time_base, whole.duration) {
        out.duration_ms = Some(ms);
    }
    Some(out)
}

/// `duration` ticks of `time_base` in whole milliseconds, if both are
/// known.
fn millis(time_base: Option<TimeBase>, duration: Option<Duration>) -> Option<u64> {
    let time = time_base?.calc_duration(duration?)?;
    u64::try_from(time.as_millis()).ok()
}

/// How many probes run at once, each on a blocking thread.
pub const PROBES_AT_ONCE: usize = 2;

impl Media {
    /// [`probe`] on a blocking thread, at most [`PROBES_AT_ONCE`] at a
    /// time. Nothing, should the probe panic. A video the probe made no
    /// thumbnail for gets its poster frame, if wanted ([`Media::poster`]).
    pub(super) async fn probe(&self, mime: &str, bytes: &Bytes, want_thumbnail: bool) -> Probed {
        let probed = {
            let (mime, bytes) = (mime.to_owned(), bytes.clone());
            bounded(&self.probing, move || probe(&mime, &bytes, want_thumbnail))
                .await
                .unwrap_or_default()
        };
        if !want_thumbnail || probed.thumbnail.is_some() || !mime.starts_with("video/") {
            return probed;
        }
        Probed {
            thumbnail: self.poster(mime, bytes).await,
            ..probed
        }
    }

    /// A thumbnail of the video in `bytes`, recorded as `mime`, made from
    /// the frame [`Media`]'s [`PosterDecoder`] shows (docs/decisions/0039);
    /// `None` if there is no decoder, it does not cover `mime`, or it
    /// yields nothing.
    ///
    /// The decoder runs in one of the [`PROBES_AT_ONCE`] slots, and like a
    /// probe keeps it, running to its end, even if the caller is dropped.
    async fn poster(&self, mime: &str, bytes: &Bytes) -> Option<thumbnail::Generated> {
        let decoder: Arc<dyn PosterDecoder> = self.poster.clone()?;
        if !decoder.covers(mime) {
            return None;
        }
        // The semaphore lives as long as its `Media` and is never closed.
        let slot = self.probing.clone().acquire_owned().await.ok()?;
        let (mime, bytes) = (mime.to_owned(), bytes.clone());
        let work = tokio::spawn(async move {
            let frame = decoder.first_frame(&mime, bytes).await;
            let made = match frame {
                Some(frame) => tokio::task::spawn_blocking(move || thumbnail::from_frame(frame))
                    .await
                    .ok()
                    .flatten(),
                None => None,
            };
            drop(slot);
            made
        });
        match work.await {
            Ok(made) => made,
            Err(e) => {
                tracing::warn!(error = %e, "making a poster frame failed");
                None
            }
        }
    }
}

/// `work` on a blocking thread once `slots` has room for it; `None` if it
/// panics.
///
/// The slot goes with the work, not with this future: should the caller
/// be dropped (a client resetting its stream), the work still runs to its
/// end on its thread, and still holds its slot until then.
async fn bounded<T, W>(slots: &Arc<Semaphore>, work: W) -> Option<T>
where
    T: Send + 'static,
    W: FnOnce() -> T + Send + 'static,
{
    // The semaphore lives as long as its `Media` and is never closed.
    let slot = slots.clone().acquire_owned().await.ok()?;
    let work = move || {
        let out = work();
        drop(slot);
        out
    };
    match tokio::task::spawn_blocking(work).await {
        Ok(out) => Some(out),
        Err(e) => {
            tracing::warn!(error = %e, "probing an upload failed");
            None
        }
    }
}

#[cfg(test)]
#[path = "probe_tests.rs"]
mod tests;
