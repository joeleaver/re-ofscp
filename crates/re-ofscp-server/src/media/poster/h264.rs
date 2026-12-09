//! The first keyframe of an MP4's H.264 track, decoded (docs/decisions/0039
//! *Decoding*).
//!
//! `mp4parse` (Mozilla's, as shipped in Firefox) reads the container's
//! header: the first video track whose sample entry is `avc1` or `avc3`,
//! its `avcC` record, and the sample tables. The first sync sample
//! (`stss`; every sample is one when there is no `stss`) is found from
//! the tables, rewritten as Annex B ([`super::annexb`]) and decoded by
//! OpenH264. Any other codec (HEVC, MPEG-4 Part 2, AV1, VP9 in MP4) and
//! any other container (WebM, Matroska) is not read here.
//!
//! This runs on an uploader's bytes, and OpenH264 is C++: it runs only in
//! the poster worker ([`super::worker`]), never in the server's process.

use std::io::Cursor;

use image::RgbImage;
use mp4parse::{CodecType, SampleEntry, Track, TrackType, VideoCodecSpecific};
use openh264::decoder::Decoder;
use openh264::formats::YUVSource as _;

use super::annexb::AvcConfig;

/// The longest side of a picture decoded: the largest H.264 level 6.2
/// allows. A track declaring more is not decoded.
pub const MAX_SIDE: usize = 8192;

/// The first keyframe of the first H.264 track of the MP4 or QuickTime
/// file `file`, as RGB; `None` if there is none or it does not decode.
pub fn first_frame(file: &[u8]) -> Option<RgbImage> {
    let context = mp4parse::read_mp4(&mut Cursor::new(file)).ok()?;
    let (track, avcc) = context.tracks.iter().find_map(h264_track)?;
    let config = AvcConfig::parse(avcc)?;
    let access_unit = config.annex_b(keyframe(file, track)?)?;
    decode(&access_unit)
}

/// `track` and its `avcC` record, if it is a video track whose (first)
/// sample entry is H.264 and fits [`MAX_SIDE`].
fn h264_track(track: &Track) -> Option<(&Track, &[u8])> {
    if track.track_type != TrackType::Video {
        return None;
    }
    let SampleEntry::Video(entry) = track.stsd.as_ref()?.descriptions.first()? else {
        return None;
    };
    let VideoCodecSpecific::AVCConfig(avcc) = &entry.codec_specific else {
        return None;
    };
    let fits = |side: u16| (1..=MAX_SIDE).contains(&usize::from(side));
    (entry.codec_type == CodecType::H264 && fits(entry.width) && fits(entry.height))
        .then_some((track, &avcc[..]))
}

/// The bytes of `track`'s first sync sample, found from its sample
/// tables (ISO/IEC 14496-12 §8.7): `stsc` maps samples to chunks, `stco`
/// places the chunks, `stsz` sizes the samples. `None` if a table is
/// missing (a fragmented file keeps its samples elsewhere), inconsistent,
/// or points outside `file`.
fn keyframe<'f>(file: &'f [u8], track: &Track) -> Option<&'f [u8]> {
    // Sample numbers are 1-based; `index` is 0-based.
    let number = match &track.stss {
        Some(stss) => *stss.samples.first()?,
        None => 1,
    };
    let index = u64::from(number.checked_sub(1)?);
    let runs = &track.stsc.as_ref()?.samples;
    let chunks = &track.stco.as_ref()?.offsets;
    let sizes = track.stsz.as_ref()?;
    let size = |sample: u64| -> Option<u64> {
        if sizes.sample_size != 0 {
            return Some(u64::from(sizes.sample_size));
        }
        let at = usize::try_from(sample).ok()?;
        sizes.sample_sizes.get(at).map(|s| u64::from(*s))
    };
    let chunk_count = u64::try_from(chunks.len()).ok()?;
    let mut run_start = 0u64;
    for (i, run) in runs.iter().enumerate() {
        // Each run covers chunks from its `first_chunk` (1-based) up to
        // the next run's, or to the last chunk.
        let first = u64::from(run.first_chunk);
        let end = match runs.get(i + 1) {
            Some(next) => u64::from(next.first_chunk),
            None => chunk_count.checked_add(1)?,
        };
        let per_chunk = u64::from(run.samples_per_chunk);
        if first == 0 || end <= first || per_chunk == 0 {
            return None;
        }
        let in_run = (end - first).checked_mul(per_chunk)?;
        if index >= run_start.checked_add(in_run)? {
            run_start += in_run;
            continue;
        }
        let into = index - run_start;
        let chunk = usize::try_from(first - 1 + into / per_chunk).ok()?;
        let before = into % per_chunk;
        // The samples of the chunk before this one.
        let skipped = if sizes.sample_size != 0 {
            before.checked_mul(u64::from(sizes.sample_size))?
        } else {
            let from = usize::try_from(index - before).ok()?;
            let to = usize::try_from(index).ok()?;
            sizes
                .sample_sizes
                .get(from..to)?
                .iter()
                .map(|s| u64::from(*s))
                .sum()
        };
        let start = chunks.get(chunk)?.checked_add(skipped)?;
        let end = start.checked_add(size(index)?)?;
        return file.get(usize::try_from(start).ok()?..usize::try_from(end).ok()?);
    }
    None
}

/// The picture the Annex B `access_unit` decodes to, as RGB.
fn decode(access_unit: &[u8]) -> Option<RgbImage> {
    let mut decoder = Decoder::new().ok()?;
    if let Ok(Some(picture)) = decoder.decode(access_unit) {
        return rgb(&picture);
    }
    // A decoder holding the picture back for reordering gives it up here.
    let pictures = decoder.flush_remaining().ok()?;
    rgb(pictures.first()?)
}

/// `picture` as RGB, if its size is one this module decodes.
fn rgb(picture: &openh264::decoder::DecodedYUV<'_>) -> Option<RgbImage> {
    let (w, h) = picture.dimensions();
    if !(1..=MAX_SIDE).contains(&w) || !(1..=MAX_SIDE).contains(&h) {
        return None;
    }
    let mut out = vec![0u8; w.checked_mul(h)?.checked_mul(3)?];
    picture.write_rgb8(&mut out);
    RgbImage::from_raw(u32::try_from(w).ok()?, u32::try_from(h).ok()?, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const H264: &[u8] = include_bytes!("../../../tests/fixtures/media/clip-h264.mp4");
    const MPEG4: &[u8] = include_bytes!("../../../tests/fixtures/media/clip.mp4");
    const WEBM: &[u8] = include_bytes!("../../../tests/fixtures/media/clip.webm");

    #[test]
    fn an_h264_mp4_gives_its_first_picture() {
        let picture = first_frame(H264).unwrap();
        assert_eq!(picture.dimensions(), (640, 360));
        // The test source's first picture is not one flat colour.
        let first = picture.get_pixel(0, 0);
        assert!(picture.pixels().any(|p| p != first));
    }

    #[test]
    fn other_codecs_and_containers_give_nothing() {
        assert_eq!(first_frame(MPEG4), None);
        assert_eq!(first_frame(WEBM), None);
        assert_eq!(first_frame(b""), None);
        assert_eq!(first_frame(b"not a video at all"), None);
    }

    #[test]
    fn a_damaged_h264_mp4_gives_nothing_and_does_not_panic() {
        // Cut anywhere.
        for end in (0..H264.len()).step_by(97) {
            let _ = first_frame(&H264[..end]);
        }
        // Its keyframe's slices scrambled, their framing kept, so the
        // decoder itself meets the garbage.
        let context = mp4parse::read_mp4(&mut Cursor::new(H264)).unwrap();
        let (track, avcc) = context.tracks.iter().find_map(h264_track).unwrap();
        let config = AvcConfig::parse(avcc).unwrap();
        let mut sample = keyframe(H264, track).unwrap().to_vec();
        let mut at = 0;
        while at + 4 <= sample.len() {
            let len = u32::from_be_bytes(sample[at..at + 4].try_into().unwrap()) as usize;
            // Keep each unit's header byte (its type) and the first bytes
            // of a slice header; scramble the rest.
            for (i, b) in sample[at + 7..at + 4 + len].iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(151) ^ 0x5a;
            }
            at += 4 + len;
        }
        assert_eq!(decode(&config.annex_b(&sample).unwrap()), None);
    }
}
