//! What the poster worker writes on its stdout (docs/decisions/0039
//! *The worker*).
//!
//! ```text
//! "RPF1"                       magic and version
//! 0x00                         no frame
//! 0x01 width:u32 height:u32    a frame (big-endian), then
//!      rgb[width * height * 3] its pixels, row by row
//! ```
//!
//! Nothing may follow. A frame is at most [`thumbnail::EDGE`] on a side
//! (the worker shrinks it first), so the whole reply is at most
//! [`MAX_REPLY`] bytes, and the server reads no more than that.

use super::Frame;
use crate::media::thumbnail;

/// The first bytes of every reply.
pub const MAGIC: &[u8; 4] = b"RPF1";

const NO_FRAME: u8 = 0;
const A_FRAME: u8 = 1;

/// The bytes before a frame's pixels.
const FRAME_HEADER: usize = MAGIC.len() + 1 + 4 + 4;

/// The longest reply: a frame of [`thumbnail::EDGE`] on both sides.
pub const MAX_REPLY: usize = FRAME_HEADER + (thumbnail::EDGE as usize).pow(2) * 3;

/// Why a reply was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    #[error("the reply does not start with the magic")]
    Magic,
    #[error("the reply is cut short")]
    Short,
    #[error("unknown reply tag {0}")]
    Tag(u8),
    #[error("a frame of {0}x{1} is empty or larger than a thumbnail")]
    Size(u32, u32),
    #[error("the reply's length does not match its frame")]
    Length,
}

/// The reply carrying `frame`, or no frame.
pub fn encode(frame: Option<&Frame>) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(frame.map_or(MAGIC.len() + 1, |f| FRAME_HEADER + f.rgb().len()));
    out.extend_from_slice(MAGIC);
    match frame {
        None => out.push(NO_FRAME),
        Some(f) => {
            out.push(A_FRAME);
            out.extend_from_slice(&f.width().to_be_bytes());
            out.extend_from_slice(&f.height().to_be_bytes());
            out.extend_from_slice(f.rgb());
        }
    }
    out
}

/// A big-endian `u32` at `at`.
fn u32_at(bytes: &[u8], at: usize) -> Result<u32, WireError> {
    let four = bytes.get(at..at + 4).ok_or(WireError::Short)?;
    Ok(u32::from_be_bytes([four[0], four[1], four[2], four[3]]))
}

/// The frame `reply` carries, if any.
pub fn decode(reply: &[u8]) -> Result<Option<Frame>, WireError> {
    let magic = reply.get(..MAGIC.len()).ok_or(WireError::Short)?;
    if magic != MAGIC {
        return Err(WireError::Magic);
    }
    match *reply.get(MAGIC.len()).ok_or(WireError::Short)? {
        NO_FRAME if reply.len() == MAGIC.len() + 1 => Ok(None),
        NO_FRAME => Err(WireError::Length),
        A_FRAME => {
            let width = u32_at(reply, MAGIC.len() + 1)?;
            let height = u32_at(reply, MAGIC.len() + 5)?;
            if width == 0 || height == 0 || width > thumbnail::EDGE || height > thumbnail::EDGE {
                return Err(WireError::Size(width, height));
            }
            let rgb = reply.get(FRAME_HEADER..).ok_or(WireError::Short)?;
            Frame::new(width, height, rgb.to_vec())
                .map(Some)
                .ok_or(WireError::Length)
        }
        tag => Err(WireError::Tag(tag)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(w: u32, h: u32) -> Frame {
        let rgb = (0..w * h * 3).map(|i| i as u8).collect();
        Frame::new(w, h, rgb).unwrap()
    }

    #[test]
    fn replies_round_trip() {
        assert_eq!(decode(&encode(None)), Ok(None));
        let f = frame(3, 2);
        assert_eq!(decode(&encode(Some(&f))), Ok(Some(f)));
        let biggest = frame(thumbnail::EDGE, thumbnail::EDGE);
        let reply = encode(Some(&biggest));
        assert_eq!(reply.len(), MAX_REPLY);
        assert_eq!(decode(&reply), Ok(Some(biggest)));
    }

    #[test]
    fn a_frame_reply_is_laid_out_as_documented() {
        let reply = encode(Some(&frame(1, 1)));
        assert_eq!(reply, b"RPF1\x01\0\0\0\x01\0\0\0\x01\0\x01\x02");
        assert_eq!(encode(None), b"RPF1\0");
    }

    #[test]
    fn bad_replies_are_refused() {
        let good = encode(Some(&frame(2, 2)));
        // Every truncation.
        for end in 0..good.len() {
            assert!(decode(&good[..end]).is_err(), "cut at {end}");
        }
        // Anything after the end.
        let mut long = good.clone();
        long.push(0);
        assert_eq!(decode(&long), Err(WireError::Length));
        let mut none = encode(None);
        none.push(0);
        assert_eq!(decode(&none), Err(WireError::Length));
        // Wrong magic, unknown tag.
        assert_eq!(decode(b"RPF2\0"), Err(WireError::Magic));
        assert_eq!(decode(b"RPF1\x07"), Err(WireError::Tag(7)));
        // Empty, or larger than a thumbnail, whatever bytes follow.
        assert_eq!(
            decode(b"RPF1\x01\0\0\0\0\0\0\0\x01"),
            Err(WireError::Size(0, 1))
        );
        let mut big = b"RPF1\x01".to_vec();
        big.extend_from_slice(&(thumbnail::EDGE + 1).to_be_bytes());
        big.extend_from_slice(&1u32.to_be_bytes());
        assert_eq!(decode(&big), Err(WireError::Size(thumbnail::EDGE + 1, 1)));
    }
}
