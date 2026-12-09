//! H.264 as MP4 stores it, rewritten as the Annex B byte stream a decoder
//! reads (docs/decisions/0039 *Decoding*).
//!
//! MP4 keeps the parameter sets (SPS, PPS) in the track's `avcC` box
//! (ISO/IEC 14496-15 §5.3.3, `AVCDecoderConfigurationRecord`) and stores
//! each sample as NAL units prefixed by their big-endian length, 1, 2 or 4
//! bytes wide. Annex B (ITU-T H.264) instead starts every NAL unit with
//! the code `00 00 00 01`. Every length read here is checked against the
//! bytes actually there: the input is an uploader's file.

/// The start code put before every NAL unit.
const START_CODE: [u8; 4] = [0, 0, 0, 1];

/// What a track's `avcC` box says, as far as decoding needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvcConfig<'a> {
    /// How many bytes prefix each NAL unit of a sample with its length:
    /// 1, 2 or 4.
    pub length_size: usize,
    /// The sequence parameter sets, then the picture parameter sets, in
    /// the order the record lists them.
    pub parameter_sets: Vec<&'a [u8]>,
}

/// A big-endian `u16` at `at`, if `bytes` has one there.
fn u16_at(bytes: &[u8], at: usize) -> Option<usize> {
    let pair = bytes.get(at..at.checked_add(2)?)?;
    Some(usize::from(u16::from_be_bytes([pair[0], pair[1]])))
}

impl<'a> AvcConfig<'a> {
    /// Parse the payload of an `avcC` box (the box's header excluded);
    /// `None` if it is not a version 1 record or a length overruns it.
    ///
    /// The profile-specific extension some High-profile records append
    /// after the PPS list (chroma format, bit depths, SPS extensions) is
    /// not needed: the SPS itself carries what the decoder uses.
    pub fn parse(record: &'a [u8]) -> Option<Self> {
        // configurationVersion, AVCProfileIndication,
        // profile_compatibility, AVCLevelIndication, then
        // `reserved(6) lengthSizeMinusOne(2)`.
        if *record.first()? != 1 {
            return None;
        }
        let length_size = usize::from(record.get(4)? & 0b11) + 1;
        if length_size == 3 {
            // Not a length the specification allows.
            return None;
        }
        let mut at = 5;
        let mut parameter_sets = Vec::new();
        // `reserved(3) numOfSequenceParameterSets(5)`, then
        // `numOfPictureParameterSets(8)` once the SPSs are read.
        for mask in [0b1_1111u8, 0xff] {
            let count = record.get(at)? & mask;
            at += 1;
            for _ in 0..count {
                let len = u16_at(record, at)?;
                at += 2;
                let set = record.get(at..at.checked_add(len)?)?;
                if set.is_empty() {
                    return None;
                }
                parameter_sets.push(set);
                at += len;
            }
        }
        Some(Self {
            length_size,
            parameter_sets,
        })
    }

    /// The access unit in `sample` as Annex B, led by the parameter sets
    /// so that it decodes on its own; `None` if a length prefix overruns
    /// the sample, a NAL unit is empty, or the sample holds none.
    pub fn annex_b(&self, sample: &[u8]) -> Option<Vec<u8>> {
        let sets: usize = self
            .parameter_sets
            .iter()
            .map(|s| s.len() + START_CODE.len())
            .sum();
        let mut out = Vec::with_capacity(sets.checked_add(sample.len())?);
        for set in &self.parameter_sets {
            out.extend_from_slice(&START_CODE);
            out.extend_from_slice(set);
        }
        let mut rest = sample;
        let mut units = 0usize;
        while !rest.is_empty() {
            let (prefix, after) = rest.split_at_checked(self.length_size)?;
            let len = prefix
                .iter()
                .fold(0usize, |n, b| (n << 8) | usize::from(*b));
            let (unit, after) = after.split_at_checked(len)?;
            if unit.is_empty() {
                return None;
            }
            out.extend_from_slice(&START_CODE);
            out.extend_from_slice(unit);
            units += 1;
            rest = after;
        }
        (units > 0).then_some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An `avcC` payload: 4-byte lengths, one SPS and one PPS.
    const RECORD: &[u8] = &[
        1, 0x64, 0, 0x1f, 0xff, // version, profile, compat, level, 4-byte lengths
        0xe1, 0, 3, 0x67, 0xaa, 0xbb, // one SPS of 3 bytes
        1, 0, 2, 0x68, 0xcc, // one PPS of 2 bytes
    ];

    #[test]
    fn a_record_gives_its_length_size_and_parameter_sets() {
        let config = AvcConfig::parse(RECORD).unwrap();
        assert_eq!(config.length_size, 4);
        assert_eq!(
            config.parameter_sets,
            vec![&[0x67, 0xaa, 0xbb][..], &[0x68, 0xcc][..]]
        );
    }

    #[test]
    fn a_sample_becomes_start_coded_units_after_the_parameter_sets() {
        let config = AvcConfig::parse(RECORD).unwrap();
        let sample = [0, 0, 0, 2, 0x65, 0x01, 0, 0, 0, 1, 0x06];
        let out = config.annex_b(&sample).unwrap();
        let want: &[u8] = &[
            0, 0, 0, 1, 0x67, 0xaa, 0xbb, // SPS
            0, 0, 0, 1, 0x68, 0xcc, // PPS
            0, 0, 0, 1, 0x65, 0x01, // IDR slice
            0, 0, 0, 1, 0x06, // SEI
        ];
        assert_eq!(out, want);
    }

    #[test]
    fn two_and_one_byte_lengths_are_read() {
        let mut record = RECORD.to_vec();
        record[4] = 0xfd; // lengthSizeMinusOne = 1
        let config = AvcConfig::parse(&record).unwrap();
        assert_eq!(config.length_size, 2);
        let out = config.annex_b(&[0, 1, 0x65]).unwrap();
        assert!(out.ends_with(&[0, 0, 0, 1, 0x65]));
        record[4] = 0xfc; // lengthSizeMinusOne = 0
        let config = AvcConfig::parse(&record).unwrap();
        let out = config.annex_b(&[2, 0x65, 0x88]).unwrap();
        assert!(out.ends_with(&[0, 0, 0, 1, 0x65, 0x88]));
    }

    #[test]
    fn a_bad_record_is_refused() {
        // Wrong version.
        let mut wrong = RECORD.to_vec();
        wrong[0] = 2;
        assert_eq!(AvcConfig::parse(&wrong), None);
        // A length size of 3.
        let mut three = RECORD.to_vec();
        three[4] = 0xfe;
        assert_eq!(AvcConfig::parse(&three), None);
        // Every truncation.
        for end in 0..RECORD.len() {
            assert_eq!(AvcConfig::parse(&RECORD[..end]), None, "cut at {end}");
        }
        // An SPS claiming more bytes than follow.
        let mut long = RECORD.to_vec();
        long[7] = 200;
        assert_eq!(AvcConfig::parse(&long), None);
        // An empty parameter set.
        let empty = [1, 0x42, 0, 0x1e, 0xff, 0xe1, 0, 0, 0];
        assert_eq!(AvcConfig::parse(&empty), None);
    }

    #[test]
    fn a_bad_sample_is_refused() {
        let config = AvcConfig::parse(RECORD).unwrap();
        // Empty, a cut prefix, a length past the end, an empty unit, and
        // a length so large that adding it could overflow.
        for sample in [
            &[][..],
            &[0, 0, 1][..],
            &[0, 0, 0, 9, 0x65][..],
            &[0, 0, 0, 0][..],
            &[0xff, 0xff, 0xff, 0xff, 0x65][..],
            &[0, 0, 0, 1, 0x65, 0, 0][..],
        ] {
            assert_eq!(config.annex_b(sample), None, "{sample:?}");
        }
    }
}
