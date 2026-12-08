//! What the forwarding unit reads from a client's descriptions before it
//! applies them (§9.3, §9.4; 0028, *How it forwards*).
//!
//! * **Which connection an offer is for.** JSEP gives every peer
//!   connection a random `sess-id` on its `o=` line and keeps it across
//!   renegotiations (RFC 8829 §5.2.1, §5.2.2). So an offer whose
//!   `sess-id` differs from the one the host's connection was made with
//!   is an *initial* offer from a new peer connection, which §9.3 says
//!   replaces the old one; an ICE restart keeps the `sess-id`.
//! * **How many sections it sends.** A client sends at most one section
//!   per §9.4 `source`; [`MAX_SENDING_SECTIONS`] leaves room for a stale
//!   transceiver or two and refuses anything past it.

use std::collections::HashSet;

use str0m::change::{SdpAnswer, SdpOffer};
use str0m::media::{Direction, Mid};

/// The most sections a client's offer may send on (audio or video,
/// direction `sendonly` or `sendrecv`, live: not rejected, or kept as
/// bundle-only). There are four
/// `source`s; the rest is room for transceivers a client keeps sending
/// on after a device switch (0028, *Limits and abuse*).
pub const MAX_SENDING_SECTIONS: usize = 8;

/// Why a client's offer is refused before it reaches a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OfferRefused {
    /// The SDP does not parse.
    #[error("the offer's description does not parse")]
    Malformed,
    /// It sends on more than [`MAX_SENDING_SECTIONS`] sections.
    #[error("the offer sends on more than {MAX_SENDING_SECTIONS} media sections")]
    TooManySections,
}

/// Parse a client's offer and check its size.
pub fn check_offer(sdp: &str) -> Result<SdpOffer, OfferRefused> {
    let offer = SdpOffer::from_sdp_string(sdp).map_err(|_| OfferRefused::Malformed)?;
    if sending_sections(&offer, &bundle_candidates(sdp)) > MAX_SENDING_SECTIONS {
        return Err(OfferRefused::TooManySections);
    }
    Ok(offer)
}

/// The `sess-id` of `offer`'s `o=` line: which peer connection sent it.
pub fn session_of(offer: &SdpOffer) -> u64 {
    *offer.session.id
}

/// The ICE username fragment the host's `answer` gives: what a client's
/// connectivity checks name it by. str0m makes new credentials when the
/// client restarts ICE, so this is read after every answer.
pub fn local_ufrag(answer: &SdpAnswer) -> Option<String> {
    answer
        .session
        .ice_creds()
        .or_else(|| answer.media_lines.iter().find_map(|m| m.ice_creds()))
        .map(|c| c.ufrag)
}

/// Every mid the offer's BUNDLE group could hold, as str0m reads it: each
/// space-separated token of every `a=group:` line, of any type and
/// anywhere in the text.
///
/// This is a superset of str0m's reading, whatever its parser's edge cases
/// (str0m keeps that reading private). str0m's lines start at the text's
/// start or after a `\n` and end at `\r\n`, `\n` or the end, and the group
/// it reads is one of those lines starting `a=group:`. Each mid it reads
/// from it is a run of characters other than space, `\r` and `\n`, bounded
/// on each side by a space or the line's end (its `not_sp` is greedy). So
/// splitting the text at every `\r` and `\n`, keeping the pieces that
/// start `a=group:`, and splitting those at every space yields each of
/// those runs whole, whichever line str0m settles on and however it treats
/// the type, doubled or trailing spaces. Mids are compared after
/// [`Mid::from`], as str0m compares them: it maps every character that is
/// not alphanumeric to `_` and keeps at most 16, so `a=mid:m 0` matches a
/// group token `m_0`, and comparing raw text would under-count. The extra tokens only make a
/// port-0 section count when its mid is listed in some group, which no
/// WebRTC stack does for a rejected section.
fn bundle_candidates(sdp: &str) -> HashSet<Mid> {
    sdp.split(['\r', '\n'])
        .filter_map(|line| line.strip_prefix("a=group:"))
        .flat_map(|group| group.split(' '))
        .filter(|token| !token.is_empty())
        .map(Mid::from)
        .collect()
}

/// The sections `offer` sends media on, never fewer than str0m will
/// negotiate. A section with port 0 is rejected unless its mid is in the
/// BUNDLE group: then it is bundle-only and live, as str0m applies it
/// (RFC 8843 §7.3.3), so it counts. `bundle` must be a superset of the
/// group str0m reads ([`bundle_candidates`]).
fn sending_sections(offer: &SdpOffer, bundle: &HashSet<Mid>) -> usize {
    offer
        .media_lines
        .iter()
        .filter(|m| m.typ.is_media() && (!m.disabled || bundle.contains(&m.mid())))
        .filter(|m| matches!(m.direction(), Direction::SendOnly | Direction::SendRecv))
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer(sections: &[&str], session: u64) -> String {
        offer_with(sections, session, "", "")
    }

    /// An offer whose section `i` has mid `{mid_prefix}{i}`, with `decoys`
    /// (whole session lines) just before its BUNDLE group. A section is a
    /// direction, optionally marked: `bundle-only:` gives it port 0 and
    /// keeps it in the group, `rejected:` gives it port 0 and leaves it
    /// out. `data` is a data-channel section that claims `sendrecv`.
    fn offer_with(sections: &[&str], session: u64, mid_prefix: &str, decoys: &str) -> String {
        let bundled = sections
            .iter()
            .enumerate()
            .filter(|(_, s)| !s.starts_with("rejected:"))
            .map(|(i, _)| format!("{mid_prefix}{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        let mut sdp = format!(
            "v=0\r\no=- {session} 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n\
             {decoys}a=group:BUNDLE {bundled}\r\n\
             a=fingerprint:sha-256 \
             AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA\r\n\
             a=ice-ufrag:abcd\r\na=ice-pwd:abcdefghijklmnopqrstuv\r\n"
        );
        for (i, section) in sections.iter().enumerate() {
            let mid = format!("{mid_prefix}{i}");
            if *section == "data" {
                sdp.push_str(&format!(
                    "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\n\
                     a=mid:{mid}\r\na=sendrecv\r\na=setup:actpass\r\na=sctp-port:5000\r\n"
                ));
                continue;
            }
            let (port, direction) = match section.split_once(':') {
                Some((_, d)) => (0, d),
                None => (9, *section),
            };
            sdp.push_str(&format!(
                "m=audio {port} UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\n\
                 a=mid:{mid}\r\na={direction}\r\na=rtcp-mux\r\na=setup:actpass\r\n\
                 a=rtpmap:111 opus/48000/2\r\n"
            ));
        }
        sdp
    }

    /// How many live audio or video sections str0m itself negotiates for
    /// `sdp` that the client sends on: the ground truth the cap guards.
    fn str0m_sending(sdp: &str) -> usize {
        let offer = SdpOffer::from_sdp_string(sdp).expect("str0m parses the offer");
        let mut rtc = str0m::Rtc::new(std::time::Instant::now());
        let answer = rtc
            .sdp_api()
            .accept_offer(offer)
            .expect("str0m accepts the offer");
        answer
            .media_lines
            .iter()
            .filter(|m| m.typ.is_media() && !m.disabled)
            .filter(|m| matches!(m.direction(), Direction::RecvOnly | Direction::SendRecv))
            .count()
    }

    /// `sdp` is refused, and str0m would indeed have negotiated more
    /// sending sections than the cap.
    fn assert_refused(sdp: &str, case: &str) {
        assert!(
            str0m_sending(sdp) > MAX_SENDING_SECTIONS,
            "{case}: str0m count"
        );
        assert_eq!(
            check_offer(sdp).err(),
            Some(OfferRefused::TooManySections),
            "{case}"
        );
    }

    #[test]
    fn an_offer_sending_on_too_many_sections_is_refused() {
        let ok = vec!["sendrecv"; MAX_SENDING_SECTIONS];
        assert!(check_offer(&offer(&ok, 7)).is_ok());
        let too_many = vec!["sendonly"; MAX_SENDING_SECTIONS + 1];
        assert_refused(&offer(&too_many, 7), "plain");
        assert_eq!(check_offer("nonsense").err(), Some(OfferRefused::Malformed));
    }

    /// Sections the client does not send on stay outside the cap:
    /// receive-only and inactive ones, rejected ones (port 0, outside the
    /// BUNDLE group) and data channels.
    #[test]
    fn sections_that_carry_no_client_media_do_not_count() {
        let mut idle = vec!["recvonly"; 10];
        idle.extend(["inactive"; 5]);
        idle.extend(["rejected:sendonly"; 5]);
        idle.extend(["rejected:sendrecv"; 5]);
        idle.push("data");
        idle.extend(["sendrecv"; MAX_SENDING_SECTIONS]);
        let sdp = offer(&idle, 7);
        assert_eq!(str0m_sending(&sdp), MAX_SENDING_SECTIONS);
        assert!(check_offer(&sdp).is_ok());
    }

    /// Port-0 sections in the BUNDLE group are bundle-only, which str0m
    /// applies as live sections, so they count toward the cap.
    #[test]
    fn bundle_only_sections_count_toward_the_cap() {
        let mut mixed = vec!["sendonly"];
        mixed.extend(["bundle-only:sendonly"; MAX_SENDING_SECTIONS]);
        assert_refused(&offer(&mixed, 7), "bundle-only");
        let mut mixed = vec!["sendonly"; MAX_SENDING_SECTIONS];
        mixed.push("bundle-only:sendrecv");
        assert_refused(&offer(&mixed, 7), "one bundle-only");
    }

    /// str0m splits the group on spaces only, so a mid may hold a tab, a
    /// vertical tab or a no-break space and still be one mid.
    #[test]
    fn mids_holding_other_whitespace_count() {
        let mut sections = vec!["sendonly"];
        sections.extend(["bundle-only:sendonly"; MAX_SENDING_SECTIONS]);
        for prefix in ["m\t", "m\u{b}", "m\u{a0}"] {
            let sdp = offer_with(&sections, 7, prefix, "");
            assert_refused(&sdp, &format!("mid prefix {prefix:?}"));
        }
    }

    /// str0m matches mids after [`Mid::from`] rewrites them, so a section
    /// whose `a=mid` differs from its group token in raw text can still be
    /// bundle-only and must count.
    #[test]
    fn mids_match_as_str0m_normalises_them() {
        let mut sections = vec!["sendonly"];
        sections.extend(["bundle-only:sendonly"; MAX_SENDING_SECTIONS]);
        let sdp = offer_with(&sections, 7, "m_", "").replace("a=mid:m_", "a=mid:m ");
        assert_refused(&sdp, "a=mid:m N against group token m_N");
    }

    /// Lines str0m does not read as a BUNDLE group, before the one it
    /// does, cannot hide the bundle-only sections that group lists.
    #[test]
    fn decoy_group_lines_cannot_hide_bundle_only_sections() {
        let mut sections = vec!["sendonly"];
        sections.extend(["bundle-only:sendonly"; MAX_SENDING_SECTIONS + 3]);
        for decoy in [
            "a=group:BUNDLE x  y\r\n",
            "a=group: BUNDLE x\r\n",
            "a=group:BUNDLE x  \r\n",
            "a=group:LS 0\r\n",
        ] {
            assert_refused(&offer_with(&sections, 7, "", decoy), decoy);
        }
    }

    #[test]
    fn the_session_id_names_the_peer_connection() {
        let a = check_offer(&offer(&["sendrecv"], 7)).unwrap();
        let b = check_offer(&offer(&["sendrecv"], 8)).unwrap();
        assert_eq!(session_of(&a), 7);
        assert_eq!(session_of(&b), 8);
    }
}
