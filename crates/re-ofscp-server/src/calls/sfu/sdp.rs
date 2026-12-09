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
//! * **Whether an answer fits the host's offer.** str0m takes the host's
//!   pending offer whatever the answer, and changes the connection before
//!   some of its refusals, so an answer it would refuse could not be
//!   discarded "changing nothing" (§9.3, *Initial offers*).
//!   [`check_answer`] refuses beforehand what str0m would (0028,
//!   *Negotiation*).

use std::collections::HashSet;

use str0m::IceCreds;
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

/// The `sess-id` of `answer`'s `o=` line.
pub fn answer_session(answer: &SdpAnswer) -> u64 {
    *answer.session.id
}

/// The ICE credentials `offer` gives.
pub fn offer_creds(offer: &SdpOffer) -> Option<IceCreds> {
    offer
        .session
        .ice_creds()
        .or_else(|| offer.media_lines.iter().find_map(|m| m.ice_creds()))
}

/// The ICE credentials `answer` gives. The ICE username fragment of the
/// host's own answer is what a client's connectivity checks name it by;
/// str0m makes new credentials when the client restarts ICE, so it is read
/// after every answer.
pub fn answer_creds(answer: &SdpAnswer) -> Option<IceCreds> {
    answer
        .session
        .ice_creds()
        .or_else(|| answer.media_lines.iter().find_map(|m| m.ice_creds()))
}

/// Why a client's answer to the host's offer is refused, before the offer
/// is handed to str0m with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AnswerRefused {
    /// It is ICE-lite, as the host is.
    #[error("the answer is ICE-lite")]
    IceLite,
    /// Its sections are not the offer's, in the offer's order.
    #[error("the answer's sections are not the offer's")]
    Sections,
    /// A section is not self-consistent, or the BUNDLE group does not
    /// list the live sections in order.
    #[error("the answer is not consistent")]
    Inconsistent,
    /// It gives no ICE credentials, or other ones than the client's
    /// connection has (the host never restarts ICE).
    #[error("the answer's ICE credentials are missing or changed")]
    IceCreds,
    /// It gives no DTLS fingerprint.
    #[error("the answer gives no fingerprint")]
    Fingerprint,
}

/// Check `answer` against the host's `offer`, as str0m would check it,
/// without touching the connection: `remote` is the client's ICE
/// credentials as the connection holds them, if it has a remote
/// description. An answer to an earlier offer of the host's (a stale one,
/// §9.3) has other sections, so it is refused here and the offer stays
/// answerable.
pub fn check_answer(
    answer: &SdpAnswer,
    offer: &SdpOffer,
    remote: Option<&IceCreds>,
) -> Result<(), AnswerRefused> {
    if answer.session.ice_lite() {
        return Err(AnswerRefused::IceLite);
    }
    let same = answer.media_lines.len() == offer.media_lines.len()
        && answer
            .media_lines
            .iter()
            .zip(&offer.media_lines)
            .all(|(a, o)| a.mid() == o.mid() && a.typ == o.typ);
    if !same {
        return Err(AnswerRefused::Sections);
    }
    if answer
        .media_lines
        .iter()
        .any(|m| m.check_consistent().is_some())
        || !bundle_in_order(answer)
    {
        return Err(AnswerRefused::Inconsistent);
    }
    match (answer_creds(answer), remote) {
        (None, _) => return Err(AnswerRefused::IceCreds),
        (Some(creds), Some(remote)) if &creds != remote => return Err(AnswerRefused::IceCreds),
        _ => {}
    }
    let fingerprint = answer.session.fingerprint().is_some()
        || answer.media_lines.iter().any(|m| m.fingerprint().is_some());
    if !fingerprint {
        return Err(AnswerRefused::Fingerprint);
    }
    Ok(())
}

/// Whether `answer`'s BUNDLE group lists exactly its live sections (not
/// port 0, or port 0 and listed), in their order, as str0m requires. The
/// group is read from str0m's own rendering of what it parsed, whose
/// session lines come first and whose group line is `a=group:BUNDLE`
/// followed by each mid after a space, so the group read is the one str0m
/// would use (the first BUNDLE group).
fn bundle_in_order(answer: &SdpAnswer) -> bool {
    let text = answer.to_sdp_string();
    let group = text
        .split("\r\n")
        .take_while(|line| !line.starts_with("m="))
        .find_map(|line| {
            let rest = line.strip_prefix("a=group:BUNDLE")?;
            (rest.is_empty() || rest.starts_with(' ')).then_some(rest)
        });
    let Some(group) = group else {
        return false;
    };
    let mids: Vec<Mid> = group
        .split(' ')
        .filter(|t| !t.is_empty())
        .map(Mid::from)
        .collect();
    let live: Vec<Mid> = answer
        .media_lines
        .iter()
        .filter(|m| !m.disabled || mids.contains(&m.mid()))
        .map(|m| m.mid())
        .collect();
    live == mids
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

    /// A str0m offer of `n` audio sections and a str0m client's answer to
    /// it, as SDP text.
    fn offer_and_answer(n: usize) -> (SdpOffer, String) {
        let now = std::time::Instant::now();
        let mut host = str0m::Rtc::builder().set_ice_lite(true).build(now);
        let mut change = host.sdp_api();
        for _ in 0..n {
            change.add_media(
                str0m::media::MediaKind::Audio,
                Direction::SendOnly,
                None,
                None,
                None,
            );
        }
        let (offer, _pending) = change.apply().unwrap();
        let text = offer.to_sdp_string();
        let mut client = str0m::Rtc::new(now);
        let answer = client
            .sdp_api()
            .accept_offer(SdpOffer::from_sdp_string(&text).unwrap())
            .unwrap();
        (offer, answer.to_sdp_string())
    }

    fn answer(text: &str) -> SdpAnswer {
        SdpAnswer::from_sdp_string(text).unwrap()
    }

    #[test]
    fn an_answer_is_checked_against_the_offer_before_str0m_sees_it() {
        let (offer, text) = offer_and_answer(2);
        let creds = answer_creds(&answer(&text)).unwrap();
        assert_eq!(check_answer(&answer(&text), &offer, None), Ok(()));
        assert_eq!(check_answer(&answer(&text), &offer, Some(&creds)), Ok(()));
        // An answer to another offer: other sections.
        let (_, other) = offer_and_answer(1);
        assert_eq!(
            check_answer(&answer(&other), &offer, None),
            Err(AnswerRefused::Sections)
        );
        // Other ICE credentials than the connection holds.
        let changed = IceCreds {
            ufrag: "zzzz".into(),
            pass: creds.pass.clone(),
        };
        assert_eq!(
            check_answer(&answer(&text), &offer, Some(&changed)),
            Err(AnswerRefused::IceCreds)
        );
        // No fingerprint.
        let bare: String = text
            .split_inclusive("\r\n")
            .filter(|l| !l.starts_with("a=fingerprint"))
            .collect();
        assert_eq!(
            check_answer(&answer(&bare), &offer, None),
            Err(AnswerRefused::Fingerprint)
        );
        // A BUNDLE group out of the sections' order.
        let mids: Vec<String> = offer
            .media_lines
            .iter()
            .map(|m| m.mid().to_string())
            .collect();
        let reordered = text.replace(
            &format!("a=group:BUNDLE {} {}", mids[0], mids[1]),
            &format!("a=group:BUNDLE {} {}", mids[1], mids[0]),
        );
        assert_ne!(reordered, text);
        assert_eq!(
            check_answer(&answer(&reordered), &offer, None),
            Err(AnswerRefused::Inconsistent)
        );
    }
}
