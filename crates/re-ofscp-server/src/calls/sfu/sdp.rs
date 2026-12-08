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
    if sending_sections(&offer, &bundle_mids(sdp)) > MAX_SENDING_SECTIONS {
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

/// The mids of the offer's BUNDLE group, read from its text the way str0m
/// reads it (str0m keeps its own reading private): the first session-level
/// `a=group:` line whose type is exactly `BUNDLE`, split on single spaces
/// only. A mid may hold any other character, tabs included, so splitting
/// on all whitespace would miss sections str0m bundles.
fn bundle_mids(sdp: &str) -> Vec<Mid> {
    sdp.lines()
        .take_while(|line| !line.starts_with("m="))
        .filter_map(|line| {
            line.strip_suffix('\r')
                .unwrap_or(line)
                .strip_prefix("a=group:")
        })
        .map(|group| group.split(' ').filter(|t| !t.is_empty()))
        .find_map(|mut tokens| (tokens.next() == Some("BUNDLE")).then_some(tokens))
        .map(|mids| mids.map(Mid::from).collect())
        .unwrap_or_default()
}

/// The sections `offer` sends media on. A section with port 0 is rejected
/// unless its mid is in the BUNDLE group: then it is bundle-only and live,
/// as str0m applies it (RFC 8843 §7.3.3), so it counts.
fn sending_sections(offer: &SdpOffer, bundle: &[Mid]) -> usize {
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
        offer_with_mids(sections, session, "")
    }

    /// An offer whose section `i` has mid `{mid_prefix}{i}`.
    fn offer_with_mids(sections: &[&str], session: u64, mid_prefix: &str) -> String {
        let mut sdp = format!(
            "v=0\r\no=- {session} 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n\
             a=group:BUNDLE {}\r\n\
             a=fingerprint:sha-256 \
             AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA\r\n\
             a=ice-ufrag:abcd\r\na=ice-pwd:abcdefghijklmnopqrstuv\r\n",
            (0..sections.len())
                .map(|i| format!("{mid_prefix}{i}"))
                .collect::<Vec<_>>()
                .join(" ")
        );
        for (i, direction) in sections.iter().enumerate() {
            // `bundle-only:` marks a section offered with port 0.
            let (port, direction) = match direction.strip_prefix("bundle-only:") {
                Some(d) => (0, d),
                None => (9, *direction),
            };
            sdp.push_str(&format!(
                "m=audio {port} UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\n\
                 a=mid:{mid_prefix}{i}\r\na={direction}\r\na=rtcp-mux\r\na=setup:actpass\r\n\
                 a=rtpmap:111 opus/48000/2\r\n"
            ));
        }
        sdp
    }

    #[test]
    fn an_offer_sending_on_too_many_sections_is_refused() {
        let ok = vec!["sendrecv"; MAX_SENDING_SECTIONS];
        assert!(check_offer(&offer(&ok, 7)).is_ok());
        let too_many = vec!["sendonly"; MAX_SENDING_SECTIONS + 1];
        assert_eq!(
            check_offer(&offer(&too_many, 7)).err(),
            Some(OfferRefused::TooManySections)
        );
        // Sections it only receives on do not count.
        let mut mixed = vec!["recvonly"; 20];
        mixed.extend(vec!["sendrecv"; MAX_SENDING_SECTIONS]);
        assert!(check_offer(&offer(&mixed, 7)).is_ok());
        assert_eq!(check_offer("nonsense").err(), Some(OfferRefused::Malformed));
    }

    /// Blocker: port-0 sections in the BUNDLE group are bundle-only, which
    /// str0m applies as live sections, so they count toward the cap.
    #[test]
    fn bundle_only_sections_count_toward_the_cap() {
        let bundle_only = vec!["bundle-only:sendonly"; MAX_SENDING_SECTIONS + 1];
        assert_eq!(
            check_offer(&offer(&bundle_only, 7)).err(),
            Some(OfferRefused::TooManySections)
        );
        let mut mixed = vec!["sendonly"; MAX_SENDING_SECTIONS];
        mixed.push("bundle-only:sendrecv");
        assert_eq!(
            check_offer(&offer(&mixed, 7)).err(),
            Some(OfferRefused::TooManySections)
        );
        // str0m splits the group on spaces only, so a mid may hold a tab,
        // a vertical tab or a no-break space and still be one mid.
        for prefix in ["m\t", "m\u{b}", "m\u{a0}"] {
            assert_eq!(
                check_offer(&offer_with_mids(&bundle_only, 7, prefix)).err(),
                Some(OfferRefused::TooManySections),
                "mid prefix {prefix:?}"
            );
        }
    }

    /// Only the first session-level BUNDLE group is read, as str0m reads it.
    #[test]
    fn bundle_mids_mirror_str0m() {
        let sdp = "v=0\r\na=group:LS 0 1\r\na=group:BUNDLE a\tb  c\r\n\
                   a=group:BUNDLE d\r\nm=audio 9 x\r\na=group:BUNDLE e\r\n";
        assert_eq!(bundle_mids(sdp), vec![Mid::from("a\tb"), Mid::from("c")]);
        assert!(bundle_mids("a=group:BUNDLEX 0\r\n").is_empty());
    }

    #[test]
    fn the_session_id_names_the_peer_connection() {
        let a = check_offer(&offer(&["sendrecv"], 7)).unwrap();
        let b = check_offer(&offer(&["sendrecv"], 8)).unwrap();
        assert_eq!(session_of(&a), 7);
        assert_eq!(session_of(&b), 8);
    }
}
