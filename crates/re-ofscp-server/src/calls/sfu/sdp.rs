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
use str0m::media::Direction;

/// The most sections a client's offer may send on (audio or video,
/// direction `sendonly` or `sendrecv`, not rejected). There are four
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
    if sending_sections(&offer) > MAX_SENDING_SECTIONS {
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

/// The sections `offer` sends media on.
fn sending_sections(offer: &SdpOffer) -> usize {
    offer
        .media_lines
        .iter()
        .filter(|m| m.typ.is_media() && !m.disabled)
        .filter(|m| matches!(m.direction(), Direction::SendOnly | Direction::SendRecv))
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer(sections: &[&str], session: u64) -> String {
        let mut sdp = format!(
            "v=0\r\no=- {session} 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n\
             a=group:BUNDLE {}\r\n\
             a=fingerprint:sha-256 \
             AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA\r\n\
             a=ice-ufrag:abcd\r\na=ice-pwd:abcdefghijklmnopqrstuv\r\n",
            (0..sections.len())
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join(" ")
        );
        for (i, direction) in sections.iter().enumerate() {
            sdp.push_str(&format!(
                "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\n\
                 a=mid:{i}\r\na={direction}\r\na=rtcp-mux\r\na=setup:actpass\r\n\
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

    #[test]
    fn the_session_id_names_the_peer_connection() {
        let a = check_offer(&offer(&["sendrecv"], 7)).unwrap();
        let b = check_offer(&offer(&["sendrecv"], 8)).unwrap();
        assert_eq!(session_of(&a), 7);
        assert_eq!(session_of(&b), 8);
    }
}
