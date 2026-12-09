//! Which connection a datagram on the shared media socket belongs to
//! (0028, *How it forwards*), without asking every connection.
//!
//! * A STUN check names the host's connection by its ICE username
//!   fragment (`USERNAME` = `<host ufrag>:<client ufrag>`, RFC 8445
//!   §7.2.2), so it is looked up by that.
//! * Anything else (DTLS, RTP, RTCP) comes from an address a STUN check
//!   already proved for that connection (ICE comes first), so it is
//!   looked up by its source address. Behind jkbase's SNAT, addresses are
//!   shared, so this map only ever points at the connection whose check
//!   last came from there, and the connection itself still has the final
//!   word (`Rtc::accepts`).
//!
//! A datagram that matches nothing costs two hash lookups.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;

use ofscp_core::wire::SessionId;

/// The most addresses remembered per connection: the client's candidate
/// pairs that answered checks recently.
const ADDRS_PER_PEER: usize = 8;

/// The STUN magic cookie (RFC 8489 §5).
const MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];

/// The STUN `USERNAME` attribute.
const USERNAME: u16 = 0x0006;

/// The routing tables.
#[derive(Debug, Default)]
pub struct Demux {
    ufrags: HashMap<String, SessionId>,
    ufrag_of: HashMap<SessionId, String>,
    addrs: HashMap<SocketAddr, SessionId>,
    addrs_of: HashMap<SessionId, VecDeque<SocketAddr>>,
}

impl Demux {
    /// The session `contents`, from `source`, is for, if any.
    pub fn route(&self, source: SocketAddr, contents: &[u8]) -> Option<&SessionId> {
        if is_stun(contents) {
            let ufrag = stun_local_ufrag(contents)?;
            self.ufrags.get(ufrag)
        } else {
            self.addrs.get(&source)
        }
    }

    /// `session`'s connection is now named `ufrag` in checks.
    pub fn set_ufrag(&mut self, session: &SessionId, ufrag: String) {
        if let Some(old) = self.ufrag_of.insert(session.clone(), ufrag.clone()) {
            self.ufrags.remove(&old);
        }
        self.ufrags.insert(ufrag, session.clone());
    }

    /// A check from `source` was accepted by `session`'s connection.
    pub fn learn(&mut self, source: SocketAddr, session: &SessionId) {
        match self.addrs.get(&source) {
            Some(s) if s == session => return,
            Some(other) => {
                let other = other.clone();
                if let Some(list) = self.addrs_of.get_mut(&other) {
                    list.retain(|a| *a != source);
                }
            }
            None => {}
        }
        self.addrs.insert(source, session.clone());
        let list = self.addrs_of.entry(session.clone()).or_default();
        list.push_back(source);
        if list.len() > ADDRS_PER_PEER
            && let Some(oldest) = list.pop_front()
        {
            self.addrs.remove(&oldest);
        }
    }

    /// Forget `session`'s connection.
    pub fn forget(&mut self, session: &SessionId) {
        if let Some(ufrag) = self.ufrag_of.remove(session) {
            self.ufrags.remove(&ufrag);
        }
        for addr in self.addrs_of.remove(session).unwrap_or_default() {
            self.addrs.remove(&addr);
        }
    }
}

/// Whether `contents` is STUN (RFC 7983 §7: first byte 0 to 3, and the
/// magic cookie).
pub fn is_stun(contents: &[u8]) -> bool {
    contents.first().is_some_and(|b| *b < 4) && contents.get(4..8) == Some(&MAGIC_COOKIE[..])
}

/// The host's part of a STUN message's `USERNAME`: what precedes `:`.
fn stun_local_ufrag(contents: &[u8]) -> Option<&str> {
    let mut rest = contents.get(20..)?;
    while rest.len() >= 4 {
        let kind = u16::from_be_bytes([rest[0], rest[1]]);
        let len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        let value = rest.get(4..4 + len)?;
        if kind == USERNAME {
            let name = std::str::from_utf8(value).ok()?;
            return name.split_once(':').map(|(local, _)| local);
        }
        // Attributes are padded to four bytes.
        rest = rest.get(4 + len.div_ceil(4) * 4..)?;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid(s: &str) -> SessionId {
        SessionId::new(s).unwrap()
    }

    fn stun(username: &str) -> Vec<u8> {
        let mut m = vec![0x00, 0x01, 0x00, 0x00];
        m.extend(MAGIC_COOKIE);
        m.extend([7; 12]);
        // An attribute before it, with padding.
        m.extend([0x80, 0x2a, 0x00, 0x03, 1, 2, 3, 0]);
        m.extend(USERNAME.to_be_bytes());
        m.extend(u16::try_from(username.len()).unwrap().to_be_bytes());
        m.extend(username.as_bytes());
        m
    }

    #[test]
    fn checks_route_by_ufrag_and_media_by_proven_address() {
        let (a, b) = (sid("cps_a"), sid("cps_b"));
        let addr: SocketAddr = "192.0.2.1:5000".parse().unwrap();
        let mut d = Demux::default();
        d.set_ufrag(&a, "hosta".into());
        d.set_ufrag(&b, "hostb".into());
        assert_eq!(d.route(addr, &stun("hostb:client")), Some(&b));
        assert_eq!(d.route(addr, &stun("nobody:client")), None);
        let rtp = [0x80, 0x60, 0, 1, 0, 0, 0, 0];
        assert_eq!(d.route(addr, &rtp), None, "no check proved it yet");
        d.learn(addr, &a);
        assert_eq!(d.route(addr, &rtp), Some(&a));
        // The same address (a shared NAT) now proven by b.
        d.learn(addr, &b);
        assert_eq!(d.route(addr, &rtp), Some(&b));
        d.forget(&b);
        assert_eq!(d.route(addr, &rtp), None);
        assert_eq!(d.route(addr, &stun("hostb:client")), None);
        // A restart renames a's connection.
        d.set_ufrag(&a, "hosta2".into());
        assert_eq!(d.route(addr, &stun("hosta:client")), None);
        assert_eq!(d.route(addr, &stun("hosta2:client")), Some(&a));
    }

    #[test]
    fn a_peer_keeps_only_its_latest_addresses() {
        let a = sid("cps_a");
        let mut d = Demux::default();
        let addrs: Vec<SocketAddr> = (0..=ADDRS_PER_PEER)
            .map(|i| SocketAddr::from(([192, 0, 2, 1], 5000 + u16::try_from(i).unwrap())))
            .collect();
        for addr in &addrs {
            d.learn(*addr, &a);
        }
        let rtp = [0x80, 0x60, 0, 1];
        assert_eq!(d.route(addrs[0], &rtp), None);
        assert_eq!(d.route(addrs[ADDRS_PER_PEER], &rtp), Some(&a));
    }

    #[test]
    fn truncated_stun_routes_nowhere() {
        let mut d = Demux::default();
        d.set_ufrag(&sid("cps_a"), "hosta".into());
        let mut m = stun("hosta:client");
        m.truncate(m.len() - 3);
        let addr: SocketAddr = "192.0.2.1:5000".parse().unwrap();
        assert_eq!(d.route(addr, &m), None);
        assert_eq!(d.route(addr, &[0x00, 0x01]), None);
    }
}
