//! The known-providers screen's logic (docs/decisions/0034): how an entry
//! reads, and the add form. The server checks again and more (the
//! federation policy, this provider's own domain, the bound); this catches
//! typing mistakes before a request is sent.

use re_ofscp_types::Authority;
use re_ofscp_types::peers::{
    AddKnownProvider, KnownProviderView, MAX_PEER_NAME_LEN, MAX_PEER_NOTE_LEN, PeerSource,
};

use super::Invalid;

/// Where an entry came from, as people read it.
pub fn source_label(source: PeerSource) -> &'static str {
    match source {
        PeerSource::Federated => "Learned from federation",
        PeerSource::Manual => "Added by an admin",
    }
}

/// What removing `peer` will do, for the confirmation.
pub fn remove_warning(peer: &KnownProviderView) -> String {
    match peer.source {
        PeerSource::Federated => format!(
            "{} will be removed. It is learned again the next time one of its users' signatures verifies here; deny it in Federation to keep it off.",
            peer.domain
        ),
        PeerSource::Manual => format!("{} will be removed from the list.", peer.domain),
    }
}

/// What sharing means, for the screen's header.
pub fn sharing_text(shared: bool) -> &'static str {
    if shared {
        "Shared: anyone can read the permitted entries (domain, name and when added) at /api/providers. Notes stay private."
    } else {
        "Not shared: /api/providers answers 403. Set SHARE_KNOWN_PROVIDERS=true to share it."
    }
}

fn bounded(value: &str, max: usize, what: &str) -> Result<Option<String>, Invalid> {
    let value = value.trim();
    if value.chars().count() > max {
        return Err(Invalid::new(format!("{what} is at most {max} characters.")));
    }
    if value.chars().any(char::is_control) {
        return Err(Invalid::new(format!("{what} must be a single line.")));
    }
    Ok((!value.is_empty()).then(|| value.to_owned()))
}

/// The add form as a request.
pub fn add_provider(domain: &str, name: &str, note: &str) -> Result<AddKnownProvider, Invalid> {
    let domain = domain.trim();
    if domain.is_empty() {
        return Err(Invalid::new("Enter a provider's domain."));
    }
    let domain = Authority::canonicalize(domain)
        .map_err(|e| Invalid::new(format!("Not a provider's domain: {e}.")))?;
    Ok(AddKnownProvider {
        domain: domain.to_string(),
        name: bounded(name, MAX_PEER_NAME_LEN, "A name")?,
        note: bounded(note, MAX_PEER_NOTE_LEN, "A note")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_provider_is_canonicalized_before_it_is_sent() {
        let r = add_provider("  Peer.Example ", " Peer ", "").unwrap();
        assert_eq!(r.domain, "peer.example");
        assert_eq!(r.name.as_deref(), Some("Peer"));
        assert_eq!(r.note, None);
        assert_eq!(
            add_provider("peer.example:8443", "", "met at a meetup")
                .unwrap()
                .note
                .as_deref(),
            Some("met at a meetup")
        );
    }

    #[test]
    fn bad_providers_are_caught_with_a_message() {
        for (domain, name, note) in [
            ("", "", ""),
            ("   ", "", ""),
            ("https://peer.example", "", ""),
            ("not a domain", "", ""),
            ("peer.example", "two\nlines", ""),
        ] {
            let e = add_provider(domain, name, note).unwrap_err();
            assert!(!e.0.is_empty(), "{domain}");
        }
        let long = "x".repeat(MAX_PEER_NAME_LEN + 1);
        assert!(add_provider("peer.example", &long, "").is_err());
        let fits = "x".repeat(MAX_PEER_NOTE_LEN);
        assert!(add_provider("peer.example", "", &fits).is_ok());
        let long = "x".repeat(MAX_PEER_NOTE_LEN + 1);
        assert!(add_provider("peer.example", "", &long).is_err());
    }

    #[test]
    fn removing_a_federated_peer_says_it_comes_back() {
        let mut peer = KnownProviderView {
            domain: "peer.example".into(),
            source: PeerSource::Federated,
            name: String::new(),
            note: String::new(),
            added_by: String::new(),
            added_at: "2026-01-01T00:00:00Z".into(),
            last_seen_at: "2026-01-01T00:00:00Z".into(),
            denied: false,
        };
        assert!(remove_warning(&peer).contains("learned again"));
        peer.source = PeerSource::Manual;
        assert!(!remove_warning(&peer).contains("learned again"));
        assert!(sharing_text(false).contains("403"));
    }
}
