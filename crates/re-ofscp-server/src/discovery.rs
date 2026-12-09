//! `GET /.well-known/ofscp-provider`, the provider discovery document (§3.1).
//!
//! The document depends on configuration, and on the operator's icon
//! (`provider_icon`), which an admin may change at any time. It is
//! serialized once at startup, and again whenever the icon changes, with a
//! strong `ETag` over its exact bytes: the next fetch after a change gets
//! the new document, and a cache that kept the old one revalidates within
//! [`CACHE_CONTROL_VALUE`]'s `max-age` and gets it then. Until the stored
//! icon has been read, the document has no icon and is served
//! [`UNCONFIRMED_CACHE_CONTROL`], so nobody keeps it.
//! Capabilities state only what this provider implements today; each one
//! grows as its feature lands (docs/decisions/0007).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue};
use axum::response::Response;
use re_ofscp_types::OFSCP_VERSION;
use re_ofscp_types::auth::RegistrationMode;
use re_ofscp_types::discovery::{
    Authentication, Capabilities, DiscoveryCapabilities, DiscoveryDocument, FederationCapabilities,
    Limits, ProviderInfo, RealtimeDelivery, Software,
};
use re_ofscp_types::groups::Tier;
use re_ofscp_types::wire::MessageType;

use crate::messages::validate::CREATABLE_KINDS;
use crate::{AppState, Config, etag};

/// The discovery path (§3.1).
pub const PATH: &str = "/.well-known/ofscp-provider";

/// `Cache-Control` on the document: short, so a rotated provider key or a
/// changed registration mode reaches peers within minutes (as Forumall).
pub const CACHE_CONTROL_VALUE: &str = "public, max-age=300, must-revalidate";

/// `Cache-Control` while the stored icon has not been read yet (the
/// database is unreachable): the document may lack an icon it has, so
/// every use must revalidate.
pub const UNCONFIRMED_CACHE_CONTROL: &str = "no-cache";

/// The account-recovery path (§4.1.3).
pub const RECOVER_PATH: &str = "/api/auth/recover";

/// Implementation name in `provider.software`.
pub const SOFTWARE_NAME: &str = "re-ofscp";

/// The document for `config`. `recovery` says whether recovery mail can
/// be sent, which alone puts `recovery_endpoint` in it (§4.1.3,
/// lost-conn/ofscp#71; docs/decisions/0033), and `max_upload_bytes` (§3.1)
/// is advertised when the provider stores uploads.
pub fn document(
    config: &Config,
    recovery: bool,
    max_upload_bytes: Option<u64>,
) -> DiscoveryDocument {
    let base = format!("https://{}", config.domain);
    // A closed provider SHOULD omit the endpoint (§4.1.1). The
    // configuration only ever holds a known mode.
    let registration_endpoint = (config.registration == RegistrationMode::Open
        || config.registration == RegistrationMode::Invite)
        .then(|| format!("{base}/api/auth/register"));
    DiscoveryDocument {
        provider: ProviderInfo {
            domain: config.domain.clone(),
            protocol_version: OFSCP_VERSION.to_owned(),
            software: Software {
                name: SOFTWARE_NAME.to_owned(),
                version: env!("CARGO_PKG_VERSION").to_owned(),
            },
            contact: config.contact.clone(),
            authentication: Authentication {
                login_endpoint: format!("{base}/api/auth/login"),
                registration_endpoint,
                // Only when recovery mail can be sent (§4.1.3).
                recovery_endpoint: recovery.then(|| format!("{base}{}", RECOVER_PATH)),
                registration: Some(config.registration.clone()),
            },
            public_keys: config.provider_key.public_entries(),
            // The operator's icon, when one is set ([`Discovery::set_icon`]).
            icon: None,
        },
        // Every capability this provider has an answer for is stated
        // explicitly, even when the answer is "none".
        capabilities: Capabilities {
            // What a create accepts, and reactions, which have their own
            // endpoints (§7.1).
            message_types: Some(
                CREATABLE_KINDS
                    .into_iter()
                    .chain([MessageType::Reaction])
                    .collect(),
            ),
            tiers: Some(
                Tier::ALL
                    .iter()
                    .map(|t| re_ofscp_types::wire::Tier::from(t.as_str()))
                    .collect(),
            ),
            metadata_schemas: None,
            limits: max_upload_bytes.map(|max| Limits {
                max_upload_bytes: Some(max),
            }),
            // Remote actors connect to our own `/api/ws` (§8.5).
            federation: Some(FederationCapabilities {
                realtime_delivery: Some(RealtimeDelivery::DirectWs),
            }),
            // The known-providers list is always kept, and shared only
            // when the operator opts in; the discovery feed is always
            // offered (§8.6, §11.2; docs/decisions/0034).
            discovery: Some(DiscoveryCapabilities {
                shares_known_providers: Some(config.share_known_providers),
                discover_feed: Some(true),
            }),
            // Calls are hosted once the operator switches them on and an ICE
            // provider is configured (§9.1; `calls::host`), and then only
            // `mesh` (`CallsConfig::capabilities`; decision 0028,
            // *Delivery*). Otherwise the §9.1 refusals apply.
            calls: config.calls.capabilities(),
            // §6.8 blocking is served (docs/decisions/0030): the block
            // routes, the contact refusals at each §6.7 *Blocks* step, the
            // privacy and notification effects. §6.9 DM consent is served
            // too: the DM gate (`dms::gate`), message requests, the
            // DM-settings routes and accept and decline (decision 0030).
            blocking: Some(true),
            dm_consent: Some(true),
        },
        endpoints: None,
    }
}

/// Why the document could not be prepared.
#[derive(Debug, thiserror::Error)]
pub enum PublishError {
    #[error("serializing the discovery document: {0}")]
    Json(#[from] serde_json::Error),
    #[error("discovery entity tag is not a header value: {0}")]
    EntityTag(#[from] axum::http::header::InvalidHeaderValue),
}

/// The serialized document and its entity tag.
#[derive(Debug, Clone)]
pub struct Published {
    body: Bytes,
    etag: HeaderValue,
}

impl Published {
    /// Serialize `doc`.
    fn of(doc: &DiscoveryDocument) -> Result<Self, PublishError> {
        let body = serde_json::to_vec(doc)?;
        let etag = etag::strong(&body)?;
        Ok(Self {
            body: body.into(),
            etag,
        })
    }

    /// The entity tag, quoted.
    pub fn etag(&self) -> &HeaderValue {
        &self.etag
    }

    /// The JSON bytes served.
    pub fn body(&self) -> &[u8] {
        &self.body
    }
}

/// The document served: configuration's, with the operator's icon.
#[derive(Debug)]
pub struct Discovery {
    /// The document without an icon.
    base: DiscoveryDocument,
    /// What is served now.
    current: RwLock<Arc<Published>>,
    /// Whether the stored icon has been read (or set) since startup.
    icon_known: AtomicBool,
}

impl Discovery {
    /// `config`'s document (see [`document`]), with no icon until
    /// [`Discovery::set_icon`].
    pub fn new(
        config: &Config,
        recovery: bool,
        max_upload_bytes: Option<u64>,
    ) -> Result<Self, PublishError> {
        let base = document(config, recovery, max_upload_bytes);
        let current = RwLock::new(Arc::new(Published::of(&base)?));
        Ok(Self {
            base,
            current,
            icon_known: AtomicBool::new(false),
        })
    }

    /// Serve `icon` as `provider.icon` from now on (none for `None`), and
    /// count the icon as known. The caller passes only a stable `https`
    /// URL of an upload this provider hosts (§3.1; `provider_icon`).
    pub fn set_icon(&self, icon: Option<&str>) -> Result<(), PublishError> {
        let mut doc = self.base.clone();
        doc.provider.icon = icon.map(str::to_owned);
        let published = Arc::new(Published::of(&doc)?);
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = published;
        self.icon_known.store(true, Ordering::Release);
        Ok(())
    }

    /// Whether the stored icon has been read since startup.
    pub fn icon_known(&self) -> bool {
        self.icon_known.load(Ordering::Acquire)
    }

    /// What is served now.
    pub fn current(&self) -> Arc<Published> {
        self.current
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The JSON bytes served now.
    pub fn body(&self) -> Bytes {
        self.current().body.clone()
    }
}

/// `GET /.well-known/ofscp-provider`. The first fetch after startup reads
/// the stored icon, if nothing has yet (`provider_icon`).
pub async fn get(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !state.discovery.icon_known() {
        state.provider_icon.load_for_discovery().await;
    }
    let cache_control = match state.discovery.icon_known() {
        true => CACHE_CONTROL_VALUE,
        false => UNCONFIRMED_CACHE_CONTROL,
    };
    let published = state.discovery.current();
    etag::json_response(
        &headers,
        HeaderValue::from_static(cache_control),
        published.etag.clone(),
        published.body.clone(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(pairs: &'static [(&'static str, &'static str)]) -> Config {
        Config::from_lookup(|k| {
            pairs.iter().find(|(pk, _)| *pk == k).map_or_else(
                || match k {
                    "DOMAIN" => Some("Social.Example:8443".to_owned()),
                    "PROVIDER_SIGNING_KEY" => {
                        Some("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=".to_owned())
                    }
                    _ => None,
                },
                |(_, v)| Some((*v).to_owned()),
            )
        })
        .unwrap()
    }

    #[test]
    fn invite_provider_advertises_endpoint_mode_and_key() {
        let c = config(&[]);
        let doc = document(&c, false, None);
        assert_eq!(doc.provider.domain.as_str(), "social.example:8443");
        let auth = &doc.provider.authentication;
        assert_eq!(
            auth.login_endpoint,
            "https://social.example:8443/api/auth/login"
        );
        assert_eq!(
            auth.registration_endpoint.as_deref(),
            Some("https://social.example:8443/api/auth/register")
        );
        assert_eq!(auth.registration, Some(RegistrationMode::Invite));
        assert_eq!(doc.provider.public_keys, c.provider_key.public_entries());
    }

    #[test]
    fn the_upload_limit_is_advertised_only_when_uploads_are_stored() {
        let c = config(&[]);
        assert_eq!(document(&c, false, None).capabilities.limits, None);
        let limits = document(&c, false, Some(1234)).capabilities.limits;
        assert_eq!(limits.and_then(|l| l.max_upload_bytes), Some(1234));
    }

    #[test]
    fn open_provider_advertises_the_endpoint_and_mode() {
        let doc = document(&config(&[("REGISTRATION", "open")]), false, None);
        let auth = &doc.provider.authentication;
        assert_eq!(
            auth.registration_endpoint.as_deref(),
            Some("https://social.example:8443/api/auth/register")
        );
        assert_eq!(auth.registration, Some(RegistrationMode::Open));
        let json = serde_json::to_value(&doc).unwrap();
        assert_eq!(json["provider"]["authentication"]["registration"], "open");
    }

    #[test]
    fn closed_provider_omits_the_registration_endpoint() {
        let doc = document(&config(&[("REGISTRATION", "closed")]), false, None);
        let auth = &doc.provider.authentication;
        assert_eq!(auth.registration_endpoint, None);
        assert_eq!(auth.registration, Some(RegistrationMode::Closed));
        let json = serde_json::to_value(&doc).unwrap();
        assert!(
            json["provider"]["authentication"]
                .get("registration_endpoint")
                .is_none()
        );
        assert_eq!(json["provider"]["authentication"]["registration"], "closed");
    }

    #[test]
    fn recovery_is_advertised_only_when_mail_can_be_sent() {
        let c = config(&[]);
        assert_eq!(
            document(&c, false, None)
                .provider
                .authentication
                .recovery_endpoint,
            None
        );
        let json = serde_json::to_value(document(&c, false, None)).unwrap();
        assert!(
            json["provider"]["authentication"]
                .get("recovery_endpoint")
                .is_none()
        );
        assert_eq!(
            document(&c, true, None)
                .provider
                .authentication
                .recovery_endpoint
                .as_deref(),
            Some("https://social.example:8443/api/auth/recover")
        );
    }

    #[test]
    fn discovery_capabilities_follow_the_configuration() {
        let caps = |pairs| {
            document(&config(pairs), false, None)
                .capabilities
                .discovery
                .unwrap()
        };
        let off = caps(&[]);
        assert_eq!(off.shares_known_providers, Some(false));
        assert_eq!(off.discover_feed, Some(true));
        let on = caps(&[("SHARE_KNOWN_PROVIDERS", "true")]);
        assert_eq!(on.shares_known_providers, Some(true));
    }

    #[test]
    fn an_icon_set_is_served_until_removed() {
        let d = Discovery::new(&config(&[]), false, None).unwrap();
        assert!(!d.icon_known());
        let before = d.current().etag().clone();
        let json = |d: &Discovery| serde_json::from_slice::<serde_json::Value>(&d.body()).unwrap();
        assert!(json(&d)["provider"].get("icon").is_none());
        d.set_icon(Some("https://social.example:8443/media/t/icon.png"))
            .unwrap();
        assert!(d.icon_known());
        assert_eq!(
            json(&d)["provider"]["icon"],
            "https://social.example:8443/media/t/icon.png"
        );
        assert_ne!(d.current().etag(), &before);
        d.set_icon(None).unwrap();
        assert!(json(&d)["provider"].get("icon").is_none());
        assert_eq!(d.current().etag(), &before);
    }

    #[test]
    fn blocking_and_dm_consent_are_advertised() {
        let caps = document(&config(&[]), false, None).capabilities;
        assert_eq!(caps.blocking, Some(true));
        assert_eq!(caps.dm_consent, Some(true));
    }
}
