//! The provider's own settings as the admin API (`/api/admin/provider/*`)
//! shows them: for now its icon, discovery's `provider.icon` (spec §3.1;
//! docs/decisions/0029 *Provider icon*). Like the rest of this provider's
//! admin JSON, the payloads are camelCase.
//!
//! The icon is set by uploading the image itself
//! (`PUT /api/admin/provider/icon`, the body being the image's bytes),
//! removed by `DELETE`, and read with `GET`.

use serde::{Deserialize, Serialize};

/// The image types an icon may be: the raster formats every client can
/// draw. The server confirms the type from the bytes, whatever was sent.
pub const ICON_TYPES: [&str; 5] = [
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    "image/avif",
];

/// `GET /api/admin/provider/icon`, and the answer to setting one. The
/// default is a provider without media.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ProviderIconState {
    /// Whether this provider stores media. Without it there is no icon,
    /// and none can be set.
    pub media: bool,
    /// The largest icon accepted, in bytes (`MEDIA_MAX_UPLOAD_BYTES`), when
    /// media is stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    /// The icon, if one is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<ProviderIconView>,
}

/// The icon that is set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ProviderIconView {
    /// Its URL: a stable URL of an upload this provider hosts.
    pub url: String,
    /// Whether discovery carries it. Only an `https` URL is served there
    /// (§3.1), and only while media is stored.
    pub in_discovery: bool,
    /// The admin who set it.
    pub set_by: String,
    /// When, RFC 3339.
    pub set_at: String,
}
