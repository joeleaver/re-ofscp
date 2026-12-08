//! Media configuration (`MEDIA_*`, docs/decisions/0028).

use re_ofscp_types::Authority;
use url::Url;

use crate::config::{ConfigError, Redacted, positive};

/// Default `MEDIA_MAX_UPLOAD_BYTES`: 25 MiB, the figure §3.1's example
/// advertises.
pub const DEFAULT_MAX_UPLOAD_BYTES: usize = 25 * 1024 * 1024;
/// Default `MEDIA_USER_QUOTA_BYTES`: 1 GiB per account.
pub const DEFAULT_USER_QUOTA_BYTES: usize = 1024 * 1024 * 1024;
/// Default `MEDIA_BUFFER_BYTES`: upload bytes held in memory at once.
pub const DEFAULT_BUFFER_BYTES: usize = 256 * 1024 * 1024;
/// The S3 region when `MEDIA_S3_REGION` is unset (jkbase's).
pub const DEFAULT_REGION: &str = "us-east-1";

/// The path under which this server answers attachment `GET`s.
pub const SERVE_PREFIX: &str = "/media";

/// How media is set up.
#[derive(Debug, Clone)]
pub struct MediaConfig {
    /// The object store, or `None` when no `MEDIA_S3_*` variable is set
    /// (media is then off unless a store is plugged in, as tests do).
    pub s3: Option<S3Config>,
    /// What attachment URLs start with: `{origin}/media/`, where the
    /// origin is `MEDIA_BASE_URL` (default `https://{DOMAIN}`);
    /// `{token}/{name}` follows.
    pub base_url: Url,
    /// The attachment host (`host[:port]`, lower case) when
    /// `MEDIA_BASE_URL` names one other than `DOMAIN`. That host then
    /// serves attachments and nothing else, and `DOMAIN` serves none
    /// (§5.8: attachments SHOULD come from an origin serving no web
    /// client).
    pub separate_host: Option<String>,
    /// Largest file, and largest thumbnail, accepted (`413` beyond).
    pub max_upload_bytes: usize,
    /// Stored bytes each account may hold.
    pub user_quota_bytes: usize,
    /// Upload bytes held in memory at once across the provider.
    pub buffer_bytes: usize,
}

/// The S3-compatible object store holding the bytes.
#[derive(Debug, Clone)]
pub struct S3Config {
    /// `MEDIA_S3_ENDPOINT`: `https`, or `http` to a loopback address
    /// (local development).
    pub endpoint: Url,
    /// `MEDIA_S3_BUCKET`.
    pub bucket: String,
    /// `MEDIA_S3_REGION` (default [`DEFAULT_REGION`]).
    pub region: String,
    /// `MEDIA_S3_ACCESS_KEY_ID`.
    pub access_key_id: String,
    /// `MEDIA_S3_SECRET_ACCESS_KEY`.
    pub secret_access_key: Redacted<String>,
}

/// The variables that configure the object store; all four or none.
const S3_REQUIRED: [&str; 4] = [
    "MEDIA_S3_ENDPOINT",
    "MEDIA_S3_BUCKET",
    "MEDIA_S3_ACCESS_KEY_ID",
    "MEDIA_S3_SECRET_ACCESS_KEY",
];

impl MediaConfig {
    /// Read the `MEDIA_*` variables through `get`, for the provider
    /// `domain`.
    pub fn from_lookup(
        get: &impl Fn(&str) -> Option<String>,
        domain: &Authority,
    ) -> Result<Self, ConfigError> {
        let value = |k: &str| {
            get(k)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let base_url = base_url(&value("MEDIA_BASE_URL").unwrap_or(format!("https://{domain}")))?;
        let authority = url_authority(&base_url);
        let separate_host =
            (authority != domain.to_string().to_ascii_lowercase()).then_some(authority);
        Ok(Self {
            s3: s3(&value)?,
            base_url,
            separate_host,
            max_upload_bytes: positive(get, "MEDIA_MAX_UPLOAD_BYTES", DEFAULT_MAX_UPLOAD_BYTES)?,
            user_quota_bytes: positive(get, "MEDIA_USER_QUOTA_BYTES", DEFAULT_USER_QUOTA_BYTES)?,
            buffer_bytes: positive(get, "MEDIA_BUFFER_BYTES", DEFAULT_BUFFER_BYTES)?,
        })
    }
}

fn invalid(name: &'static str, reason: impl Into<String>) -> ConfigError {
    ConfigError::Invalid {
        name,
        reason: reason.into(),
    }
}

/// `MEDIA_BASE_URL`: an `https` origin (a path of `/` at most, no query,
/// fragment or credentials); attachments are under its `/media/`, the
/// one place this server routes them.
fn base_url(v: &str) -> Result<Url, ConfigError> {
    const NAME: &str = "MEDIA_BASE_URL";
    let mut url = Url::parse(v).map_err(|e| invalid(NAME, e.to_string()))?;
    if url.scheme() != "https" || url.host_str().is_none() {
        return Err(invalid(NAME, "must be an https URL with a host"));
    }
    if url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || !matches!(url.path(), "" | "/")
    {
        return Err(invalid(
            NAME,
            "must be an origin, without path, query, fragment or credentials",
        ));
    }
    url.set_path(&format!("{SERVE_PREFIX}/"));
    Ok(url)
}

/// `host[:port]` of `url`, as a Host header names it (default port left
/// out, lower case).
fn url_authority(url: &Url) -> String {
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    }
}

fn s3(value: &impl Fn(&str) -> Option<String>) -> Result<Option<S3Config>, ConfigError> {
    let set: Vec<&str> = S3_REQUIRED
        .iter()
        .copied()
        .filter(|k| value(k).is_some())
        .collect();
    if set.is_empty() {
        return Ok(None);
    }
    if let Some(missing) = S3_REQUIRED.iter().find(|k| !set.contains(k)) {
        return Err(ConfigError::Missing(missing));
    }
    let get = |k: &'static str| value(k).ok_or(ConfigError::Missing(k));
    let endpoint = get("MEDIA_S3_ENDPOINT")?;
    let endpoint =
        Url::parse(&endpoint).map_err(|e| invalid("MEDIA_S3_ENDPOINT", e.to_string()))?;
    let loopback_http = endpoint.scheme() == "http" && is_loopback_host(&endpoint);
    if !(endpoint.scheme() == "https" || loopback_http) || endpoint.host_str().is_none() {
        return Err(invalid(
            "MEDIA_S3_ENDPOINT",
            "must be an https URL (http only to a loopback address)",
        ));
    }
    let bucket = get("MEDIA_S3_BUCKET")?;
    if !is_bucket_name(&bucket) {
        return Err(invalid(
            "MEDIA_S3_BUCKET",
            "must be 3-63 characters of a-z, 0-9 and '-'",
        ));
    }
    Ok(Some(S3Config {
        endpoint,
        bucket,
        region: value("MEDIA_S3_REGION").unwrap_or_else(|| DEFAULT_REGION.to_owned()),
        access_key_id: get("MEDIA_S3_ACCESS_KEY_ID")?,
        secret_access_key: Redacted(get("MEDIA_S3_SECRET_ACCESS_KEY")?),
    }))
}

/// Whether `url`'s host is a loopback address or `localhost`.
fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(a)) => a.is_loopback(),
        Some(url::Host::Ipv6(a)) => a.is_loopback(),
        Some(url::Host::Domain(d)) => d == "localhost",
        None => false,
    }
}

/// An S3 bucket name as jkbase (and path-style S3) accepts it.
fn is_bucket_name(name: &str) -> bool {
    (3..=63).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn domain() -> Authority {
        Authority::parse_canonical("social.example").unwrap()
    }

    fn read(vars: &[(&str, &str)]) -> Result<MediaConfig, ConfigError> {
        let vars: Vec<(String, String)> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        MediaConfig::from_lookup(
            &|k: &str| vars.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone()),
            &domain(),
        )
    }

    const S3: [(&str, &str); 4] = [
        ("MEDIA_S3_ENDPOINT", "https://storage.example"),
        ("MEDIA_S3_BUCKET", "media-bucket"),
        ("MEDIA_S3_ACCESS_KEY_ID", "JKBA123"),
        ("MEDIA_S3_SECRET_ACCESS_KEY", "s3cr3t"),
    ];

    #[test]
    fn defaults_leave_media_off_with_urls_on_our_own_host() {
        let c = read(&[]).unwrap();
        assert!(c.s3.is_none());
        assert_eq!(c.base_url.as_str(), "https://social.example/media/");
        assert_eq!(c.max_upload_bytes, DEFAULT_MAX_UPLOAD_BYTES);
        assert_eq!(c.user_quota_bytes, DEFAULT_USER_QUOTA_BYTES);
        assert_eq!(c.buffer_bytes, DEFAULT_BUFFER_BYTES);
    }

    #[test]
    fn all_four_s3_variables_turn_it_on() {
        let c = read(&S3).unwrap();
        let s3 = c.s3.unwrap();
        assert_eq!(s3.endpoint.as_str(), "https://storage.example/");
        assert_eq!(s3.bucket, "media-bucket");
        assert_eq!(s3.region, DEFAULT_REGION);
        assert_eq!(s3.secret_access_key.0, "s3cr3t");
        assert!(!format!("{s3:?}").contains("s3cr3t"));
    }

    #[test]
    fn some_s3_variables_name_the_missing_one() {
        for (skip, (missing, _)) in S3.iter().enumerate() {
            let vars: Vec<_> = S3
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != skip)
                .map(|(_, kv)| *kv)
                .collect();
            match read(&vars) {
                Err(ConfigError::Missing(name)) => assert_eq!(name, *missing),
                other => panic!("expected Missing, got {other:?}"),
            }
        }
    }

    #[test]
    fn the_endpoint_is_https_or_loopback_http() {
        let with = |endpoint: &'static str| {
            let mut vars = S3.to_vec();
            vars[0] = ("MEDIA_S3_ENDPOINT", endpoint);
            read(&vars)
        };
        assert!(with("http://127.0.0.1:9000").is_ok());
        assert!(with("http://localhost:9000").is_ok());
        assert!(with("http://storage.example").is_err());
        assert!(with("ftp://storage.example").is_err());
    }

    #[test]
    fn bucket_names_are_checked() {
        for bad in ["ab", "Upper", "under_score", "-lead", "trail-"] {
            let mut vars = S3.to_vec();
            vars[1] = ("MEDIA_S3_BUCKET", bad);
            assert!(read(&vars).is_err(), "{bad}");
        }
    }

    #[test]
    fn by_default_attachments_are_under_the_domain() {
        let c = read(&[]).unwrap();
        assert_eq!(c.base_url.as_str(), format!("https://{}/media/", domain()));
        assert_eq!(c.separate_host, None);
        let c = read(&[("MEDIA_BASE_URL", &format!("https://{}/", domain()))]).unwrap();
        assert_eq!(c.separate_host, None);
    }

    #[test]
    fn the_base_url_is_an_https_origin() {
        let c = read(&[("MEDIA_BASE_URL", "https://Files.Example")]).unwrap();
        assert_eq!(c.base_url.as_str(), "https://files.example/media/");
        assert_eq!(c.separate_host.as_deref(), Some("files.example"));
        let c = read(&[("MEDIA_BASE_URL", "https://files.example:8443/")]).unwrap();
        assert_eq!(c.separate_host.as_deref(), Some("files.example:8443"));
        for bad in [
            "http://files.example",
            "https://files.example/m",
            "https://files.example/?x=1",
            "https://u:p@files.example/",
            "not a url",
        ] {
            assert!(read(&[("MEDIA_BASE_URL", bad)]).is_err(), "{bad}");
        }
    }

    #[test]
    fn limits_must_be_positive() {
        assert!(read(&[("MEDIA_MAX_UPLOAD_BYTES", "0")]).is_err());
        let c = read(&[("MEDIA_MAX_UPLOAD_BYTES", "1000")]).unwrap();
        assert_eq!(c.max_upload_bytes, 1000);
    }
}
