//! Origins named in configuration (`MEDIA_BASE_URL`, `ADMIN_BASE_URL`):
//! the hosts this server answers on besides `DOMAIN` (src/hosts.rs).

use re_ofscp_types::Authority;
use url::Url;

use crate::config::ConfigError;

/// `value` as an `https` origin: a host, a path of `/` at most, and no
/// query, fragment or credentials. The result's path is `/`.
pub fn https_origin(name: &'static str, value: &str) -> Result<Url, ConfigError> {
    let invalid = |reason: String| ConfigError::Invalid { name, reason };
    let mut url = Url::parse(value).map_err(|e| invalid(e.to_string()))?;
    if url.scheme() != "https" || url.host_str().is_none() {
        return Err(invalid("must be an https URL with a host".to_owned()));
    }
    if url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || !matches!(url.path(), "" | "/")
    {
        return Err(invalid(
            "must be an origin, without path, query, fragment or credentials".to_owned(),
        ));
    }
    url.set_path("/");
    Ok(url)
}

/// `host[:port]` of `url`, as a `Host` header names it (default port left
/// out, lower case).
pub fn url_authority(url: &Url) -> String {
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    }
}

/// The authority of `url` when it is not `domain`'s: a host of its own.
/// `domain`'s host on another port is refused: browsers do not isolate
/// cookies by port, so it would not be a host of its own.
pub fn separate_host(
    name: &'static str,
    url: &Url,
    domain: &Authority,
) -> Result<Option<String>, ConfigError> {
    let authority = url_authority(url);
    let domain = domain.to_string().to_ascii_lowercase();
    if authority == domain {
        return Ok(None);
    }
    if same_host(&authority, &domain) {
        return Err(ConfigError::Invalid {
            name,
            reason: "must not name DOMAIN's host on another port (cookies are not \
                     isolated by port)"
                .to_owned(),
        });
    }
    Ok(Some(authority))
}

/// Whether two `host[:port]` authorities (lower case) name the same host,
/// whatever their ports.
pub fn same_host(a: &str, b: &str) -> bool {
    host_part(a) == host_part(b)
}

/// `authority` without its `:port` (an IPv6 literal keeps its brackets).
fn host_part(authority: &str) -> &str {
    if authority.starts_with('[') {
        return authority
            .find(']')
            .map_or(authority, |end| &authority[..=end]);
    }
    authority
        .rsplit_once(':')
        .map_or(authority, |(host, _)| host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_origin_is_https_with_a_host_and_nothing_after_it() {
        let url = https_origin("X", "https://Files.Example").unwrap();
        assert_eq!(url.as_str(), "https://files.example/");
        assert_eq!(url_authority(&url), "files.example");
        let url = https_origin("X", "https://files.example:8443/").unwrap();
        assert_eq!(url_authority(&url), "files.example:8443");
        let url = https_origin("X", "https://files.example:443/").unwrap();
        assert_eq!(url_authority(&url), "files.example");
        for bad in [
            "http://files.example",
            "files.example",
            "https://files.example/media",
            "https://files.example/?a=1",
            "https://files.example/#x",
            "https://u:p@files.example/",
            "data:text/plain,x",
        ] {
            assert!(
                matches!(
                    https_origin("X", bad),
                    Err(ConfigError::Invalid { name: "X", .. })
                ),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_host_is_separate_unless_it_is_the_domain() {
        let domain = Authority::canonicalize("ProviderA.com").unwrap();
        let same = https_origin("X", "https://providera.com").unwrap();
        assert_eq!(separate_host("X", &same, &domain).unwrap(), None);
        let other = https_origin("X", "https://files.providera.com").unwrap();
        assert_eq!(
            separate_host("X", &other, &domain).unwrap().as_deref(),
            Some("files.providera.com")
        );
        let port = https_origin("X", "https://providera.com:8443").unwrap();
        assert!(matches!(
            separate_host("X", &port, &domain),
            Err(ConfigError::Invalid { name: "X", .. })
        ));
        let local = Authority::canonicalize("localhost:8090").unwrap();
        let elsewhere = https_origin("X", "https://localhost:8091").unwrap();
        assert!(separate_host("X", &elsewhere, &local).is_err());
        assert!(same_host("[::1]:8443", "[::1]"));
        assert!(!same_host("a.example:1", "b.example:1"));
    }
}
