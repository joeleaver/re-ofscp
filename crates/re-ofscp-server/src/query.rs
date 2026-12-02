//! Query parameters as an endpoint reads them (spec §2.5 *Repeated query
//! parameters*).
//!
//! The query is the one the request-target carries, which for a signed
//! request is exactly the one verified (§4.4.2 *Targets*). It is split by
//! the URL Standard's `application/x-www-form-urlencoded` parser: in a name
//! or value `+` is a space and each percent-encoded byte is decoded, once,
//! and a parameter without `=` has an empty value. So `?%6Cimit=9` sets
//! `limit`.
//!
//! An endpoint names the parameters the specification defines for it, and
//! [`QueryParams::defined`] answers `400` when the query gives one of them
//! more than once (`limit=5&%6Cimit=9` included). Any other parameter is
//! ignored, repeated or not. The check is the endpoint's own and is made
//! where it reads its parameters: after authentication, and after any `404`
//! for a resource that does not exist or is answered as if it did not.
//! [`QueryParams`] itself never rejects a request.

use std::collections::HashMap;
use std::convert::Infallible;

use axum::extract::FromRequestParts;
use axum::http::request::Parts;

use crate::problem::Problem;

/// The §7.2 paging parameters.
pub const PAGING: &[&str] = &["cursor", "direction", "limit"];

/// A request's query parameters, decoded, in the order sent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueryParams(Vec<(String, String)>);

/// A parameter the endpoint defines was given more than once: `400`
/// `bad_request` (§2.5).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("query parameter `{0}` is given more than once")]
pub struct Repeated(pub String);

impl From<Repeated> for Problem {
    fn from(e: Repeated) -> Self {
        Problem::bad_request().with_detail(e.to_string())
    }
}

impl QueryParams {
    /// The parameters of the raw query string `raw` (without its `?`).
    pub fn parse(raw: Option<&str>) -> Self {
        Self(
            form_urlencoded::parse(raw.unwrap_or("").as_bytes())
                .map(|(name, value)| (name.into_owned(), value.into_owned()))
                .collect(),
        )
    }

    /// The parameters among `names`, each with its value, or [`Repeated`]
    /// naming the first of them (in `names` order) that the query gives
    /// more than once. Parameters not in `names` are left out, repeated or
    /// not.
    pub fn defined(&self, names: &[&str]) -> Result<HashMap<String, String>, Repeated> {
        let mut found = HashMap::new();
        for name in names {
            let mut values = self.0.iter().filter(|(n, _)| n == name);
            if let Some((_, value)) = values.next() {
                if values.next().is_some() {
                    return Err(Repeated((*name).to_owned()));
                }
                found.insert((*name).to_owned(), value.clone());
            }
        }
        Ok(found)
    }
}

impl<S: Send + Sync> FromRequestParts<S> for QueryParams {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self::parse(parts.uri.query()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn defined(raw: &str, names: &[&str]) -> Result<HashMap<String, String>, Repeated> {
        QueryParams::parse(Some(raw)).defined(names)
    }

    fn map(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn single_parameters_are_read_decoded() {
        assert_eq!(
            defined("cursor=a%2Bb&direction=forward&limit=5", PAGING),
            Ok(map(&[
                ("cursor", "a+b"),
                ("direction", "forward"),
                ("limit", "5")
            ]))
        );
        // A name is decoded too: `%6C` is `l`.
        assert_eq!(defined("%6Cimit=9", PAGING), Ok(map(&[("limit", "9")])));
        // `+` is a space, in names and values.
        assert_eq!(
            defined("scope+type=a+b", &["scope type"]),
            Ok(map(&[("scope type", "a b")]))
        );
        assert_eq!(defined("", PAGING), Ok(HashMap::new()));
        assert_eq!(QueryParams::parse(None).defined(PAGING), Ok(HashMap::new()));
    }

    #[test]
    fn a_defined_parameter_given_twice_is_refused() {
        let repeated = |name: &str| Err(Repeated(name.to_owned()));
        assert_eq!(defined("limit=5&limit=9", PAGING), repeated("limit"));
        // The same value twice is still twice.
        assert_eq!(defined("limit=5&limit=5", PAGING), repeated("limit"));
        // Names are compared after decoding.
        assert_eq!(defined("limit=5&%6Cimit=9", PAGING), repeated("limit"));
        assert_eq!(defined("%6cimit=5&l%69mit=9", PAGING), repeated("limit"));
        // A parameter without `=` counts, as does one with an empty value.
        assert_eq!(defined("cursor&cursor=x", PAGING), repeated("cursor"));
        assert_eq!(
            defined("direction=&direction=", PAGING),
            repeated("direction")
        );
        // Wherever the copies are.
        assert_eq!(
            defined("cursor=a&limit=1&direction=forward&cursor=b", PAGING),
            repeated("cursor")
        );
    }

    #[test]
    fn other_parameters_are_ignored_repeated_or_not() {
        assert_eq!(
            defined("foo=1&foo=2&limit=3&LIMIT=4&limit%20=5", PAGING),
            Ok(map(&[("limit", "3")]))
        );
        // Empty pairs from stray `&`s are no parameters.
        assert_eq!(defined("&&limit=3&&", PAGING), Ok(map(&[("limit", "3")])));
        // A percent sign that encodes nothing is kept as it is, so it names
        // another parameter.
        assert_eq!(
            defined("%6Cimit=1&%limit=2", PAGING),
            Ok(map(&[("limit", "1")]))
        );
    }

    #[test]
    fn a_repeat_is_a_problem_400() {
        let problem = Problem::from(Repeated("limit".to_owned()));
        assert_eq!(problem.status(), axum::http::StatusCode::BAD_REQUEST);
    }
}
