//! The optional body of a group join (§5.7 *Request body*,
//! `join-create-request.json`, lost-conn/ofscp#44).
//!
//! It is judged in two steps. [`JoinBody::read`] refuses a non-empty body
//! that is not JSON, on every join. [`JoinBody::into_message`] applies the
//! schema and the provider's length limit, and is called only by the join
//! that uses the body: a non-member's, to a group whose effective policy is
//! `request`. Every other join ignores a JSON body, whatever it holds.

use re_ofscp_types::wire::JoinCreate;
use serde::de::IgnoredAny;

use super::validate::Invalid;
use crate::optional_body;

/// Longest join-request message, in characters (provider policy, which
/// §5.7 allows).
pub const MAX_JOIN_MESSAGE: usize = 500;

/// A join body known to be absent, empty or JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JoinBody<'a>(Option<&'a str>);

impl<'a> JoinBody<'a> {
    /// The body of a join request. Only a zero-length body counts as none;
    /// anything else, white space included, must be JSON.
    pub fn read(bytes: &'a [u8]) -> Result<Self, Invalid> {
        let Some(bytes) = optional_body::present(bytes) else {
            return Ok(Self(None));
        };
        // Syntax alone: `IgnoredAny` builds nothing, so it refuses no JSON
        // for its depth or its numbers. The bounds on other bodies do not
        // apply: no part of this one but a string is used (decision 0025).
        // `IgnoredAny` does not check the encoding of the strings it skips,
        // hence the UTF-8 check.
        let text = std::str::from_utf8(bytes).map_err(|_| not_json())?;
        serde_json::from_str::<IgnoredAny>(text).map_err(|_| not_json())?;
        Ok(Self(Some(text)))
    }

    /// The `message`, exactly as sent, if the body matches the schema and
    /// the message is at most [`MAX_JOIN_MESSAGE`] characters.
    pub fn into_message(self) -> Result<Option<String>, Invalid> {
        let Some(text) = self.0 else {
            return Ok(None);
        };
        // An object, as the schema says. `JoinCreate` refuses anything else
        // too; checking first gives the caller a plain answer.
        if !text.trim_ascii_start().starts_with('{') {
            return Err(Invalid("the join body must be a JSON object".to_owned()));
        }
        let JoinCreate { message } =
            serde_json::from_str(text).map_err(|e| Invalid(format!("invalid join body: {e}")))?;
        if message
            .as_ref()
            .is_some_and(|m| m.chars().count() > MAX_JOIN_MESSAGE)
        {
            return Err(Invalid(format!(
                "`message` is longer than {MAX_JOIN_MESSAGE} characters"
            )));
        }
        Ok(message)
    }
}

fn not_json() -> Invalid {
    Invalid("the join body is not JSON".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(body: &str) -> Result<Option<String>, Invalid> {
        JoinBody::read(body.as_bytes()).unwrap().into_message()
    }

    #[test]
    fn only_json_and_the_empty_body_are_read() {
        for ok in ["", "{}", " {} ", "null", "[1]", "\"x\"", "1e999"] {
            assert!(JoinBody::read(ok.as_bytes()).is_ok(), "{ok}");
        }
        for bad in [" ", "\n", "nonsense", "{", "{}{}", "{'message':1}"] {
            assert!(JoinBody::read(bad.as_bytes()).is_err(), "{bad:?}");
        }
        assert!(JoinBody::read(b"{\"message\":\"\xff\"}").is_err());
        assert!(JoinBody::read(b"\xef\xbb\xbf{}").is_err(), "a BOM");
        // Depth and number range are not syntax.
        let deep = format!("{}{}", "[".repeat(5000), "]".repeat(5000));
        assert!(JoinBody::read(deep.as_bytes()).is_ok());
    }

    #[test]
    fn messages_are_optional_and_kept_as_sent() {
        assert_eq!(message(""), Ok(None));
        assert_eq!(message("{}"), Ok(None));
        assert_eq!(message(r#"{"x": 1e999}"#), Ok(None));
        for m in ["", "   ", " hi ", "a\nb"] {
            let body = serde_json::json!({ "message": m }).to_string();
            assert_eq!(message(&body), Ok(Some(m.to_owned())));
        }
    }

    #[test]
    fn a_body_off_the_schema_is_refused() {
        for bad in [
            r#"{"message": null}"#,
            r#"{"message": 5}"#,
            r#"{"message": ["hi"]}"#,
            r#"{"message": "a", "message": "b"}"#,
            r#"["hi"]"#,
            r#""hi""#,
            "null",
            "[]",
            // A lone surrogate is JSON, but no string here can hold one.
            r#"{"message": "\ud800"}"#,
            r#"{"\udc00": 1}"#,
        ] {
            assert!(message(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn messages_are_bounded_in_characters() {
        let at_limit = "ü".repeat(MAX_JOIN_MESSAGE);
        let body = |m: &str| serde_json::json!({ "message": m }).to_string();
        assert_eq!(message(&body(&at_limit)), Ok(Some(at_limit.clone())));
        assert!(message(&body(&format!("{at_limit}!"))).is_err());
    }
}
