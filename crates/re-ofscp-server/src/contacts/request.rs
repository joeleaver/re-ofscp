//! Reading contact requests (§6.7): the `POST /api/me/contacts` body and
//! the federation route's `ContactEvent`. Every check here answers `400`
//! and records nothing. Bodies are read with the bounded JSON reader
//! (docs/decisions/0025); members other than those named are ignored.

use re_ofscp_types::Actor;
use serde_json::{Map, Value};

use super::decide::Action;

/// Why a request was refused with `400`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invalid(pub String);

/// A federation contact event (`contact-event.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// What `from` does.
    pub action: Action,
    /// The acting user, who must be the signer.
    pub from: Actor,
    /// The counterparty, who must be local here.
    pub to: Actor,
}

fn object(body: &[u8]) -> Result<Map<String, Value>, Invalid> {
    let value: Value = crate::json_text::from_slice(body)
        .map_err(|e| Invalid(format!("the body must be a JSON object: {e}")))?;
    match value {
        Value::Object(obj) => Ok(obj),
        _ => Err(Invalid("the body must be a JSON object".to_owned())),
    }
}

/// The member `name` of `obj`: a canonical actor (§2.2), exactly as it is
/// rendered (no other spelling of the domain).
fn actor(obj: &Map<String, Value>, name: &str) -> Result<Actor, Invalid> {
    let bad = || Invalid(format!("`{name}` must be a canonical actor, handle@domain"));
    match obj.get(name) {
        Some(Value::String(s)) => Actor::parse_canonical(s).map_err(|_| bad()),
        _ => Err(bad()),
    }
}

/// Read a `POST /api/me/contacts` body (`contact-create-request.json`):
/// the user asked.
pub fn create_body(body: &[u8]) -> Result<Actor, Invalid> {
    actor(&object(body)?, "user")
}

/// Read a `POST /api/federation/contacts` body (`contact-event.json`).
pub fn event_body(body: &[u8]) -> Result<Event, Invalid> {
    let obj = object(body)?;
    let action = match obj.get("action") {
        Some(Value::String(s)) if s == "request" => Action::Request,
        Some(Value::String(s)) if s == "accept" => Action::Accept,
        Some(Value::String(s)) if s == "remove" => Action::Remove,
        _ => {
            return Err(Invalid(
                "`action` must be \"request\", \"accept\" or \"remove\"".to_owned(),
            ));
        }
    };
    Ok(Event {
        action,
        from: actor(&obj, "from")?,
        to: actor(&obj, "to")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_bodies_need_a_canonical_user() {
        let a = create_body(br#"{"user":"bob@b.com","x":1}"#).unwrap();
        assert_eq!(a.to_string(), "bob@b.com");
        for bad in [
            &b""[..],
            b"[]",
            b"{}",
            br#"{"user":1}"#,
            br#"{"user":"bob"}"#,
            br#"{"user":"Bob@b.com"}"#,
            br#"{"user":"bob@B.com"}"#,
            br#"{"user":"bob@b.com:443"}"#,
            br#"{"user":"https://b.com/api/users/bob"}"#,
        ] {
            assert!(
                create_body(bad).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn events_need_a_known_action_and_two_canonical_actors() {
        let e = event_body(br#"{"action":"accept","from":"bob@b.com","to":"jane@a.com"}"#).unwrap();
        assert_eq!(e.action, Action::Accept);
        assert_eq!(e.from.to_string(), "bob@b.com");
        assert_eq!(e.to.to_string(), "jane@a.com");
        for bad in [
            &br#"{"action":"block","from":"bob@b.com","to":"jane@a.com"}"#[..],
            br#"{"action":"Request","from":"bob@b.com","to":"jane@a.com"}"#,
            br#"{"from":"bob@b.com","to":"jane@a.com"}"#,
            br#"{"action":"request","to":"jane@a.com"}"#,
            br#"{"action":"request","from":"bob@b.com"}"#,
            br#"{"action":"request","from":"bob@B.com","to":"jane@a.com"}"#,
            br#"{"action":"request","from":"bob@b.com","to":null}"#,
        ] {
            assert!(event_body(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
    }
}
