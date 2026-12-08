//! The federated contact event (§6.7, "Federation"): every spec sample is
//! checked against the spec's own `contact-event.json` schema as well as
//! [`ContactEvent`], so the two agree on what is valid. A missing spec fails
//! these tests; they never silently skip.

mod common;

use common::{errors_against, spec_dir};
use ofscp_core::wire::{ContactAction, ContactEvent};
use serde_json::{Value, json};

fn sample(name: &str) -> Value {
    let path = spec_dir().join("tests").join(name);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {} ({e})", path.display()));
    serde_json::from_str(&text).unwrap()
}

/// The errors of `instance` against `schemas/v0.1/contact-event.json`.
fn schema_errors(instance: &Value) -> Vec<String> {
    let path = spec_dir().join("schemas/v0.1/contact-event.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {} ({e})", path.display()));
    let schema: Value = serde_json::from_str(&text).unwrap();
    errors_against("contact-event.json", &schema, instance)
}

/// Each action's sample passes the schema and decodes to that action.
#[test]
fn every_action_sample_is_valid() {
    for (name, action) in [
        ("contact-event.sample.json", ContactAction::Request),
        ("contact-event-accept.sample.json", ContactAction::Accept),
        ("contact-event-remove.sample.json", ContactAction::Remove),
    ] {
        let value = sample(name);
        assert_eq!(schema_errors(&value), Vec::<String>::new(), "{name}");
        let event: ContactEvent = serde_json::from_value(value).unwrap();
        assert_eq!(event.action, action, "{name}");
    }
}

/// An event without `to` is refused by the schema and by the type alike.
#[test]
fn an_event_without_to_is_refused() {
    let bad = sample("contact-event.no-to.invalid.json");
    assert_eq!(bad, json!({ "action": "request", "from": "alice@a.com" }));
    assert!(!schema_errors(&bad).is_empty(), "the schema accepted it");
    assert!(serde_json::from_value::<ContactEvent>(bad).is_err());
}

/// An action the spec does not define is refused by the schema. The type
/// keeps it as an unknown value (§2.3: open enums decode what a later
/// version may add), so a receiver must refuse it itself: `is_known` is false
/// here and true for every defined action. re-ofscp's federation handler
/// refuses it with 400 (`contacts::request`, PR #74).
#[test]
fn an_unknown_action_is_refused() {
    let bad = sample("contact-event.unknown-action.invalid.json");
    assert_eq!(
        bad,
        json!({ "action": "block", "from": "alice@a.com", "to": "bob@b.com" })
    );
    assert!(!schema_errors(&bad).is_empty(), "the schema accepted it");
    let event: ContactEvent = serde_json::from_value(bad).unwrap();
    assert_eq!(event.action, ContactAction::Other("block".to_owned()));
    assert!(!event.action.is_known());
    for known in [
        ContactAction::Request,
        ContactAction::Accept,
        ContactAction::Remove,
    ] {
        assert!(known.is_known());
    }
}
