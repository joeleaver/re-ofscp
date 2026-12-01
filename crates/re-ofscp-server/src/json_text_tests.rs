use serde_json::{Value, json};

use super::*;

fn checked(text: &str, max: usize) -> Result<(), Refused> {
    check(serde_json::from_str::<&RawValue>(text).unwrap(), max)
}

fn nested(n: usize) -> String {
    format!("{}{}", "[".repeat(n), "]".repeat(n))
}

#[test]
fn depth_counts_arrays_and_objects_and_not_what_strings_hold() {
    for (text, depth) in [
        ("1", 0),
        (r#""[[{{""#, 0),
        ("[]", 1),
        (r#"{"a":[],"b":[[]],"c":{}}"#, 3),
        (r#"[[],[],[[]]]"#, 3),
        (r#"["\"[[",[{}]]"#, 3),
        (r#"["\\",[[]]]"#, 3),
        (r#"{"[[[":{"\u00e9\u005b[":["]"]}}"#, 3),
    ] {
        assert_eq!(checked(text, depth), Ok(()), "{text}");
        if depth > 0 {
            assert_eq!(checked(text, depth - 1), Err(Refused::TooDeep), "{text}");
        }
    }
    // However deep, it answers.
    let deep = nested(200_000);
    assert_eq!(checked(&deep, MAX_DEPTH), Err(Refused::TooDeep));
    assert_eq!(checked(&deep, 200_000), Ok(()));
}

#[test]
fn a_reserved_name_is_refused_wherever_and_however_it_is_written() {
    for name in RESERVED_NAMES {
        let spelled: String = name
            .chars()
            .map(|c| format!("\\u{:04X}", c as u32))
            .collect();
        for name in [name.to_owned(), spelled, name.replace('p', "\\u0070")] {
            for text in [
                format!(r#"{{"{name}":1}}"#),
                format!("{{ \"{name}\"\r\n\t :1}}"),
                format!(r#"{{"a":1,"{name}":1}}"#),
                format!(r#"[[],{{"a":[{{"{name}":null}}]}}]"#),
                format!(r#"{{"\\":"\"","{name}":1}}"#),
            ] {
                assert_eq!(checked(&text, 10), Err(Refused::ReservedName), "{text}");
            }
        }
    }
}

#[test]
fn other_names_and_any_value_are_accepted() {
    for name in RESERVED_NAMES {
        for text in [
            format!(r#""{name}""#),
            format!(r#"["{name}",":"]"#),
            format!(r#"{{"k":"{name}","l":":"}}"#),
            format!(r#"{{"{name} ":1," {name}":1,"{name}\u0000":1}}"#),
            format!(r#"{{"{}":1,"\\{name}":1}}"#, name.to_lowercase()),
            format!(r#"{{"{}":1}}"#, &name[1..]),
            format!(r#"{{"k":"\"{name}\":1"}}"#),
            r#"{"$serde_json::private":1,"$serde_json::private::":1}"#.to_owned(),
            // What the check does not look at.
            r#"{"\ud800":1,"x":["\udfff",1e999,-0.0]}"#.to_owned(),
        ] {
            assert_eq!(checked(&text, 10), Ok(()), "{text}");
        }
    }
}

#[test]
fn bounded_reads_any_value_within_the_bounds() {
    let read = |s: &str| from_slice::<Value>(s.as_bytes());
    assert_eq!(
        read(" [1, {\"a\": null}] ").unwrap(),
        json!([1, {"a": null}])
    );
    assert_eq!(read("5").unwrap(), json!(5));
    assert!(read(&nested(MAX_DEPTH)).is_ok());
    let refused = read(&nested(MAX_DEPTH + 1)).unwrap_err();
    assert!(refused.to_string().contains("nested too deeply"));
    let refused = read(&format!(r#"{{"{}":"1"}}"#, RESERVED_NAMES[0])).unwrap_err();
    assert!(refused.to_string().contains("reserved name"));
    for bad in ["", "{", "[1] 2", r#"["\ud800"]"#] {
        assert!(read(bad).is_err(), "{bad}");
    }
    assert!(from_slice::<Value>(b"[\"\xff\"]").is_err());
}

/// The `float_roundtrip` feature: a number is read back as it was read.
#[test]
fn numbers_survive_storing() {
    for text in ["0.1", "1.7976931348623157e308", "17976931348623.157e295"] {
        let value: Value = from_slice(text.as_bytes()).unwrap();
        let stored: Value = serde_json::from_str(&value.to_string()).unwrap();
        assert_eq!(stored, value);
    }
}
