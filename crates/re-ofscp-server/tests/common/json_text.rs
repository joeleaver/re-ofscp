//! JSON texts at and past the bounds of `re_ofscp_server::json_text`
//! (tests/json_bounds*.rs; docs/decisions/0025).

/// The deepest JSON text a client may send.
pub const MAX_DEPTH: usize = 64;

/// The member names the decoder keeps for itself.
pub const RESERVED: [&str; 2] = [
    "$serde_json::private::RawValue",
    "$serde_json::private::Number",
];

/// `n` arrays, one in another.
pub fn nested(n: usize) -> String {
    format!("{}{}", "[".repeat(n), "]".repeat(n))
}

/// A body with a place for a value.
#[derive(Clone)]
pub struct Template {
    /// The text, with `@` for the value.
    pub text: String,
    /// How many arrays and objects the value is in.
    pub depth: usize,
}

impl Template {
    pub fn new(text: &str, depth: usize) -> Self {
        Self {
            text: text.to_owned(),
            depth,
        }
    }

    /// `members`, then an object whose `metadata[0].data` is the value.
    pub fn metadata(members: &str) -> Self {
        Self::new(
            &format!(
                "{{{members}{}",
                r#""metadata":[{"schema":"https://e.example/s","version":"1","data":@}]}"#
            ),
            3,
        )
    }

    /// `members`, then a member `x`, which no route uses, with the value.
    pub fn extra(members: &str) -> Self {
        Self::new(&format!(r#"{{{members}"x":@}}"#), 1)
    }

    pub fn with(&self, value: &str) -> String {
        self.text.replace('@', value)
    }

    /// The bodies to be refused, each for one rule.
    pub fn refused(&self) -> Vec<String> {
        let mut values: Vec<String> = RESERVED
            .iter()
            .map(|name| format!(r#"{{"{name}":"1"}}"#))
            .collect();
        // Not the first member, in a nested object, and in another spelling.
        values.push(format!(r#"[{{"a":1,"{}" :"1"}}]"#, RESERVED[0]));
        values.push(format!(
            r#"{{"{}":"1"}}"#,
            RESERVED[0].replace('$', "\\u0024")
        ));
        values.push(nested(MAX_DEPTH - self.depth + 1));
        values.iter().map(|v| self.with(v)).collect()
    }

    /// Values near the bounds that must be accepted.
    pub fn accepted_values(&self) -> Vec<String> {
        let name = RESERVED[0];
        vec![
            format!(r#"{{"{name}s":"1","{}":"2"}}"#, name.to_lowercase()),
            format!(r#"{{"k":"{name}","l":["{name}"]}}"#),
            nested(MAX_DEPTH - self.depth),
        ]
    }
}
