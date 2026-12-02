//! People's names as they are set (§5.1.1, *Control characters in names*).
//!
//! A local user's `displayName` (profile update, however the account is
//! made) and any member's `displayNameOverride` in a group this provider
//! hosts are trimmed of Unicode `White_Space` and refused with `400`
//! (`bad_request`) if a C0 control character (U+0000–U+001F), DEL (U+007F)
//! or a C1 control character (U+0080–U+009F) is left.
//!
//! The rule is for names being *set*: names already stored, and the
//! `displayName` of a remote provider's user, are served as they are, and
//! the names of groups and channels are not people's names. Bidirectional
//! controls (U+200E, U+202E, U+2066…) are not refused; clients isolate
//! names when they show them.

/// `name` without leading and trailing Unicode `White_Space` (§5.7).
///
/// `str::trim` strips exactly the characters for which
/// `char::is_whitespace` holds, and that is the `White_Space` property.
pub fn trim(name: &str) -> &str {
    name.trim()
}

/// Whether `name` holds a character §5.1.1 refuses in a name: C0, DEL or
/// C1. These are exactly the characters of general category `Cc`, which
/// is what `char::is_control` tests.
pub fn has_control_char(name: &str) -> bool {
    name.chars().any(char::is_control)
}

/// Why a display name was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameError {
    /// Empty after trimming, or longer than the limit.
    Length,
    /// A C0, DEL or C1 control character (§5.1.1).
    ControlChar,
}

/// A local user's `displayName` being set (§5.1.1): trimmed, 1 to `max`
/// characters, no control character. Returns the trimmed name.
pub fn display_name(raw: &str, max: usize) -> Result<&str, NameError> {
    let name = trim(raw);
    let len = name.chars().count();
    if len == 0 || len > max {
        return Err(NameError::Length);
    }
    if has_control_char(name) {
        return Err(NameError::ControlChar);
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_refused_ranges_are_exactly_c0_del_and_c1() {
        for c in (0u32..=0x1F).chain([0x7F]).chain(0x80..=0x9F) {
            let c = char::from_u32(c).unwrap();
            assert!(has_control_char(&format!("a{c}b")), "U+{:04X}", c as u32);
        }
        // Just outside the ranges, and the bidirectional controls.
        for c in [
            ' ', '~', '\u{A0}', '\u{AD}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202E}',
            '\u{2066}', '\u{2069}', '\u{FEFF}',
        ] {
            assert!(!has_control_char(&format!("a{c}b")), "U+{:04X}", c as u32);
        }
    }

    #[test]
    fn trimming_strips_unicode_white_space() {
        // U+0085 (NEL) and U+00A0, U+1680, U+2000–U+200A, U+2028, U+2029,
        // U+202F, U+205F, U+3000 are White_Space too; U+200B and U+FEFF
        // are not.
        let ws = "\t\n\u{B}\u{C}\r \u{85}\u{A0}\u{1680}\u{2000}\u{200A}\u{2028}\u{2029}\u{202F}\u{205F}\u{3000}";
        assert_eq!(trim(&format!("{ws}Ada{ws}")), "Ada");
        assert_eq!(trim("\u{200B}Ada\u{FEFF}"), "\u{200B}Ada\u{FEFF}");
    }

    #[test]
    fn a_control_character_is_judged_after_trimming() {
        // A trailing NEL or line feed is White_Space, trimmed away first.
        assert_eq!(display_name("Ada\u{85}\n", 10), Ok("Ada"));
        assert_eq!(display_name("A\u{85}da", 10), Err(NameError::ControlChar));
        assert_eq!(display_name("A\u{0}da", 10), Err(NameError::ControlChar));
        assert_eq!(display_name("A\u{7F}", 10), Err(NameError::ControlChar));
        assert_eq!(display_name("A\u{9F}", 10), Err(NameError::ControlChar));
        assert_eq!(display_name("\u{202E}Ada", 10), Ok("\u{202E}Ada"));
    }

    #[test]
    fn the_length_is_counted_in_characters_after_trimming() {
        assert_eq!(display_name("  ", 10), Err(NameError::Length));
        assert_eq!(
            display_name(&format!(" {} ", "é".repeat(10)), 10),
            Ok("éééééééééé")
        );
        assert_eq!(display_name(&"é".repeat(11), 10), Err(NameError::Length));
    }
}
