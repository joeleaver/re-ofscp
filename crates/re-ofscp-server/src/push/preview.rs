//! The text of a push (§10.3): a title naming the author, and a preview of
//! the message of at most 120 characters.

use ofscp_core::wire::Content;
use ofscp_core::{Actor, Authority};

use super::DM_KIND;
use crate::notifications::store::kind;

/// Longest preview, counted in UTF-16 code units: never more than 120
/// characters however a receiver counts them.
pub const MAX_PREVIEW: usize = 120;

/// The headline of a push of `kind` about a message by `author`. A remote
/// author is named with its domain, so it is never taken for a local one.
pub fn title(kind: &str, author: &Actor, home: &Authority) -> String {
    let what = match kind {
        kind::MENTION => "mention",
        kind::REPLY => "reply",
        DM_KIND => "direct message",
        _ => "message",
    };
    format!("New {what} from {}", name(author, home))
}

/// How a push names `actor`: a local one by its handle, a remote one in
/// full, so it is never taken for a local one (§10.3).
pub fn name(actor: &Actor, home: &Authority) -> String {
    if actor.is_local_to(home) {
        actor.handle().to_owned()
    } else {
        actor.to_string()
    }
}

/// A preview of a message with this `content` and article `title`: the
/// content's text (of HTML, without its markup) on one line, or the title
/// where there is none.
pub fn preview(content: Option<&Content>, title: Option<&str>) -> String {
    let text = match content {
        Some(c) if c.mime == "text/html" => html_text(&c.text),
        Some(c) => c.text.clone(),
        None => String::new(),
    };
    let line = one_line(&text);
    if line.is_empty() {
        shorten(&one_line(title.unwrap_or_default()))
    } else {
        shorten(&line)
    }
}

/// The text of stored HTML. It has been through `sanitize_html`, whose
/// serializer escapes `<` in text and `"` in attributes, so a tag runs from
/// `<` to the next `>` outside quotes. Tags other than inline formatting
/// separate words.
fn html_text(html: &str) -> String {
    const INLINE: [&str; 13] = [
        "a", "abbr", "b", "code", "del", "em", "i", "mark", "s", "span", "strong", "sub", "sup",
    ];
    let mut out = String::new();
    let mut rest = html;
    while let Some(at) = rest.find('<') {
        out.push_str(&rest[..at]);
        let mut quoted = false;
        let tag = &rest[at + 1..];
        let end = tag.find(|c| {
            quoted ^= c == '"';
            c == '>' && !quoted
        });
        let Some(end) = end else {
            rest = "";
            break;
        };
        let name = tag[..end].trim_start_matches('/');
        let name = name.split([' ', '/']).next().unwrap_or_default();
        if !INLINE.contains(&name) {
            out.push(' ');
        }
        rest = &tag[end + 1..];
    }
    out.push_str(rest);
    // The escapes the serializer writes; `&amp;` last, so that text about
    // an escape is not unescaped twice.
    out.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&nbsp;", " ")
        .replace("&amp;", "&")
}

/// `text` on one line: runs of whitespace and control characters become one
/// space, and characters that reorder text around them are left out (a
/// truncated preview could not close them).
fn one_line(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        if c.is_whitespace() || c.is_control() {
            if !out.is_empty() && !out.ends_with(' ') {
                out.push(' ');
            }
        } else if !is_bidi_control(c) {
            out.push(c);
        }
    }
    out.truncate(out.trim_end().len());
    out
}

fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{200e}' | '\u{200f}' | '\u{61c}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// `line`, cut to [`MAX_PREVIEW`] with an ellipsis if it is longer.
fn shorten(line: &str) -> String {
    if line.encode_utf16().count() <= MAX_PREVIEW {
        return line.to_owned();
    }
    let mut out = String::new();
    let mut units = 0;
    for c in line.chars() {
        units += c.len_utf16();
        if units > MAX_PREVIEW - 1 {
            break;
        }
        out.push(c);
    }
    out.truncate(out.trim_end().len());
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::sanitize::sanitize_html;

    fn content(mime: &str, text: &str) -> Content {
        serde_json::from_value(serde_json::json!({"mime": mime, "text": text})).unwrap()
    }

    fn plain(text: &str) -> String {
        preview(Some(&content("text/plain", text)), None)
    }

    fn html(text: &str) -> String {
        preview(Some(&content("text/html", &sanitize_html(text))), None)
    }

    #[test]
    fn at_most_120_characters_however_counted() {
        let exact = "x".repeat(120);
        assert_eq!(plain(&exact), exact);
        assert_eq!(plain(&"x".repeat(121)), format!("{}…", "x".repeat(119)));
        for c in ["é", "漢", "😀", "a😀"] {
            let p = plain(&c.repeat(200));
            assert!(p.encode_utf16().count() <= 120, "{p}");
            assert!(p.chars().count() <= 120 && p.ends_with('…'), "{p}");
        }
    }

    #[test]
    fn one_line_without_controls() {
        assert_eq!(plain("  a\n\n\tb\u{0}c \u{7f}"), "a b c");
        assert_eq!(plain("pay \u{202e}gnp.exe\u{202c}"), "pay gnp.exe");
        // Joined emoji stay whole.
        assert_eq!(plain("👩‍💻"), "👩‍💻");
    }

    #[test]
    fn html_is_reduced_to_its_text() {
        assert_eq!(
            html("<p>one <b>tw</b>o</p><p>three<br>four</p>"),
            "one two three four"
        );
        assert_eq!(
            html("1 &lt; 2 &amp;&amp; 3 &gt; 2&nbsp;!"),
            "1 < 2 && 3 > 2 !"
        );
        assert_eq!(html("&amp;lt;b&amp;gt;"), "&lt;b&gt;");
        assert_eq!(html(r#"<a href="https://x.example/?a=>b">go</a>"#), "go");
        assert_eq!(html("<script>alert(1)</script>hi"), "hi");
    }

    #[test]
    fn a_message_without_text_shows_its_title() {
        assert_eq!(preview(None, Some("A title")), "A title");
        assert_eq!(preview(Some(&content("text/plain", " \n")), Some("T")), "T");
        assert_eq!(preview(None, None), "");
    }

    #[test]
    fn titles_never_show_a_remote_author_as_a_local_one() {
        let home = Authority::parse_canonical("a.example").unwrap();
        let of = |s: &str| Actor::parse_canonical(s).unwrap();
        let t = |k, a| title(k, &of(a), &home);
        assert_eq!(t("mention", "alice@a.example"), "New mention from alice");
        assert_eq!(t("reply", "alice@a.example"), "New reply from alice");
        assert_eq!(
            t("message", "alice@b.example"),
            "New message from alice@b.example"
        );
    }
}
