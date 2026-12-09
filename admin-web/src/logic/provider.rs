//! The provider screen's logic (docs/decisions/0029 *Provider icon*): which
//! picked files can be an icon, and what the screen says about it. The
//! server confirms the type from the bytes and checks the size again; this
//! catches the wrong file before it is sent.

use re_ofscp_types::provider::{ICON_TYPES, ProviderIconState};

use super::Invalid;

/// The file extensions the picker offers, one per [`ICON_TYPES`] entry
/// (and `jpg` beside `jpeg`).
pub const ICON_EXTENSIONS: [&str; 6] = ["png", "jpg", "jpeg", "gif", "webp", "avif"];

/// The `Content-Type` to send a file named `name` as: from its extension,
/// one of [`ICON_TYPES`].
pub fn icon_type(name: &str) -> Option<&'static str> {
    let ext = name.rsplit_once('.')?.1.to_ascii_lowercase();
    let subtype = match ext.as_str() {
        "jpg" => "jpeg",
        other => other,
    };
    ICON_TYPES
        .iter()
        .copied()
        .find(|t| t.strip_prefix("image/") == Some(subtype))
}

/// Check a picked file, `name` of `size` bytes, against `state`: the type
/// to send it as.
pub fn check_icon(
    name: &str,
    size: u64,
    state: &ProviderIconState,
) -> Result<&'static str, Invalid> {
    if !state.media {
        return Err(Invalid::new(
            "This provider stores no media, so it can have no icon.",
        ));
    }
    let mime = icon_type(name)
        .ok_or_else(|| Invalid::new("Choose a PNG, JPEG, GIF, WebP or AVIF image."))?;
    if size == 0 {
        return Err(Invalid::new("That file is empty."));
    }
    if let Some(max) = state.max_bytes.filter(|max| size > *max) {
        return Err(Invalid::new(format!(
            "That image is {size} bytes; the icon may be at most {max}."
        )));
    }
    Ok(mime)
}

/// What the screen says about the icon in `state`.
pub fn icon_status(state: &ProviderIconState) -> &'static str {
    match (&state.icon, state.media) {
        (_, false) => {
            "This provider stores no media (MEDIA_* is not configured), so discovery carries no icon."
        }
        (None, true) => "No icon is set. Discovery carries none.",
        (Some(i), true) if i.in_discovery => "Discovery carries this icon.",
        (Some(_), true) => "Discovery does not carry this icon: the media origin is not https.",
    }
}

/// What to say once an icon is set, `state` being the server's answer.
pub fn set_notice(state: &ProviderIconState) -> String {
    match &state.icon {
        Some(i) if i.in_discovery => "The icon is set. Discovery carries it.".to_owned(),
        _ => format!("The icon is set. {}", icon_status(state)),
    }
}

#[cfg(test)]
mod tests {
    use re_ofscp_types::provider::ProviderIconView;

    use super::*;

    fn state(media: bool, icon: Option<bool>) -> ProviderIconState {
        ProviderIconState {
            media,
            max_bytes: media.then_some(100),
            icon: icon.map(|in_discovery| ProviderIconView {
                url: "https://p.example/media/t/icon.png".into(),
                in_discovery,
                set_by: "root".into(),
                set_at: "2026-12-08T10:00:00Z".into(),
            }),
        }
    }

    #[test]
    fn the_type_comes_from_the_extension() {
        assert_eq!(icon_type("logo.PNG"), Some("image/png"));
        assert_eq!(icon_type("a.b.jpg"), Some("image/jpeg"));
        assert_eq!(icon_type("x.webp"), Some("image/webp"));
        assert_eq!(icon_type("x.svg"), None);
        assert_eq!(icon_type("png"), None);
        for ext in ICON_EXTENSIONS {
            assert!(icon_type(&format!("f.{ext}")).is_some(), "{ext}");
        }
    }

    #[test]
    fn a_picked_file_is_checked_before_it_is_sent() {
        let on = state(true, None);
        assert_eq!(check_icon("a.png", 100, &on), Ok("image/png"));
        assert!(check_icon("a.png", 101, &on).is_err());
        assert!(check_icon("a.png", 0, &on).is_err());
        assert!(check_icon("a.svg", 10, &on).is_err());
        assert!(check_icon("a.png", 10, &state(false, None)).is_err());
    }

    #[test]
    fn the_status_says_whether_discovery_carries_it() {
        assert!(icon_status(&state(false, None)).contains("no media"));
        assert!(icon_status(&state(true, None)).starts_with("No icon"));
        assert_eq!(
            icon_status(&state(true, Some(true))),
            "Discovery carries this icon."
        );
        assert!(icon_status(&state(true, Some(false))).contains("not https"));
        assert_eq!(
            set_notice(&state(true, Some(true))),
            "The icon is set. Discovery carries it."
        );
        assert!(set_notice(&state(true, Some(false))).ends_with("not https."));
    }
}
