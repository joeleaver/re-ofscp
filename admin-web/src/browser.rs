//! The few browser facilities the console uses beyond fetch: the clock,
//! the clipboard and the file picker.

use std::future::Future;

use rinch::file::LocalFile;
use wasm_bindgen_futures::JsFuture;

/// The current time, in unix seconds.
pub fn now_unix() -> i64 {
    // Date.now() is whole milliseconds since the epoch, well inside f64's
    // exact integer range; the division and floor give whole seconds.
    (js_sys::Date::now() / 1000.0).floor() as i64
}

/// Put `text` on the clipboard (the async Clipboard API, which needs the
/// page to be focused and served from a secure context).
pub async fn copy_text(text: &str) -> Result<(), String> {
    let window = web_sys::window().ok_or_else(|| "no browser window".to_owned())?;
    let promise = window.navigator().clipboard().write_text(text);
    JsFuture::from(promise)
        .await
        .map(|_| ())
        .map_err(|e| e.as_string().unwrap_or_else(|| format!("{e:?}")))
}

/// Open the browser's file picker **now** (call it from a click: a browser
/// opens one only during a user gesture), offering files with `extensions`,
/// and resolve to the file picked, if any.
#[cfg(target_arch = "wasm32")]
pub fn pick_file(extensions: &[&str]) -> impl Future<Output = Option<LocalFile>> + 'static {
    let picked = rinch::file::FilePicker::new()
        .add_filter("Images", extensions)
        .pick();
    async move { picked.await.into_iter().next() }
}

/// Native builds only run the unit tests of `logic`, and rinch has a picker
/// there only with its desktop dialogs, which the console doesn't pull in:
/// nothing is picked.
#[cfg(not(target_arch = "wasm32"))]
pub fn pick_file(_extensions: &[&str]) -> impl Future<Output = Option<LocalFile>> + 'static {
    std::future::ready(None)
}
