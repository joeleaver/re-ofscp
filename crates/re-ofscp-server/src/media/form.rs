//! The `multipart/form-data` body of `POST /api/media` (§5.8).
//!
//! Parts: `file` (required), `thumbnail`, `target`, `width`, `height` and
//! `durationMs`, each at most once. Any other part, a repeated one, or a
//! malformed body is `400`; a `file` or `thumbnail` over the size limit is
//! `413`. The signature layer has already buffered (and bounded) the whole
//! body to check its digest, so this only splits it.

use bytes::Bytes;
use multer::{Constraints, Multipart, SizeLimit};
use re_ofscp_types::Authority;

use crate::problem::Problem;

/// Longest value of a text part (`target`, `width`, …), in bytes.
const TEXT_PART_MAX: u64 = 512;
/// Longest client file name kept, in bytes; a longer one is dropped.
const FILENAME_MAX: usize = 255;

/// A file part.
#[derive(Debug)]
pub struct FilePart {
    /// Its bytes.
    pub bytes: Bytes,
    /// The part's `Content-Type`, as sent.
    pub declared: Option<String>,
    /// The part's file name, if it had a usable one.
    pub filename: Option<String>,
}

/// A parsed upload form.
#[derive(Debug)]
pub struct UploadForm {
    /// `file`.
    pub file: FilePart,
    /// `thumbnail`.
    pub thumbnail: Option<FilePart>,
    /// `target`, canonicalized; `None` when absent.
    pub target: Option<Authority>,
    /// `width`.
    pub width: Option<u32>,
    /// `height`.
    pub height: Option<u32>,
    /// `durationMs`.
    pub duration_ms: Option<u64>,
}

/// Parse `body`, sent with `content_type`, allowing files up to
/// `max_file` bytes.
pub async fn parse(
    content_type: Option<&str>,
    body: Bytes,
    max_file: usize,
) -> Result<UploadForm, Problem> {
    let boundary = content_type
        .and_then(|ct| multer::parse_boundary(ct).ok())
        .ok_or_else(|| {
            Problem::bad_request().with_detail("the body must be multipart/form-data")
        })?;
    let max_file = u64::try_from(max_file).unwrap_or(u64::MAX);
    let constraints = Constraints::new().size_limit(
        SizeLimit::new()
            .for_field("file", max_file)
            .for_field("thumbnail", max_file)
            .per_field(TEXT_PART_MAX),
    );
    let stream = futures_util::stream::once(async move { Ok::<_, std::io::Error>(body) });
    let mut multipart = Multipart::with_constraints(stream, boundary, constraints);
    let mut form = Partial::default();
    while let Some(field) = multipart.next_field().await.map_err(malformed)? {
        let name = field.name().map(str::to_owned).unwrap_or_default();
        match name.as_str() {
            "file" | "thumbnail" => {
                let declared = field.content_type().map(ToString::to_string);
                let filename = field.file_name().and_then(filename);
                let bytes = field.bytes().await.map_err(|e| too_large(e, &name))?;
                let part = FilePart {
                    bytes,
                    declared,
                    filename,
                };
                let slot = if name == "file" {
                    &mut form.file
                } else {
                    &mut form.thumbnail
                };
                set_once(slot, part, &name)?;
            }
            "target" | "width" | "height" | "durationMs" => {
                let text = field.text().await.map_err(|e| too_large(e, &name))?;
                form.text(&name, text.trim())?;
            }
            _ => {
                return Err(Problem::bad_request().with_detail(
                    "unknown form part; the parts are file, thumbnail, target, width, height \
                     and durationMs",
                ));
            }
        }
    }
    form.finish()
}

#[derive(Default)]
struct Partial {
    file: Option<FilePart>,
    thumbnail: Option<FilePart>,
    target: Option<Authority>,
    width: Option<u32>,
    height: Option<u32>,
    duration_ms: Option<u64>,
}

impl Partial {
    fn text(&mut self, name: &str, value: &str) -> Result<(), Problem> {
        match name {
            "target" => {
                let target = Authority::canonicalize(value).map_err(|_| {
                    Problem::bad_request().with_detail("target is not a valid authority")
                })?;
                set_once(&mut self.target, target, name)
            }
            "width" => set_once(&mut self.width, integer(value, name)?, name),
            "height" => set_once(&mut self.height, integer(value, name)?, name),
            _ => set_once(&mut self.duration_ms, integer(value, name)?, name),
        }
    }

    fn finish(self) -> Result<UploadForm, Problem> {
        let file = self
            .file
            .ok_or_else(|| Problem::bad_request().with_detail("the form has no file part"))?;
        Ok(UploadForm {
            file,
            thumbnail: self.thumbnail,
            target: self.target,
            width: self.width,
            height: self.height,
            duration_ms: self.duration_ms,
        })
    }
}

fn set_once<T>(slot: &mut Option<T>, value: T, name: &str) -> Result<(), Problem> {
    if slot.is_some() {
        return Err(Problem::bad_request().with_detail(format!("the {name} part is repeated")));
    }
    *slot = Some(value);
    Ok(())
}

/// A non-negative decimal integer (§5.8 *Dimensions and duration*): ASCII
/// digits only, no sign, within `T`.
fn integer<T: std::str::FromStr>(value: &str, name: &str) -> Result<T, Problem> {
    let bad =
        || Problem::bad_request().with_detail(format!("{name} must be a non-negative integer"));
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    value.parse().map_err(|_| bad())
}

fn has_control(s: &str) -> bool {
    s.chars().any(char::is_control)
}

/// An uploader's file name, trimmed; `None` (recorded without one) when it
/// is empty, too long or holds a control character.
pub(super) fn filename(name: &str) -> Option<String> {
    let name = name.trim();
    (!name.is_empty() && name.len() <= FILENAME_MAX && !has_control(name)).then(|| name.to_owned())
}

fn malformed(e: multer::Error) -> Problem {
    match e {
        multer::Error::FieldSizeExceeded { .. } | multer::Error::StreamSizeExceeded { .. } => {
            too_large(e, "")
        }
        _ => Problem::bad_request().with_detail("the multipart body is malformed"),
    }
}

/// `413` for a file part over the limit, `400` for an over-long text part
/// or a malformed body.
fn too_large(e: multer::Error, name: &str) -> Problem {
    match e {
        multer::Error::FieldSizeExceeded { field_name, .. } => {
            let field = field_name.as_deref().unwrap_or(name);
            if field == "file" || field == "thumbnail" {
                Problem::payload_too_large()
                    .with_detail(format!("the {field} part is over the upload size limit"))
            } else {
                Problem::bad_request().with_detail(format!("the {field} part is too long"))
            }
        }
        multer::Error::StreamSizeExceeded { .. } => {
            Problem::payload_too_large().with_detail("the upload is over the size limit")
        }
        _ => Problem::bad_request().with_detail("the multipart body is malformed"),
    }
}

#[cfg(test)]
#[path = "form_tests.rs"]
mod tests;
