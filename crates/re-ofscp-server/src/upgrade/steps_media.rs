//! Re-keying the guest's uploads and the bytes they hold (§4.8.1, §5.8):
//! `Upload` and `MediaUsage` (docs/decisions/0029, 0032). The writes are
//! the media module's own ([`MediaRows`]).

use futures_util::future::BoxFuture;

use super::rekey::{Rekey, RekeyStep};
use crate::db::DbError;
use crate::media::rows::MediaRows;

/// `Upload` and `MediaUsage`. The guest's uploads become the target's, and
/// so do the bytes they are charged: a claim renames the guest's usage, a
/// merge adds it to the target's, past the target's quota if need be (the
/// bytes are already stored). `MediaObject` names no actor, and an
/// upload's hosted `Attachment` none either, so neither changes.
pub struct Media;

impl RekeyStep for Media {
    fn tables(&self) -> &'static [&'static str] {
        &["Upload", "MediaUsage"]
    }

    fn run<'a>(&'a self, r: &'a Rekey<'a>) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            let rows = MediaRows::new(r.state.db.clone());
            let (from, to) = (r.from(), r.to());
            // Charge first, as the upload path does: a crash between the
            // two leaves the target charged for uploads still the guest's
            // (over-counted, never under), and never an upload owned by a
            // target with no `MediaUsage` row. Nothing corrects such an
            // over-count yet; a recount of `MediaUsage` from the uploads
            // is planned in PR #95.
            rows.move_usage(&from, &to).await?;
            rows.move_uploads(&from, &to).await
        })
    }
}
