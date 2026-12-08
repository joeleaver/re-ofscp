//! Re-keying the guest's uploads, the bytes they hold and its avatar's
//! references (§4.8.1, §5.8): `Upload`, `MediaUsage` and `UploadUse`
//! (docs/decisions/0029, 0032). The writes are the media module's own
//! ([`MediaRows`]).

use futures_util::future::BoxFuture;

use super::rekey::{Rekey, RekeyStep};
use crate::db::DbError;
use crate::media::rows::MediaRows;

/// `Upload`, `MediaUsage` and `UploadUse`. The guest's uploads become the
/// target's, and so do the bytes they are charged: the target is recounted
/// from the uploads it then owns, past its quota if need be (the bytes are
/// already stored), and the guest's emptied usage goes. The uses its avatar holds
/// (`a {handle}`) become the target's, whose avatar decides whether they
/// still hold. Message and reaction uses name ids, not actors.
/// `MediaObject` names no actor, and an upload's hosted `Attachment` none
/// either, so neither changes.
pub struct Media;

impl RekeyStep for Media {
    fn tables(&self) -> &'static [&'static str] {
        &["Upload", "MediaUsage", "UploadUse"]
    }

    fn run<'a>(&'a self, r: &'a Rekey<'a>) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            let rows = MediaRows::new(r.state.db.clone());
            let (from, to) = (r.from(), r.to());
            // The uploads first, then a recount of both accounts from
            // the rows they own: usage is only ever recounted from rows,
            // so charging the target before its rows were moved could be
            // undone by any recount in between. A crash between the two
            // leaves the target short until the rerun recounts it, as an
            // upload's account is between its row and its charge.
            rows.move_uploads(&from, &to).await?;
            rows.settle_moved_usage(&from, &to).await?;
            let now = r.state.verifier.now();
            rows.move_avatar_uses(r.guest.handle(), r.target.handle(), now)
                .await
        })
    }
}
