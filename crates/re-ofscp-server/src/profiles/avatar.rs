//! Setting an avatar (§6.3 *Setting an avatar*; docs/decisions/0029): the
//! URL must be one of this provider's attachment URLs, of a live local
//! upload by the caller whose `mime` is `image/*`. Everything else is
//! `400`, including every URL this provider does not host: it never
//! fetches a remote avatar.
//!
//! The upload is claimed for the user (`UploadUse` holder `a {handle}`)
//! before the profile is written, and once the profile is written the
//! sweeper is told to recheck every other upload the user's avatar has
//! held, so the previous avatar's upload is removed once nothing else
//! holds it (§6.3: "the upload's references from the profile end").

use ofscp_core::Actor;

use crate::media::Media;
use crate::media::refs::{Claim, Holder};
use crate::problem::Problem;

/// How long a client waits before retrying an avatar change that took too
/// long after its claim.
const RETRY_AFTER_SECS: u64 = 1;

/// A storage error: `503` for a guest's guard refusing a write
/// (docs/decisions/0040), else `500`.
fn internal(e: crate::db::DbError) -> Problem {
    if let Some(p) = Problem::guest_refusal(&e) {
        return p;
    }
    tracing::error!(error = %e, "setting an avatar failed");
    Problem::internal()
}

/// An avatar's upload, claimed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvatarClaim {
    /// When it was claimed.
    pub claim: Claim,
    /// The upload claimed; `None` when the avatar is being removed.
    pub upload: Option<String>,
}

impl AvatarClaim {
    /// Nothing claimed: the avatar is removed, or not changed.
    pub fn none() -> Self {
        Self {
            claim: Claim::none(),
            upload: None,
        }
    }
}

/// Claim the upload at `url` as `caller`'s avatar. `media` is `None` when
/// this provider stores no media, so it hosts no avatar.
pub async fn claim(
    media: Option<&Media>,
    caller: &Actor,
    url: &str,
) -> Result<AvatarClaim, Problem> {
    let refused = |detail: String| Problem::bad_request().with_detail(detail);
    let Some(media) = media else {
        return Err(refused(
            "avatar must be an image uploaded to this provider with POST /api/media, \
             and this provider stores no media"
                .to_owned(),
        ));
    };
    let upload = media
        .avatar_upload(caller, url)
        .await
        .map_err(internal)?
        .map_err(|r| refused(r.to_string()))?;
    let holder = Holder::Avatar {
        handle: caller.handle(),
    };
    let claim = media
        .claim(std::slice::from_ref(&upload), holder)
        .await
        .map_err(internal)?
        .ok_or_else(|| refused("the avatar's upload was removed; upload it again".to_owned()))?;
    Ok(AvatarClaim {
        claim,
        upload: Some(upload),
    })
}

/// Refuse a profile write that comes too long after its avatar claim
/// (`media::refs::CLAIM_WRITE_SECS`): `503`, and the client retries.
pub fn check_fresh(claim: &AvatarClaim, now: i64) -> Result<(), Problem> {
    if claim.claim.fresh(now) {
        Ok(())
    } else {
        Err(Problem::service_unavailable(RETRY_AFTER_SECS)
            .with_detail("the profile change took too long; retry it"))
    }
}

/// Tell the sweeper to recheck, at `at`, every upload `handle`'s avatar
/// has held but the one `kept` claims.
pub async fn release(
    media: Option<&Media>,
    handle: &str,
    kept: &AvatarClaim,
    at: i64,
) -> Result<(), Problem> {
    let keep = kept.upload.as_slice();
    match media {
        Some(m) => m
            .release_holder(Holder::Avatar { handle }, keep, at)
            .await
            .map_err(internal),
        None => Ok(()),
    }
}
