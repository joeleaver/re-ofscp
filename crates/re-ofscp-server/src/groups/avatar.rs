//! A group's avatar (§5.5 *Setting a group's avatar*; docs/decisions/0029
//! *Group avatars*).
//!
//! A change of avatar (any value but the one the group returns, which
//! `model::patch_group` keeps unchecked) is checked here:
//!
//! * a URL of one of this provider's uploads must be a live local upload
//!   by the caller, whose `mime` is `image/*` (`Media::avatar_upload`). It
//!   is claimed for the group (`UploadUse` holder `g {groupId}`) before the
//!   group is written, and the write checks the claim is still fresh
//!   (`media::refs::CLAIM_WRITE_SECS`), as a profile's does;
//! * any other URL is refused from a local caller, whose client uploads
//!   here, and accepted from a remote one (the spec's MAY), stored as given
//!   and never fetched. A URL on this provider's media origin that names
//!   no upload's file (a thumbnail's, one removed) is refused from anyone.
//!
//! Once the write is done, the sweeper is told to recheck every other
//! upload the group's avatar has held, so the former avatar's upload goes
//! once nothing else holds it; deleting the group does the same for all of
//! them (§5.8 *Revocation*).

use std::sync::Arc;

use re_ofscp_types::Actor;

use super::Groups;
use super::model::{GroupFields, StoredGroup};
use super::ops::GroupError;
use super::validate::Invalid;
use crate::db::DbError;
use crate::db::doc::new_id;
use crate::media::refs::{Holder, STALE_SECS};
use crate::media::{AvatarRefusal, Media};
use crate::profiles::avatar::AvatarClaim;

const NO_MEDIA: &str = "avatar must be an image uploaded to this provider with POST /api/media, \
                        and this provider stores no media";
const REMOVED: &str = "the avatar's upload was removed; upload it again";

fn refused(detail: impl Into<String>) -> GroupError {
    GroupError::Invalid(Invalid(detail.into()))
}

impl Groups {
    /// Store and serve group avatars from `media` from now on. Called once,
    /// at startup, when this provider stores media; a second is ignored
    /// (and logged).
    pub fn host_media(&self, media: Arc<Media>) {
        if self.media.set(media).is_err() {
            tracing::error!("a second media store was offered to groups and ignored");
        }
    }

    fn media(&self) -> Option<&Media> {
        self.media.get().map(Arc::as_ref)
    }

    /// Check `url` as the new avatar of group `group_id`, set by `caller`
    /// (see the module docs), claiming its upload if this provider hosts
    /// it. `400` when it is refused.
    async fn claim_avatar(
        &self,
        caller: &Actor,
        group_id: &str,
        url: &str,
    ) -> Result<AvatarClaim, GroupError> {
        let local = caller.is_local_to(&self.home);
        let Some(media) = self.media() else {
            // Nothing is hosted here: a local member's client had nowhere
            // to upload, and a remote member's URL is not ours.
            return match local {
                true => Err(refused(NO_MEDIA)),
                false => Ok(AvatarClaim::none()),
            };
        };
        let upload = match media.avatar_upload(caller, url).await? {
            Ok(upload) => upload,
            Err(AvatarRefusal::NotHosted) if !local && !media.serves(url) => {
                return Ok(AvatarClaim::none());
            }
            Err(AvatarRefusal::NotHosted) if !local => {
                return Err(refused(AvatarRefusal::NotYours.to_string()));
            }
            Err(r) => return Err(refused(r.to_string())),
        };
        let holder = Holder::GroupAvatar { group_id };
        let claim = media
            .claim(std::slice::from_ref(&upload), holder)
            .await?
            .ok_or_else(|| refused(REMOVED))?;
        Ok(AvatarClaim {
            claim,
            upload: Some(upload),
        })
    }

    /// Tell the sweeper to recheck, at `at`, every upload group
    /// `group_id`'s avatar has held but `kept`'s.
    pub(super) async fn release_avatar(
        &self,
        group_id: &str,
        kept: &[String],
        at: i64,
    ) -> Result<(), DbError> {
        match self.media() {
            Some(m) => {
                m.release_holder(Holder::GroupAvatar { group_id }, kept, at)
                    .await
            }
            None => Ok(()),
        }
    }

    /// [`Self::release_avatar`] of every upload, now, once group
    /// `group_id` is deleted: a failure is logged, and the uploads are
    /// still rechecked when anything else releases them.
    pub(super) async fn release_deleted_avatar(&self, group_id: &str) {
        if let Err(e) = self.release_avatar(group_id, &[], self.now()).await {
            tracing::warn!(error = %e, group_id, "releasing a deleted group's avatar failed");
        }
    }

    /// Check and claim the avatar `fields` sets on `group` (as read), if it
    /// is a change, and ask for a recheck of the uploads it replaces shortly
    /// after the write, in case the word after it is lost.
    pub(super) async fn prepare_avatar(
        &self,
        actor: &Actor,
        group: &StoredGroup,
        fields: &GroupFields,
    ) -> Result<AvatarClaim, GroupError> {
        let claim = match fields.new_avatar(Some(group)) {
            Some(url) => self.claim_avatar(actor, &group.id, url).await?,
            None => AvatarClaim::none(),
        };
        if fields.changes_avatar(group) {
            let later = self.now().saturating_add(STALE_SECS);
            self.release_avatar(&group.id, claim.upload.as_slice(), later)
                .await?;
        }
        Ok(claim)
    }

    /// After `fields` were written over `group`: recheck, now, the uploads
    /// its former avatar held.
    pub(super) async fn settle_avatar(
        &self,
        group: &StoredGroup,
        fields: &GroupFields,
        claim: &AvatarClaim,
    ) {
        if !fields.changes_avatar(group) {
            return;
        }
        let kept = claim.upload.as_slice();
        if let Err(e) = self.release_avatar(&group.id, kept, self.now()).await {
            // Already told to recheck shortly: only the removal is delayed.
            tracing::warn!(error = %e, group_id = group.id, "releasing a former group avatar failed");
        }
    }

    /// Create the row of a new group of `owner`'s with `fields`, claiming
    /// its avatar's upload first under the id it will have.
    pub(super) async fn create_group_row(
        &self,
        owner: &Actor,
        fields: &GroupFields,
        now: i64,
    ) -> Result<StoredGroup, GroupError> {
        let Some(url) = fields.new_avatar(None) else {
            return Ok(self.store.create_group(owner, fields, now).await?);
        };
        // A random 128-bit id colliding is astronomically unlikely; @unique
        // makes it harmless and one retry covers it.
        for _ in 0..2 {
            let id = new_id("grp_")?;
            let claim = self.claim_avatar(owner, &id, url).await?;
            if !claim.claim.fresh(self.now()) {
                return Err(GroupError::Slow);
            }
            if let Some(group) = self.store.create_group_as(&id, owner, fields, now).await? {
                return Ok(group);
            }
        }
        Err(DbError::Query("could not allocate a unique group id".to_owned()).into())
    }
}
