//! Whose group memberships a viewer may see, for a group's member list as
//! a non-member sees it (§5.7, `groups::roster_view`) and the
//! `member.updated` events that must agree with it.
//!
//! A local member's own `membershipVisibility` and allow and deny lists
//! decide (§6.1, §6.6), as they do for `GET /api/users/{ref}/groups`
//! (§6.5). A remote member's settings live on their own provider, which
//! does not publish them, so this provider judges them by its default
//! membership visibility ([`DEFAULT_MEMBERSHIP_VISIBILITY`], `authenticated`)
//! with no lists: the same answer a local member who never changed their
//! settings gets (docs/decisions/0020, default 2).

use futures_util::future::BoxFuture;
use re_ofscp_types::Actor;

use super::Profiles;
use super::store::{DEFAULT_MEMBERSHIP_VISIBILITY, StoredPrivacy};
use crate::db::DbError;
use crate::groups::MembershipPrivacy;
use crate::privacy::{Policy, RelError, Viewer};

/// The membership policy of `privacy`.
fn membership(privacy: &StoredPrivacy) -> Policy<'_> {
    Policy {
        visibility: privacy.membership,
        allow: &privacy.allow,
        deny: &privacy.deny,
    }
}

/// What a remote member is judged by (module docs).
const REMOTE: Policy<'static> = Policy {
    visibility: DEFAULT_MEMBERSHIP_VISIBILITY,
    allow: &[],
    deny: &[],
};

/// A relationship lookup failed: the read fails (closed), as the database
/// failing would.
fn failed(e: RelError) -> DbError {
    DbError::Query(e.to_string())
}

impl Profiles {
    /// The local handles among `actors`, once each.
    fn local_handles<'a>(&self, actors: impl Iterator<Item = &'a Actor>) -> Vec<String> {
        let mut handles: Vec<String> = actors
            .filter(|a| a.is_local_to(&self.domain))
            .map(|a| a.handle().to_owned())
            .collect();
        handles.sort();
        handles.dedup();
        handles
    }

    async fn members_shown(&self, members: &[Actor], viewer: &Actor) -> Result<Vec<bool>, DbError> {
        let settings = self
            .store
            .privacies(&self.local_handles(members.iter()))
            .await?;
        let viewer = Viewer::Actor(viewer.clone());
        let mut shown = Vec::with_capacity(members.len());
        for m in members {
            let policy = match settings.get(m.handle()) {
                Some(p) if m.is_local_to(&self.domain) => membership(p),
                _ => REMOTE,
            };
            shown.push(
                policy
                    .admits(m, &viewer, &self.relationships)
                    .await
                    .map_err(failed)?,
            );
        }
        Ok(shown)
    }

    async fn member_shown_to(
        &self,
        member: &Actor,
        viewers: &[Actor],
    ) -> Result<Vec<bool>, DbError> {
        let stored = if member.is_local_to(&self.domain) {
            Some(self.store.privacy(member.handle()).await?)
        } else {
            None
        };
        let policy = stored.as_ref().map_or(REMOTE, membership);
        let mut shown = Vec::with_capacity(viewers.len());
        for v in viewers {
            let viewer = Viewer::Actor(v.clone());
            shown.push(
                policy
                    .admits(member, &viewer, &self.relationships)
                    .await
                    .map_err(failed)?,
            );
        }
        Ok(shown)
    }
}

impl MembershipPrivacy for Profiles {
    fn shown<'a>(
        &'a self,
        members: &'a [Actor],
        viewer: &'a Actor,
    ) -> BoxFuture<'a, Result<Vec<bool>, DbError>> {
        Box::pin(self.members_shown(members, viewer))
    }

    fn shown_to<'a>(
        &'a self,
        member: &'a Actor,
        viewers: &'a [Actor],
    ) -> BoxFuture<'a, Result<Vec<bool>, DbError>> {
        Box::pin(self.member_shown_to(member, viewers))
    }
}
