//! Whose group memberships a viewer may see, for a group's member list as
//! a non-member sees it (§5.7, `groups::roster_view`) and the
//! `member.updated` events that must agree with it.
//!
//! A local member's own `membershipVisibility` and allow and deny lists
//! decide (§6.1, §6.6), as they do for `GET /api/users/{ref}/groups`
//! (§6.5). A remote member's settings live on their own provider, which
//! does not federate them, so we cannot tell whether they would be hidden.
//! §5.7 (lost-conn/ofscp#67, spec 7aeceec) lets a provider omit members
//! whose setting it cannot determine, provided it decides consistently per
//! viewer, all of them or none: we omit every remote member for every
//! non-member viewer, so paging stays stable and `member.updated` agrees
//! with the listing (docs/decisions/0020, default 2).

use futures_util::future::BoxFuture;
use re_ofscp_types::Actor;

use super::Profiles;
use super::store::StoredPrivacy;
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
            // `privacies` answers for every local handle asked (defaults
            // for one with no settings), so only a remote member has none.
            let shown_here = match settings.get(m.handle()) {
                Some(p) if m.is_local_to(&self.domain) => membership(p)
                    .admits(m, &viewer, &self.relationships)
                    .await
                    .map_err(failed)?,
                _ => false,
            };
            shown.push(shown_here);
        }
        Ok(shown)
    }

    async fn member_shown_to(
        &self,
        member: &Actor,
        viewers: &[Actor],
    ) -> Result<Vec<bool>, DbError> {
        if !member.is_local_to(&self.domain) {
            // Their setting cannot be determined (module docs).
            return Ok(vec![false; viewers.len()]);
        }
        let stored = self.store.privacy(member.handle()).await?;
        let policy = membership(&stored);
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
