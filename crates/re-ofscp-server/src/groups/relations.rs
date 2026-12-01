//! Group memberships for the visibility policy (§6.1 `sharedGroups`, §6.5
//! membership listing): [`GroupMemberships`] answered from this
//! provider's groups.
//!
//! Who belongs to what is read in `belonging.rs`. Only active groups count,
//! and a group appears in a listing only when the
//! viewer may read it (§5.5): a private group stays unknown to outsiders.

use re_ofscp_types::Actor;

use super::access::{self, Standing};
use super::belonging::Belonging;
use super::{Caller, Groups};
use crate::db::DbError;
use crate::privacy::seams::RelFuture;
use crate::privacy::{GroupMemberships, RelError, Viewer};

impl Groups {
    /// Whether `a` and `b` both belong to some active group hosted here.
    pub async fn share_a_group(&self, a: &Actor, b: &Actor) -> Result<bool, DbError> {
        let of_a = self.belonging(a).await?;
        if of_a.groups.is_empty() {
            return Ok(false);
        }
        let of_b = self.belonging(b).await?;
        Ok(!of_a.ids().is_disjoint(&of_b.ids()))
    }

    /// The object URIs (§2.2) of the groups `subject` belongs to that
    /// `viewer` may read (§5.5), sorted by group id.
    pub async fn groups_visible_to(
        &self,
        subject: &Actor,
        viewer: &Viewer,
    ) -> Result<Vec<String>, DbError> {
        let of_subject = self.belonging(subject).await?;
        let caller = match viewer {
            Viewer::Actor(a) => Caller::Actor(a.clone()),
            Viewer::Anonymous => Caller::Anonymous,
        };
        let of_viewer = match &caller {
            Caller::Actor(a) if a == subject => None,
            Caller::Actor(a) => Some(self.belonging(a).await?),
            Caller::Anonymous => Some(Belonging::default()),
        };
        let mut visible = Vec::new();
        for (id, g) in &of_subject.groups {
            let standing = match &of_viewer {
                // The subject looking at their own list.
                None => g.standing.clone(),
                Some(v) => v
                    .groups
                    .get(id)
                    .map_or(Standing::Outsider, |g| g.standing.clone()),
            };
            let group = g.group.as_ref().map_err(Clone::clone)?;
            if access::can_read_group(&standing, &group.policy()) {
                visible.push(format!("https://{}/api/groups/{id}", self.home()));
            }
        }
        Ok(visible)
    }
}

fn rel(e: DbError) -> RelError {
    RelError(e.to_string())
}

impl GroupMemberships for Groups {
    fn share_a_group<'a>(&'a self, a: &'a Actor, b: &'a Actor) -> RelFuture<'a, bool> {
        Box::pin(async move { Groups::share_a_group(self, a, b).await.map_err(rel) })
    }

    fn groups_visible_to<'a>(
        &'a self,
        subject: &'a Actor,
        viewer: &'a Viewer,
    ) -> RelFuture<'a, Vec<String>> {
        Box::pin(async move {
            Groups::groups_visible_to(self, subject, viewer)
                .await
                .map_err(rel)
        })
    }
}
