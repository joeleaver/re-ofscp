//! The group changes callers start (the §5.5 and §5.7 endpoints and the
//! membership seams), each run whole in a task of its own under a permit
//! (`detached.rs`): from its first read to its last event, whatever becomes
//! of the caller. The work itself is in the `*_in_task` methods
//! (`ops.rs`, `deletion.rs`, `member_edits.rs`, `removal.rs`), which run
//! only from here. Joins and redemptions keep their own permit and task
//! (`member_ops.rs`, `invites.rs`).

use re_ofscp_types::Actor;
use re_ofscp_types::groups::{
    Channel, ChannelCreateRequest, ChannelUpdateRequest, Group, GroupCreateRequest,
    GroupUpdateRequest,
};

use super::Groups;
use super::access::roles;
use super::member_ops::Updated;
use super::ops::GroupError;
use super::validate::Invalid;

impl Groups {
    /// `POST /api/groups`: `owner` (a local actor; the route checks) creates
    /// a group and becomes its owner.
    pub async fn create_group(
        &self,
        owner: &Actor,
        req: GroupCreateRequest,
        now: i64,
    ) -> Result<Group, GroupError> {
        let by = owner;
        let owner = owner.clone();
        self.edit(Some(by), move |g| async move {
            g.create_group_in_task(&owner, req, now).await
        })
        .await
    }

    /// `PATCH /api/groups/{groupId}`: needs `manage`.
    pub async fn update_group(
        &self,
        actor: &Actor,
        group_id: &str,
        patch: &GroupUpdateRequest,
        now: i64,
    ) -> Result<Group, GroupError> {
        let by = actor;
        let (actor, gid, patch) = (actor.clone(), group_id.to_owned(), patch.clone());
        self.edit(Some(by), move |g| async move {
            g.update_group_in_task(&actor, &gid, &patch, now).await
        })
        .await
    }

    /// `DELETE /api/groups/{groupId}`: owner only.
    pub async fn delete_group(&self, actor: &Actor, group_id: &str) -> Result<(), GroupError> {
        let by = actor;
        let (actor, gid) = (actor.clone(), group_id.to_owned());
        self.edit(Some(by), move |g| async move {
            g.delete_group_in_task(&actor, &gid).await
        })
        .await
    }

    /// `POST /api/groups/{groupId}/channels`: needs `manage`.
    pub async fn create_channel(
        &self,
        actor: &Actor,
        group_id: &str,
        req: ChannelCreateRequest,
        now: i64,
    ) -> Result<Channel, GroupError> {
        let by = actor;
        let (actor, gid) = (actor.clone(), group_id.to_owned());
        self.edit(Some(by), move |g| async move {
            g.create_channel_in_task(&actor, &gid, req, now).await
        })
        .await
    }

    /// `PATCH /api/groups/{groupId}/channels/{channelId}`: needs `manage`.
    pub async fn update_channel(
        &self,
        actor: &Actor,
        group_id: &str,
        channel_id: &str,
        patch: &ChannelUpdateRequest,
        now: i64,
    ) -> Result<Channel, GroupError> {
        let by = actor;
        let (actor, gid, cid) = (actor.clone(), group_id.to_owned(), channel_id.to_owned());
        let patch = patch.clone();
        self.edit(Some(by), move |g| async move {
            g.update_channel_in_task(&actor, &gid, &cid, &patch, now)
                .await
        })
        .await
    }

    /// `DELETE /api/groups/{groupId}/channels/{channelId}`: needs `manage`.
    pub async fn delete_channel(
        &self,
        actor: &Actor,
        group_id: &str,
        channel_id: &str,
    ) -> Result<(), GroupError> {
        let by = actor;
        let (actor, gid, cid) = (actor.clone(), group_id.to_owned(), channel_id.to_owned());
        self.edit(Some(by), move |g| async move {
            g.delete_channel_in_task(&actor, &gid, &cid).await
        })
        .await
    }

    /// Change a member's role (the §5.7 seam). `Ok(false)` if not a
    /// member. The role `owner` is refused, as for [`Self::add_member`].
    /// Announces the change.
    pub async fn set_role(
        &self,
        group_id: &str,
        actor: &Actor,
        role: &str,
    ) -> Result<bool, GroupError> {
        let (gid, actor, role) = (group_id.to_owned(), actor.clone(), role.to_owned());
        self.edit(None, move |g| async move {
            Ok(g.write_role(&gid, &actor, &role).await?.is_some())
        })
        .await
    }

    /// End a membership (the §5.7 seam), pending or active; a no-op if
    /// there is none. See `removal.rs` for what success says.
    pub async fn remove_member(&self, group_id: &str, actor: &Actor) -> Result<(), GroupError> {
        let (gid, actor) = (group_id.to_owned(), actor.clone());
        self.edit(None, move |g| async move {
            g.remove_member_in_task(&gid, &actor).await
        })
        .await
    }

    /// `POST /api/groups/{groupId}/leave`: end the caller's own membership.
    pub async fn leave(&self, actor: &Actor, group_id: &str) -> Result<(), GroupError> {
        let by = actor;
        let (actor, gid) = (actor.clone(), group_id.to_owned());
        self.edit(Some(by), move |g| async move {
            g.leave_in_task(&actor, &gid).await
        })
        .await
    }

    /// `DELETE /api/groups/{groupId}/members/{userRef}`: needs `moderate`.
    pub async fn kick(
        &self,
        actor: &Actor,
        group_id: &str,
        target: &Actor,
    ) -> Result<(), GroupError> {
        let by = actor;
        let (actor, gid, target) = (actor.clone(), group_id.to_owned(), target.clone());
        self.edit(Some(by), move |g| async move {
            g.kick_in_task(&actor, &gid, &target).await
        })
        .await
    }

    /// `PATCH /api/groups/{groupId}/members/{userRef}`: needs `manage`;
    /// `owner` is an ownership transfer. Answers each member whose role
    /// changed, and sends `member.updated` for each from its task: on an
    /// unknown outcome, for the target (and for a transfer the owner) as
    /// read afterwards (`detached.rs`).
    pub async fn change_role(
        &self,
        actor: &Actor,
        group_id: &str,
        target: &Actor,
        role: Result<&str, Invalid>,
    ) -> Result<Vec<Updated>, GroupError> {
        let by = actor;
        let (actor, gid, target) = (actor.clone(), group_id.to_owned(), target.clone());
        let role = role.map(str::to_owned);
        self.edit(Some(by), move |g| async move {
            let outcome = g
                .change_role_in_task(&actor, &gid, &target, role.as_deref().map_err(Clone::clone))
                .await;
            let concerned = match role.as_deref() {
                Ok(roles::OWNER) => vec![target, actor],
                _ => vec![target],
            };
            g.send_member_events(&gid, &outcome, &concerned).await;
            outcome
        })
        .await
    }

    /// `PATCH /api/groups/{groupId}/members/{userRef}/display-name`: sends
    /// `member.updated` from its task as [`Self::change_role`] does.
    pub async fn set_display_name(
        &self,
        actor: &Actor,
        group_id: &str,
        target: &Actor,
        raw: Result<Option<&str>, Invalid>,
    ) -> Result<Updated, GroupError> {
        let by = actor;
        let (actor, gid, target) = (actor.clone(), group_id.to_owned(), target.clone());
        let raw = raw.map(|r| r.map(str::to_owned));
        self.edit(Some(by), move |g| async move {
            let raw = raw.as_ref().map(Option::as_deref).map_err(Clone::clone);
            let outcome = g
                .set_display_name_in_task(&actor, &gid, &target, raw)
                .await
                .map(|u| vec![u]);
            g.send_member_events(&gid, &outcome, std::slice::from_ref(&target))
                .await;
            let mut updated = outcome?;
            updated.pop().ok_or_else(|| {
                GroupError::Unknown(crate::db::DbError::Decode(
                    "a nickname change answered no member".to_owned(),
                ))
            })
        })
        .await
    }
}
