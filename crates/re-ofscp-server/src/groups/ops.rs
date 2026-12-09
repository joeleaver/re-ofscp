//! Group and channel operations (§5.5), independent of HTTP. Every read
//! goes through [`Groups::read_group`] or [`Groups::read_channel`], which
//! apply the [`access`] rule; later surfaces (history,
//! subscriptions, notifications, discovery samples) use the same two.

use std::time::{Duration, Instant};

use re_ofscp_types::Actor;
use re_ofscp_types::groups::{
    Channel, ChannelCreateRequest, ChannelUpdateRequest, Group, GroupCreateRequest,
    GroupUpdateRequest,
};
use re_ofscp_types::wire::Membership;

use super::access::{self, Standing, actions, roles};
use super::claims;
use super::deletion::Begun;
use super::detached::News;
use super::guests::GUESTS_CREATE_NO_GROUPS;
use super::model::{self, StoredChannel, StoredGroup};
use super::placing::{GROUP_KEPT_CHANGING, Placed};
use super::validate::Invalid;
use super::{
    AccessChange, Caller, Groups, MAX_CHANNELS_PER_GROUP, MAX_GROUPS_PER_OWNER, PENDING_TTL,
};
use crate::db::DbError;

/// How often an edit is retried against a fresh read before the request
/// is answered `409`. Each retry follows another edit's success, so a
/// `409` means the object really did keep changing.
pub(super) const UPDATE_ATTEMPTS: usize = 5;

/// How long after writing a pending row its writer may still activate it.
/// The sweeper deletes pending rows older than [`PENDING_TTL`], and its
/// delete is not conditional at the moment of writing (claims.rs), so an
/// expiry that saw the row pending could delete it just after activation.
/// Activating only well inside the TTL leaves that impossible but for the
/// server stalling one statement for minutes. The data layer's 10 s
/// timeout only stops the client waiting and does not rule that out
/// (docs/decisions/0014). A writer slower than this takes its row back.
pub(super) const ACTIVATE_WITHIN: Duration = PENDING_TTL.saturating_sub(Duration::from_secs(300));
const _: () = assert!(
    PENDING_TTL.as_secs() >= 2 * 300,
    "PENDING_TTL must be at least 600 s, leaving ACTIVATE_WITHIN at least 300 s"
);

/// The pause after losing a revision claim, times the attempt number: the
/// claim's holder is writing, and an immediate re-read would likely see
/// the revision it is replacing.
const CLAIM_BACKOFF: Duration = Duration::from_millis(20);

/// Most channel rows one listing reads. A group holds at most
/// [`MAX_CHANNELS_PER_GROUP`] channels once concurrent creates settle, but
/// creates over the limit exist briefly before they are taken back; the
/// margin keeps those from crowding real channels out of a listing.
const LIST_FETCH_LIMIT: usize = 2 * MAX_CHANNELS_PER_GROUP;

/// Why an operation failed. Each maps to one problem (§7.3).
#[derive(Debug, thiserror::Error)]
pub enum GroupError {
    /// `404`: no such group or channel.
    #[error("{0}")]
    NotFound(&'static str),
    /// `403`: the caller may not do this.
    #[error("{0}")]
    Forbidden(&'static str),
    /// `400`: the request is invalid.
    #[error(transparent)]
    Invalid(#[from] Invalid),
    /// `409`: the object kept changing underneath the update.
    #[error("{0}")]
    Conflict(&'static str),
    /// `503` with `Retry-After`: as many changes of its kind (joins, or
    /// other group changes, `detached.rs`) as this provider runs at once are
    /// running. Nothing was read or written.
    #[error("too many group changes are in progress; retry shortly")]
    Busy,
    /// `429` with `Retry-After`: the caller, or its remote provider,
    /// already has as many changes of this kind running as its share allows
    /// (`shares.rs`, docs/decisions/0026). Nothing was read or written.
    #[error("you have too many group changes in progress; retry shortly")]
    OverShare,
    /// `429` with `Retry-After`: the caller, or its remote provider, has
    /// made as many group changes lately as its rate allows
    /// (`edit_rate.rs`). Nothing was read or written.
    #[error("you are changing groups too often; retry shortly")]
    RateLimited(crate::ratelimit::Limited),
    /// `503` with `Retry-After`: the change took too long after claiming
    /// its avatar's upload (`media::refs::CLAIM_WRITE_SECS`), so it was not
    /// written. Nothing changed; a retry claims afresh.
    #[error("the group change took too long; retry it")]
    Slow,
    /// `503` with `Retry-After`: the database failed, or the task running
    /// the operation did, so what the operation did is unknown. It may have
    /// had its whole effect, may have it later, or none; never half of it
    /// (docs/decisions/0014, "Outcomes"). A read that fails is answered so
    /// too: it cannot vouch for anything either way.
    #[error(transparent)]
    Unknown(#[from] DbError),
}

/// A group the caller may read, with their standing.
#[derive(Debug, Clone)]
pub struct ReadableGroup {
    /// The group.
    pub group: StoredGroup,
    /// The caller's standing.
    pub standing: Standing,
}

pub(super) const NO_GROUP: &str = "no such group";
const NO_CHANNEL: &str = "no such channel";
const GROUP_HIDDEN: &str = "this group is visible to its members only";
const GROUP_LIMIT: &str = "you already own the most groups this provider allows";
const CHANNEL_LIMIT: &str = "this group has the most channels this provider allows";
const UNREADABLE: &str = "what is stored of it cannot be read, so it cannot be changed";
pub(super) const NOT_MANAGER: &str = "you may not manage this group";
pub(super) const SLOW_WRITE: &str = "the write took too long to confirm; retry";

impl Groups {
    /// The group, if it exists (`404`) and the caller may read it (`403`,
    /// §5.5).
    pub async fn read_group(
        &self,
        caller: &Caller,
        group_id: &str,
    ) -> Result<ReadableGroup, GroupError> {
        let group = self
            .store
            .group(group_id)
            .await?
            .ok_or(GroupError::NotFound(NO_GROUP))?;
        let placed = self.place_to_read(caller, group).await?;
        Ok(ReadableGroup {
            group: placed.group,
            standing: placed.standing,
        })
    }

    /// Where `caller` stands with `group` (as just read), if it is still
    /// there (`404`) and they may read it (`403`).
    async fn place_to_read(
        &self,
        caller: &Caller,
        group: StoredGroup,
    ) -> Result<Placed, GroupError> {
        let placed = self
            .place(caller, group)
            .await?
            .ok_or(GroupError::NotFound(NO_GROUP))?;
        if !access::can_read_group(&placed.standing, &placed.group.policy()) {
            return Err(GroupError::Forbidden(GROUP_HIDDEN));
        }
        Ok(placed)
    }

    /// The group id of active channel `channel_id`, for callers that know
    /// only the channel (the §7.1 `subscribe` command names channels
    /// alone). `None` unless both the channel and its group are active (a
    /// group being deleted keeps its channel rows active until purged).
    /// This answers no access question: follow it with
    /// [`Self::read_channel`], which hides a channel the caller cannot read
    /// exactly as a missing one.
    pub async fn channel_group(&self, channel_id: &str) -> Result<Option<String>, GroupError> {
        let Some(group_id) = self.store.channel_group(channel_id).await? else {
            return Ok(None);
        };
        Ok(self.store.group(&group_id).await?.map(|_| group_id))
    }

    /// The channel, if it exists and the caller has effective read access
    /// to it (§11.3). A channel the caller cannot read, for any §11.3
    /// reason (its group's tier included), is answered exactly as one that
    /// does not exist: `404` (lost-conn/ofscp#26). Otherwise a `403` would
    /// tell an outsider which channel ids are real. Only group-level routes
    /// answer an unreadable group `403`.
    pub async fn read_channel(
        &self,
        caller: &Caller,
        group_id: &str,
        channel_id: &str,
    ) -> Result<(ReadableGroup, StoredChannel), GroupError> {
        let g = match self.read_group(caller, group_id).await {
            // A missing group and an unreadable one answer exactly as a
            // missing channel: the same `404` body in every case.
            Err(GroupError::Forbidden(_) | GroupError::NotFound(_)) => {
                return Err(GroupError::NotFound(NO_CHANNEL));
            }
            other => other?,
        };
        let channel = self
            .store
            .channel(group_id, channel_id)
            .await?
            .filter(|c| access::can_read_channel(&g.standing, &g.group.policy(), &c.policy()))
            .ok_or(GroupError::NotFound(NO_CHANNEL))?;
        Ok((g, channel))
    }

    /// The channel, for a caller who must `manage` its group: first read
    /// access as [`Self::read_channel`] (`404` for a channel the caller
    /// cannot read, even a `manage` holder whom `view` leaves out), then
    /// `403` without `manage` (§5.5, lost-conn/ofscp#26).
    async fn managed_channel(
        &self,
        actor: &Actor,
        group_id: &str,
        channel_id: &str,
    ) -> Result<StoredChannel, GroupError> {
        let caller = Caller::Actor(actor.clone());
        let (g, channel) = self.read_channel(&caller, group_id, channel_id).await?;
        if !access::may(&g.standing, &g.group.policy(), actions::MANAGE) {
            return Err(GroupError::Forbidden(NOT_MANAGER));
        }
        Ok(channel)
    }

    /// The group, for a caller who must hold `action` on it. A caller who
    /// cannot read the group gets the same `403` as one who can but lacks
    /// the action.
    async fn group_for(
        &self,
        actor: &Actor,
        group_id: &str,
        action: &str,
    ) -> Result<StoredGroup, GroupError> {
        let group = self
            .store
            .group(group_id)
            .await?
            .ok_or(GroupError::NotFound(NO_GROUP))?;
        let placed = self.place_to_act(actor, group).await?;
        if !access::may(&placed.standing, &placed.group.policy(), action) {
            return Err(GroupError::Forbidden(NOT_MANAGER));
        }
        Ok(placed.group)
    }

    /// `POST /api/groups`: `owner` (a local actor; the route checks) creates
    /// a group and becomes its owner.
    pub(super) async fn create_group_in_task(
        &self,
        owner: &Actor,
        req: GroupCreateRequest,
        now: i64,
    ) -> Result<Group, GroupError> {
        // §5.5: a guest account is refused, whatever the body (§4.8).
        if self.is_local_guest(owner).await? {
            return Err(GroupError::Forbidden(GUESTS_CREATE_NO_GROUPS));
        }
        let fields = model::new_group(req)?;
        let cap = MAX_GROUPS_PER_OWNER;
        if self.store.owned_count(owner, cap + 1).await? >= cap {
            return Err(GroupError::Forbidden(GROUP_LIMIT));
        }
        let group = self.create_group_row(owner, &fields, now).await?;
        // Checked again after the write, as for channels: a create that
        // finds its owner over the limit takes its group back.
        if self.store.owned_count(owner, cap + 1).await? > cap {
            match self.begin_deletion(owner, group.clone()).await? {
                Begun::Deleting => self.finish_own_deletion(&group.id).await,
                // Gone by another's hand, so taken back all the same.
                Begun::Gone => {}
                // Handed on meanwhile: it stands, as another's, and no
                // longer counts as theirs.
                Begun::NotOwner => return Ok(group.to_wire()),
                // It stands, and is theirs. Neither a refusal nor a success
                // would be true.
                Begun::KeptChanging => {
                    return Err(GroupError::Unknown(DbError::Contended(format!(
                        "group {}: it kept changing while it was being taken back",
                        group.id
                    ))));
                }
            }
            return Err(GroupError::Forbidden(GROUP_LIMIT));
        }
        Ok(group.to_wire())
    }

    /// `GET /api/groups/{groupId}`, with the caller's own `membership`
    /// when they are a member (§5.5).
    pub async fn get_group(&self, caller: &Caller, group_id: &str) -> Result<Group, GroupError> {
        let group = self
            .store
            .group(group_id)
            .await?
            .ok_or(GroupError::NotFound(NO_GROUP))?;
        let placed = self.place_to_read(caller, group).await?;
        let mut wire = placed.group.to_wire();
        wire.membership = placed.member()?.map(|m| Membership {
            role: m.role,
            joined_at: m.joined_at,
            display_name_override: m.display_name_override,
        });
        Ok(wire)
    }

    /// `PATCH /api/groups/{groupId}`: needs `manage`.
    pub(super) async fn update_group_in_task(
        &self,
        actor: &Actor,
        group_id: &str,
        patch: &GroupUpdateRequest,
        now: i64,
    ) -> Result<Group, GroupError> {
        for attempt in 1..=UPDATE_ATTEMPTS {
            // Re-read and re-authorize on every attempt: a concurrent change
            // may have revoked the caller's `manage`.
            let group = self.group_for(actor, group_id, actions::MANAGE).await?;
            // Built from the stored document, a change would lose it
            // (decision 0025).
            if group.doc.unreadable {
                return Err(GroupError::Conflict(UNREADABLE));
            }
            let Some(fields) = model::patch_group(&group, patch)? else {
                return Ok(group.to_wire());
            };
            // Checked once the caller may manage the group (§5.5: `403`
            // before `400`), and claimed before the write.
            let avatar = self.prepare_avatar(actor, &group, &fields).await?;
            // Only the holder of the claim on the next revision writes it
            // (claims.rs: a guarded update is now compare-and-set, so the claim is
            // belt and braces that could be simplified away).
            let next = claims::group_key(&group.id, group.revision.saturating_add(1));
            // The lease runs from the clock at claiming, not from the
            // request's `now`, which earlier attempts may have aged; the
            // one write below follows at once.
            let claimed_at = self.now();
            if !self.store.claim(&next, claimed_at).await? {
                lost_claim(attempt).await;
                continue;
            }
            if !avatar.claim.fresh(self.now()) {
                self.store.release(&next, claimed_at).await?;
                return Err(GroupError::Slow);
            }
            let guard = self.guard(group_id, vec![News::Group]);
            let written = self.store.update_group(&group, &fields, now).await;
            guard.settle(&written, Option::is_none);
            if let Some(updated) = written? {
                self.settle_avatar(&group, &fields, &avatar).await;
                return Ok(updated.to_wire());
            }
            // Wrote nothing: free the revision for the retry (claims.rs).
            self.store.release(&next, claimed_at).await?;
        }
        Err(GroupError::Conflict(GROUP_KEPT_CHANGING))
    }

    /// `GET /api/groups/{groupId}/channels`: only the channels the caller
    /// may read (§11.3); the others are omitted, not marked.
    pub async fn list_channels(
        &self,
        caller: &Caller,
        group_id: &str,
    ) -> Result<Vec<Channel>, GroupError> {
        let g = self.read_group(caller, group_id).await?;
        let policy = g.group.policy();
        Ok(self
            .store
            .channels(group_id, LIST_FETCH_LIMIT)
            .await?
            .iter()
            .filter(|c| access::can_read_channel(&g.standing, &policy, &c.policy()))
            .map(|c| self.channel_wire(c))
            .collect())
    }

    /// `POST /api/groups/{groupId}/channels`: needs `manage`.
    pub(super) async fn create_channel_in_task(
        &self,
        actor: &Actor,
        group_id: &str,
        req: ChannelCreateRequest,
        now: i64,
    ) -> Result<Channel, GroupError> {
        // The row's age, as the sweeper reckons it, runs from `now`, read
        // just before this call.
        let started = Instant::now();
        self.group_for(actor, group_id, actions::MANAGE).await?;
        let (kind, fields) = model::new_channel(req, self.hosts_calls())?;
        if self.channel_count(group_id).await? >= MAX_CHANNELS_PER_GROUP {
            return Err(GroupError::Forbidden(CHANNEL_LIMIT));
        }
        let channel = self
            .store
            .create_channel(group_id, kind, &fields, now)
            .await?;
        // Checked again after the write, so the limit holds without a
        // transaction: of concurrent creates, any that sees the group over
        // the limit (its own channel included) takes its channel back, and
        // whichever checks last sees every channel written before it.
        if self.channel_count(group_id).await? > MAX_CHANNELS_PER_GROUP {
            self.store.delete_channel(group_id, &channel.id).await?;
            return Err(GroupError::Forbidden(CHANNEL_LIMIT));
        }
        self.confirm_channel(group_id, &channel.id, started).await?;
        Ok(self.channel_wire(&channel))
    }

    /// Make a channel just written `pending` visible, once its group is
    /// known to be still active. A purge of the group that runs at any
    /// moment of this removes the channel, pending or active, so the
    /// channel never outlives its group (see `store.rs`). A create that
    /// began more than [`ACTIVATE_WITHIN`] ago takes its row back instead,
    /// so the sweeper's expiry never meets an activated row.
    async fn confirm_channel(
        &self,
        group_id: &str,
        channel_id: &str,
        started: Instant,
    ) -> Result<(), GroupError> {
        if self.store.group(group_id).await?.is_none() {
            self.store.delete_channel(group_id, channel_id).await?;
            return Err(GroupError::NotFound(NO_GROUP));
        }
        if started.elapsed() > ACTIVATE_WITHIN {
            self.store.delete_channel(group_id, channel_id).await?;
            return Err(GroupError::Conflict(SLOW_WRITE));
        }
        if self.store.activate_channel(group_id, channel_id).await? {
            return Ok(());
        }
        // The pending row is gone: the group was purged meanwhile, or the
        // sweeper expired it (an exceptionally slow create).
        if self.store.group(group_id).await?.is_none() {
            return Err(GroupError::NotFound(NO_GROUP));
        }
        Err(GroupError::Conflict(
            "the channel could not be created; retry",
        ))
    }

    /// `GET /api/groups/{groupId}/channels/{channelId}`.
    pub async fn get_channel(
        &self,
        caller: &Caller,
        group_id: &str,
        channel_id: &str,
    ) -> Result<Channel, GroupError> {
        let (_, channel) = self.read_channel(caller, group_id, channel_id).await?;
        Ok(self.channel_wire(&channel))
    }

    /// `PATCH /api/groups/{groupId}/channels/{channelId}`: needs `manage`.
    pub(super) async fn update_channel_in_task(
        &self,
        actor: &Actor,
        group_id: &str,
        channel_id: &str,
        patch: &ChannelUpdateRequest,
        now: i64,
    ) -> Result<Channel, GroupError> {
        for attempt in 1..=UPDATE_ATTEMPTS {
            // Re-read and re-authorize on every attempt, as for groups.
            let channel = self.managed_channel(actor, group_id, channel_id).await?;
            if channel.doc.unreadable {
                return Err(GroupError::Conflict(UNREADABLE));
            }
            let Some(fields) = model::patch_channel(&channel, patch, self.hosts_calls())? else {
                return Ok(self.channel_wire(&channel));
            };
            let next = claims::channel_key(&channel.id, channel.revision.saturating_add(1));
            // The lease runs from the clock at claiming, not from the
            // request's `now`, which earlier attempts may have aged; the
            // one write below follows at once.
            let claimed_at = self.now();
            if !self.store.claim(&next, claimed_at).await? {
                lost_claim(attempt).await;
                continue;
            }
            let guard = self.guard(group_id, vec![News::Channel(channel_id.to_owned())]);
            let written = self.store.update_channel(&channel, &fields, now).await;
            guard.settle(&written, Option::is_none);
            if let Some(updated) = written? {
                self.call_limit_changed(&channel, &updated);
                return Ok(self.channel_wire(&updated));
            }
            self.store.release(&next, claimed_at).await?;
        }
        Err(GroupError::Conflict("the channel kept changing; retry"))
    }

    /// `DELETE /api/groups/{groupId}/channels/{channelId}`: needs `manage`.
    pub(super) async fn delete_channel_in_task(
        &self,
        actor: &Actor,
        group_id: &str,
        channel_id: &str,
    ) -> Result<(), GroupError> {
        self.managed_channel(actor, group_id, channel_id).await?;
        let guard = self.guard(group_id, vec![News::Channel(channel_id.to_owned())]);
        // Two statements (the log's close, then the row): no error of theirs
        // proves both missed, so the change is announced whatever happened.
        let deleted = self.store.delete_channel(group_id, channel_id).await;
        drop(guard);
        Ok(deleted?)
    }

    /// How many channels `group_id` has, counted up to one past
    /// [`MAX_CHANNELS_PER_GROUP`]: enough to tell "at the limit" from
    /// "over it", which is all `create_channel` asks.
    async fn channel_count(&self, group_id: &str) -> Result<usize, GroupError> {
        Ok(self
            .store
            .channel_count(group_id, MAX_CHANNELS_PER_GROUP + 1)
            .await?)
    }

    pub(super) fn channel_changed(&self, group_id: &str, channel_id: &str) {
        self.changed(AccessChange::Channel {
            group_id: group_id.to_owned(),
            channel_id: channel_id.to_owned(),
        });
    }
}

/// A role a membership may hold: anything but `owner` (which would make
/// `Standing::Member("owner")`, holding whatever a map grants `owner`).
pub(super) fn member_role(role: &str) -> Result<(), GroupError> {
    if role == roles::OWNER {
        return Err(GroupError::Invalid(Invalid(
            "`owner` is the group's owner field, not a membership role".to_owned(),
        )));
    }
    Ok(())
}

/// Wait before retrying an edit whose revision claim another edit holds.
pub(super) async fn lost_claim(attempt: usize) {
    let factor = u32::try_from(attempt).unwrap_or(u32::MAX);
    tokio::time::sleep(CLAIM_BACKOFF.saturating_mul(factor)).await;
}

#[cfg(test)]
#[path = "ops_tests.rs"]
mod tests;
