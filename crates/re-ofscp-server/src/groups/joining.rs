//! Joining a group (§5.7 `POST .../join`, and its §8.2 channel alias) and
//! the join requests of `request`-policy groups (list, approve, deny).
//! Local and remote callers are treated alike: identity is the full actor
//! (§2.2).

use re_ofscp_types::Actor;
use re_ofscp_types::wire::{JoinRequest, Member, Paged};

use super::access::{self, JoinGate, actions, roles};
use super::admission::{Admission, INVITE_ONLY, NO_LONGER_REQUESTS};
use super::join_body::JoinBody;
use super::model::StoredGroup;
use super::ops::{GroupError, NO_GROUP};
use super::paging::{self, PageQuery, SortKey};
use super::placing::Placed;
use super::requests::StoredRequest;
use super::{Groups, MAX_PENDING_REQUESTS_PER_GROUP};
use crate::query::QueryParams;

const NOT_REVIEWER: &str = "you may not review this group's join requests";
const NO_REQUEST: &str = "no such join request";
const TOO_MANY_REQUESTS: &str =
    "this group has the most pending join requests this provider allows";

/// What a join did (§5.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Joined {
    /// `200`: already a member (the owner included).
    Already(Member),
    /// `201`: became a member (an `open` group).
    Member(Member),
    /// `202`: a request is pending (a `request` group), new or earlier.
    Requested(JoinRequest),
}

impl Groups {
    /// `POST /api/groups/{groupId}/join`, with the request's `body`. A body
    /// that is not JSON is `400` before anything the join policy answers.
    /// Its schema and length are checked only by the join that uses it, a
    /// non-member's to a `request` group, before the pending-request check
    /// (so a repeat's too); every other join ignores it
    /// (lost-conn/ofscp#44).
    ///
    /// A guest account that is not a member is refused (`403`) before the
    /// join policy is asked, unless the group is the one it is bound to and
    /// it has not expired; it then joins, or asks to, as `guest` (§4.8).
    pub async fn join(
        &self,
        actor: &Actor,
        group_id: &str,
        body: &[u8],
    ) -> Result<Joined, GroupError> {
        let group = self.live_group(group_id).await?;
        let body = JoinBody::read(body)?;
        let placed = self.place_to_act(actor, group).await?;
        if let Some(m) = placed.member()? {
            return Ok(Joined::Already(m));
        }
        let group = placed.group;
        let role = self.joining_role(actor, &group.id, roles::MEMBER).await?;
        match access::join_gate(&group.policy()) {
            JoinGate::InviteOnly => Err(GroupError::Forbidden(INVITE_ONLY)),
            JoinGate::Open => self.join_open(&group, actor, role).await,
            JoinGate::Request => {
                let message = body.into_message()?;
                self.request_to_join(&group, actor, message.as_deref())
                    .await
            }
        }
    }

    async fn join_open(
        &self,
        group: &StoredGroup,
        actor: &Actor,
        role: &str,
    ) -> Result<Joined, GroupError> {
        let added = self
            .join_member(
                &group.id,
                actor,
                role,
                self.now(),
                Admission::Open,
                Some(actor),
            )
            .await?;
        // Re-read the group: the owner's nickname, or an ownership change.
        let now = self.live_group(&group.id).await?;
        let member = self
            .member_of(&now, actor)
            .await?
            .ok_or(GroupError::Conflict(
                "the membership changed meanwhile; retry",
            ))?;
        Ok(if added {
            Joined::Member(member)
        } else {
            Joined::Already(member)
        })
    }

    /// The caller's pending request, recording one if there is none
    /// (default 3 of docs/decisions/0020: a repeated join answers the
    /// earlier request). A group at its limit of pending requests refuses
    /// more (`403`), counted again after the write as for memberships.
    async fn request_to_join(
        &self,
        group: &StoredGroup,
        actor: &Actor,
        message: Option<&str>,
    ) -> Result<Joined, GroupError> {
        let gid = &group.id;
        if let Some(r) = self.store.pending_request_of(gid, actor).await? {
            return Ok(Joined::Requested(r.to_wire()?));
        }
        let cap = MAX_PENDING_REQUESTS_PER_GROUP;
        if self.store.request_count(gid, cap).await? >= cap {
            return Err(GroupError::Forbidden(TOO_MANY_REQUESTS));
        }
        let created = match self
            .store
            .create_request(gid, actor, message, self.now())
            .await?
        {
            Some(r) => {
                // Of concurrent requests past the limit, each finds the
                // excess and takes itself back.
                if self.store.request_count(gid, cap + 1).await? > cap {
                    self.store.delete_request(&r.id).await?;
                    return Err(GroupError::Forbidden(TOO_MANY_REQUESTS));
                }
                r
            }
            // A concurrent join recorded it first.
            None => {
                self.store
                    .pending_request_of(gid, actor)
                    .await?
                    .ok_or(GroupError::Conflict(
                        "the join request changed meanwhile; retry",
                    ))?
            }
        };
        // A request must not outlive its group: one written after the
        // group's purge began would never be purged.
        let Some(now) = self.store.group(gid).await? else {
            self.store.delete_request(&created.id).await?;
            return Err(GroupError::NotFound(NO_GROUP));
        };
        // Nor its asker's joining by another path (an approval of an
        // earlier request, an invitation) since the check in `join`.
        if let Some(m) = self.place_to_act(actor, now).await?.member()? {
            self.store.delete_request(&created.id).await?;
            return Ok(Joined::Already(m));
        }
        Ok(Joined::Requested(created.to_wire()?))
    }

    /// The group, if `actor` may review its join requests (`manage` or
    /// `moderate`).
    async fn reviewing(&self, actor: &Actor, group_id: &str) -> Result<StoredGroup, GroupError> {
        let group = self.live_group(group_id).await?;
        let Placed {
            group, standing, ..
        } = self.place_to_act(actor, group).await?;
        let policy = group.policy();
        if !access::may(&standing, &policy, actions::MANAGE)
            && !access::may(&standing, &policy, actions::MODERATE)
        {
            return Err(GroupError::Forbidden(NOT_REVIEWER));
        }
        Ok(group)
    }

    /// `GET /api/groups/{groupId}/requests`: the pending requests, paged
    /// per §7.2 by `(requestedAt, id)`, newest first by default. Every
    /// request is read: their number is bounded where they are made.
    pub async fn list_requests(
        &self,
        actor: &Actor,
        group_id: &str,
        query: &QueryParams,
    ) -> Result<Paged<JoinRequest>, GroupError> {
        let group = self.reviewing(actor, group_id).await?;
        // The parameters are checked after the `404` (§2.5).
        let query = PageQuery::from_query(query)?;
        let rows = self.store.requests(&group.id).await?;
        let items = rows
            .iter()
            .map(|r| Ok((request_key(r), r.to_wire()?)))
            .collect::<Result<Vec<_>, GroupError>>()?;
        Ok(paging::page(
            &format!("requests {}", group.id),
            items,
            &query,
        )?)
    }

    /// `POST /api/groups/{groupId}/requests/{requestId}/approve`: the
    /// requester becomes a `member` (default 5 of docs/decisions/0020: no
    /// subset rule, and always that role), or a `guest` if a guest account
    /// (§4.8). A guest account not bound to the group, or expired, is
    /// refused (`403`) and its request kept, unless it is already a member.
    /// Someone already a member is answered as they are. A group that is
    /// joined by invitation only now (it became private, or its policy
    /// `invite`) admits no one this way, even when it became so while this
    /// ran ([`Admission`]): `409`, the request kept (security requirement 6;
    /// §5.7, lost-conn/ofscp#39). Under `open` it still admits.
    pub async fn approve_request(
        &self,
        actor: &Actor,
        group_id: &str,
        request_id: &str,
    ) -> Result<Member, GroupError> {
        let group = self.reviewing(actor, group_id).await?;
        let request = self
            .store
            .request(&group.id, request_id)
            .await?
            .ok_or(GroupError::NotFound(NO_REQUEST))?;
        if access::join_gate(&group.policy()) == JoinGate::InviteOnly {
            return Err(GroupError::Conflict(NO_LONGER_REQUESTS));
        }
        let role = match self
            .joining_role(&request.actor, &group.id, roles::MEMBER)
            .await
        {
            Ok(role) => role,
            // A guest who is already a member gets the usual answer, as
            // anyone already a member does below: nothing is written.
            Err(refused @ GroupError::Forbidden(_)) => {
                let Some(member) = self.member_of(&group, &request.actor).await? else {
                    return Err(refused);
                };
                self.admits(&group, &Admission::Approval).await?;
                self.store.delete_request(&request.id).await?;
                return Ok(member);
            }
            Err(e) => return Err(e),
        };
        let added = self
            .join_member(
                &group.id,
                &request.actor,
                role,
                self.now(),
                Admission::Approval,
                Some(actor),
            )
            .await?;
        let now = self.live_group(&group.id).await?;
        // Nothing was written for someone already a member, so nothing
        // judged the gate since it was read above.
        if !added {
            self.admits(&now, &Admission::Approval).await?;
        }
        self.store.delete_request(&request.id).await?;
        self.member_of(&now, &request.actor)
            .await?
            .ok_or(GroupError::Conflict(
                "the membership changed meanwhile; retry",
            ))
    }

    /// `POST /api/groups/{groupId}/requests/{requestId}/deny`: the request
    /// is dropped; the requester may ask again.
    pub async fn deny_request(
        &self,
        actor: &Actor,
        group_id: &str,
        request_id: &str,
    ) -> Result<(), GroupError> {
        let group = self.reviewing(actor, group_id).await?;
        let request = self
            .store
            .request(&group.id, request_id)
            .await?
            .ok_or(GroupError::NotFound(NO_REQUEST))?;
        Ok(self.store.delete_request(&request.id).await?)
    }
}

fn request_key(r: &StoredRequest) -> SortKey {
    SortKey {
        at: r.requested_at,
        id: r.id.clone(),
    }
}
