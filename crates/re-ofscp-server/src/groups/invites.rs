//! Group invites (spec §5.6; docs/decisions/0019): creating, listing and
//! revoking them (group `manage`), and redeeming one as an existing
//! account, local or remote (§2.2: identity is the full actor).
//!
//! An invite admits whatever the group's `joinPolicy` and tier: that is
//! what it is for (§5.2), and private groups admit no other way (§11,
//! security requirement 6). Redemption joins through [`Groups::add_member`],
//! so every limit, access change and announcement of a join applies.

use re_ofscp_types::Actor;
use re_ofscp_types::wire::{Invite, InviteCreateResponse, InviteRedeemResponse, Paged};

use super::Groups;
use super::access::{self, Standing, actions, roles};
use super::admission::Admission;
use super::invite_model;
use super::invite_store::StoredInvite;
use super::join_flow::Unjoined;
use super::model::StoredGroup;
use super::ops::{GroupError, NO_GROUP, NOT_MANAGER};
use super::paging::{self, PageQuery, SortKey};
use super::placing::Placed;
use super::validate::Invalid;
use crate::db::DbError;
use crate::query::QueryParams;
use ofscp_core::LocalId;

/// Most invites one group may hold, expired ones awaiting the sweeper
/// included (provider policy). Bounds the list, which is read whole.
pub const MAX_INVITES_PER_GROUP: usize = 50;

/// Expired invites the sweeper deletes per pass.
const EXPIRED_BATCH: usize = 500;

const NO_INVITE: &str = "no such invite";
const EXHAUSTED: &str = "this invite has been used as many times as it allows";
const TOO_MANY_INVITES: &str = "this group has the most invites this provider allows";
const OUTRANKED_ROLE: &str = "you may not invite people to a role with permissions you lack";
const STALE_INVITE: &str =
    "this invite no longer grants anything: its role, or its creator's authority, is gone";
const NOT_A_ROLE: &str = "`owner` cannot be granted by an invite; ownership is transferred";

/// Who a redemption joins as (§5.6, §4.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum By {
    /// Anyone but a guest account: the invite's role.
    Invite,
    /// A guest account bound to the group: `guest`.
    Guest,
}

/// What a redemption did (§5.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redeemed {
    /// The answer: the group, the invite's channel and the caller's role.
    pub response: InviteRedeemResponse,
    /// Whether the caller joined now (`false`: they already belonged).
    pub joined: bool,
}

impl Groups {
    /// The group, if `actor` may manage it, with their standing.
    async fn managing(
        &self,
        actor: &Actor,
        group_id: &str,
    ) -> Result<(StoredGroup, Standing), GroupError> {
        let group = self.live_group(group_id).await?;
        let Placed {
            group, standing, ..
        } = self.place_to_act(actor, group).await?;
        if !access::may(&standing, &group.policy(), actions::MANAGE) {
            return Err(GroupError::Forbidden(NOT_MANAGER));
        }
        Ok((group, standing))
    }

    /// `POST /api/groups/{groupId}/invites`: `manage`, then the body
    /// (`body`, unparsed until then, so an unauthorised caller learns
    /// nothing from it) and its terms. The role must exist and not be
    /// `owner` (`400`), and the subset rule binds it (§5.7: `403` unless
    /// `perms(role) ⊆ perms(caller)`). A `channelId` must name an active
    /// channel of the group (`400`).
    pub async fn create_invite(
        &self,
        actor: &Actor,
        group_id: &str,
        body: &[u8],
    ) -> Result<InviteCreateResponse, GroupError> {
        self.take_edit_token(actor)?;
        let (group, standing) = self.managing(actor, group_id).await?;
        let req = invite_model::parse_create(body)?;
        let now = self.now();
        let terms = invite_model::terms(&req, now)?;
        let policy = group.policy();
        if terms.role == roles::OWNER {
            return Err(Invalid(NOT_A_ROLE.to_owned()).into());
        }
        if !policy.knows_role(&terms.role) {
            return Err(Invalid(format!("the group has no role `{}`", terms.role)).into());
        }
        if !access::may_act_on(&standing, &terms.role, &policy) {
            return Err(GroupError::Forbidden(OUTRANKED_ROLE));
        }
        if let Some(c) = &terms.channel_id
            && self.store.channel(&group.id, c).await?.is_none()
        {
            return Err(Invalid(format!("the group has no channel `{c}`")).into());
        }
        if self.invite_count(&group.id).await? >= MAX_INVITES_PER_GROUP {
            return Err(GroupError::Forbidden(TOO_MANY_INVITES));
        }
        let token = invite_model::new_token()?;
        let hash = invite_model::token_hash(&token)
            .ok_or_else(|| DbError::Query("a fresh invite token did not hash".to_owned()))?;
        let invite = self
            .store
            .create_invite(&group.id, actor, &terms, &hash, now)
            .await?;
        // Counted again once written: of concurrent creates past the
        // limit, each finds the excess and takes itself back. And an
        // invite written after the group's purge began would never be
        // purged.
        if self.invite_count(&group.id).await? > MAX_INVITES_PER_GROUP {
            self.store.delete_invite(&invite.id).await?;
            return Err(GroupError::Forbidden(TOO_MANY_INVITES));
        }
        if self.store.group(&group.id).await?.is_none() {
            self.store.delete_invite(&invite.id).await?;
            return Err(GroupError::NotFound(NO_GROUP));
        }
        Ok(invite.to_created(token)?)
    }

    async fn invite_count(&self, group_id: &str) -> Result<usize, GroupError> {
        Ok(self
            .store
            .invite_count(group_id, MAX_INVITES_PER_GROUP + 1)
            .await?)
    }

    /// `GET /api/groups/{groupId}/invites`: `manage`. The unexpired
    /// invites, without their tokens, paged per §7.2 by `(createdAt, id)`,
    /// newest first by default. Every invite is read: their number is
    /// bounded where they are made.
    pub async fn list_invites(
        &self,
        actor: &Actor,
        group_id: &str,
        query: &QueryParams,
    ) -> Result<Paged<Invite>, GroupError> {
        let (group, _) = self.managing(actor, group_id).await?;
        // The parameters are checked after the `404` (§2.5).
        let query = PageQuery::from_query(query)?;
        let now = self.now();
        let invites = self.store.invites(&group.id).await?;
        let items = invites
            .iter()
            .filter(|i| !i.expired(now))
            .map(|i| {
                let key = SortKey {
                    at: i.created_at,
                    id: i.id.clone(),
                };
                // `uses` is the display counter (decision 0019): reading
                // the slot rows instead would cost up to 50,000 rows.
                Ok((key, i.to_wire(i.counter)?))
            })
            .collect::<Result<Vec<_>, GroupError>>()?;
        Ok(paging::page(
            &format!("invites {}", group.id),
            items,
            &query,
        )?)
    }

    /// `DELETE /api/groups/{groupId}/invites/{inviteId}`: `manage`. `404`
    /// for an invite the group does not have (expired ones included, until
    /// the sweeper deletes them).
    pub async fn revoke_invite(
        &self,
        actor: &Actor,
        group_id: &str,
        invite_id: &str,
    ) -> Result<(), GroupError> {
        self.take_edit_token(actor)?;
        let (group, _) = self.managing(actor, group_id).await?;
        let invite = self
            .store
            .invite(&group.id, invite_id)
            .await?
            .ok_or(GroupError::NotFound(NO_INVITE))?;
        Ok(self.store.delete_invite(&invite.id).await?)
    }

    /// `POST /api/invites/{token}/redeem` (§5.6) as `actor`. The invite is
    /// checked first, whoever the caller is (lost-conn/ofscp#35):
    ///
    /// - An unknown, revoked or expired token, or one whose group is gone,
    ///   is `404`.
    /// - A limited invite with every slot taken is `409`, members and the
    ///   owner included.
    /// - Someone who already belongs (the owner included) is answered with
    ///   their current role. No use is taken and nothing changes.
    /// - An invite whose role no longer exists, or whose creator no longer
    ///   holds `manage` and a superset of the role's permissions, is `403`
    ///   (decision 0019).
    /// - A guest account (§4.8) not bound to the group, or expired, is
    ///   `403`. One bound to it joins as `guest`, whatever the invite's
    ///   role, which then need not still be granted: only the invite's
    ///   creator must still hold `manage` (docs/decisions/0031).
    /// - Otherwise the caller joins with the invite's role, `409` if the
    ///   last slot went to a concurrent redemption.
    pub async fn redeem_invite(&self, actor: &Actor, token: &str) -> Result<Redeemed, GroupError> {
        let (invite, group) = self.usable_invite(token).await?;
        let placed = self.place_to_act(actor, group).await?;
        if let Some(m) = placed.member()? {
            return self.redeemed(&invite, m.role, false).await;
        }
        let group = placed.group;
        let by = if self.joins_as_guest(actor, &group.id).await? {
            self.still_grants_guest(&invite, &group).await?;
            By::Guest
        } else {
            self.still_grants(&invite, &group).await?;
            By::Invite
        };
        let joined = self.use_invite(&invite, actor, by).await?;
        // Re-read the group: an ownership change meanwhile.
        let now = self.live_group(&group.id).await?;
        let member = self
            .member_of(&now, actor)
            .await?
            .ok_or(GroupError::Conflict(
                "the membership changed meanwhile; retry",
            ))?;
        self.redeemed(&invite, member.role, joined).await
    }

    /// The invite `token` names and its group, while a redemption may
    /// still use it: `404` for an unknown, revoked or expired token or one
    /// whose group is gone, then `409` for a limited invite with every slot
    /// taken (§5.6; lost-conn/ofscp#35).
    pub(super) async fn usable_invite(
        &self,
        token: &str,
    ) -> Result<(StoredInvite, StoredGroup), GroupError> {
        let hash = invite_model::token_hash(token).ok_or(GroupError::NotFound(NO_INVITE))?;
        let invite = self
            .store
            .invite_by_token(&hash)
            .await?
            .filter(|i| !i.expired(self.now()))
            .ok_or(GroupError::NotFound(NO_INVITE))?;
        let group = match self.live_group(&invite.group_id).await {
            Err(GroupError::NotFound(_)) => return Err(GroupError::NotFound(NO_INVITE)),
            other => other?,
        };
        if let Some(max) = invite.max_uses
            && self.store.slots_taken(&invite).await?.len() >= max as usize
        {
            return Err(GroupError::Conflict(EXHAUSTED));
        }
        Ok((invite, group))
    }

    /// [`Self::spend_use`] in a task of its own: a request dropped meanwhile
    /// (the client went away) cannot leave a slot taken by a use that
    /// admitted no one, nor a use uncounted. A shutdown waits for it
    /// ([`Groups::flush`]). A failure says whether it is known to have
    /// admitted no one ([`Unjoined::Out`]).
    pub(super) async fn use_invite(
        &self,
        invite: &StoredInvite,
        actor: &Actor,
        by: By,
    ) -> Result<bool, Unjoined> {
        let permit = self.begin_join(Some(actor)).map_err(Unjoined::Out)?;
        let (this, invite, actor) = (self.clone(), invite.clone(), actor.clone());
        let task = self.tasks.spawn(async move {
            let used = this.spend_use(&invite, &actor, by).await;
            drop(permit);
            used
        });
        task.await.unwrap_or_else(|e| {
            Err(Unjoined::Unknown(GroupError::Unknown(DbError::Query(
                format!("redeeming an invite failed: {e}"),
            ))))
        })
    }

    /// Take a use of `invite` (a slot, if it is limited) and join by it:
    /// whether `actor` joined. The use is given back if it is known to have
    /// admitted no one, and counted if it did.
    async fn spend_use(
        &self,
        invite: &StoredInvite,
        actor: &Actor,
        by: By,
    ) -> Result<bool, Unjoined> {
        let slot = match invite.max_uses {
            None => None,
            Some(_) => Some(
                self.store
                    .take_slot(invite, actor, self.now())
                    .await
                    .map_err(|e| Unjoined::Out(e.into()))?
                    .ok_or(Unjoined::Out(GroupError::Conflict(EXHAUSTED)))?,
            ),
        };
        let joined = self.join_by_invite(invite, actor, by).await;
        // Given back only when this use is known to have admitted no one
        // (a join taken back: as far as `removal.rs` can tell). A slot kept
        // in doubt, as one whose giving back fails, only ever admits fewer.
        let joined = match (joined, slot) {
            (outcome @ (Ok(false) | Err(Unjoined::Out(_))), Some(n)) => {
                if let Err(e) = self.store.give_back_slot(&invite.id, n).await {
                    tracing::warn!(invite = %invite.id, error = %e, "giving back an invite slot failed");
                }
                outcome?
            }
            (outcome, _) => outcome?,
        };
        // The display count, for limited invites too (their slots, not
        // this count, enforce `maxUses`).
        if joined {
            match self.store.bump_uses(&invite.id).await {
                Ok(true) => {}
                Ok(false) => {
                    tracing::warn!(invite = %invite.id, "an invite's use count kept moving")
                }
                Err(e) => {
                    tracing::warn!(invite = %invite.id, error = %e, "counting an invite's use failed");
                }
            }
        }
        Ok(joined)
    }

    /// Join `invite`'s group with its role (`guest` for a guest account),
    /// once its slot (if any) is held. `Ok(false)`: the caller already
    /// belonged (a concurrent redemption or join). An invite revoked
    /// meanwhile is `404`: a slot taken after the revocation's deletes must
    /// not admit anyone (and the same is asked again around the join's
    /// write).
    async fn join_by_invite(
        &self,
        invite: &StoredInvite,
        actor: &Actor,
        by: By,
    ) -> Result<bool, Unjoined> {
        self.unrevoked(invite).await.map_err(Unjoined::Out)?;
        let boxed = Box::new(invite.clone());
        let (role, admission) = match by {
            By::Invite => (invite.role.as_str(), Admission::Invite(boxed)),
            By::Guest => (roles::GUEST, Admission::GuestInvite(boxed)),
        };
        // Under the redemption's own permit.
        self.join_permitted(&invite.group_id, actor, role, self.now(), admission, None)
            .await
    }

    /// `404` if `invite` has been revoked, or has expired, since it was
    /// read (§5.6: such a token is unknown).
    pub(super) async fn unrevoked(&self, invite: &StoredInvite) -> Result<(), GroupError> {
        self.store
            .invite(&invite.group_id, &invite.id)
            .await?
            .filter(|i| !i.expired(self.now()))
            .map(|_| ())
            .ok_or(GroupError::NotFound(NO_INVITE))
    }

    /// Whether `invite` still admits to `group`: judged around the join's
    /// write ([`Admission::Invite`]).
    pub(super) async fn still_redeems(
        &self,
        invite: &StoredInvite,
        group: &StoredGroup,
    ) -> Result<(), GroupError> {
        self.unrevoked(invite).await?;
        self.still_grants(invite, group).await
    }

    /// `403` unless `invite` still grants its role: the role exists, and
    /// its creator still holds `manage` and every permission the role
    /// carries (the subset rule, as at creation). Someone demoted or
    /// removed leaves no invite behind that outranks them. Judged again
    /// around the join's write ([`Admission::Invite`]), so a role dropped
    /// meanwhile leaves no member holding it.
    pub(super) async fn still_grants(
        &self,
        invite: &StoredInvite,
        group: &StoredGroup,
    ) -> Result<(), GroupError> {
        let Placed {
            group,
            standing: creator,
            ..
        } = self.place_to_act(&invite.created_by, group.clone()).await?;
        let policy = group.policy();
        let grants = invite.role != roles::OWNER
            && policy.knows_role(&invite.role)
            && access::may(&creator, &policy, actions::MANAGE)
            && access::may_act_on(&creator, &invite.role, &policy);
        if grants {
            Ok(())
        } else {
            Err(GroupError::Forbidden(STALE_INVITE))
        }
    }

    /// The redemption's answer (§5.6): the group, the caller's `role`, and
    /// the invite's channel while it still exists. An invite whose channel
    /// has since been deleted still joins the group, and the answer omits
    /// `channelId` (lost-conn/ofscp#40).
    pub(super) async fn redeemed(
        &self,
        invite: &StoredInvite,
        role: String,
        joined: bool,
    ) -> Result<Redeemed, GroupError> {
        let bad = |_| DbError::Decode(format!("invite {}: bad id", invite.id));
        let channel_id = match &invite.channel_id {
            Some(c) if self.store.channel(&invite.group_id, c).await?.is_some() => {
                Some(LocalId::new(c).map_err(bad)?)
            }
            _ => None,
        };
        Ok(Redeemed {
            response: InviteRedeemResponse {
                group_id: LocalId::new(&invite.group_id).map_err(bad)?,
                channel_id,
                role,
            },
            joined,
        })
    }

    /// Delete invites that expired by `now` (a sweeper step): up to a
    /// batch per pass.
    pub(super) async fn purge_expired_invites(&self, now: i64) -> Result<usize, DbError> {
        let ids = self.store.expired_invites(now, EXPIRED_BATCH).await?;
        for id in &ids {
            self.store.delete_invite(id).await?;
        }
        Ok(ids.len())
    }
}
