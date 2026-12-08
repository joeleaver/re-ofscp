//! The guest rules of groups (§4.8; docs/decisions/0031).
//!
//! A guest account is bound for good to the group it was created to join.
//! Not a member, it may join that group again, always as `guest`, by a
//! redemption, a join or an approved request, while it has not expired; any
//! other group refuses it with `403`, and so does its own group once it has
//! expired or if no binding is recorded (the check fails closed). A guest
//! who is a member gets the usual already-a-member answer instead, which
//! the callers give before asking here. A guest never holds a role other
//! than `guest` (no role change or transfer may give it one) and never
//! creates a group, so it never owns one: the disputed-ownership rules of
//! §5.7 for guest owners cannot arise here (docs/decisions/0026).
//!
//! These rules apply to accounts this provider holds only: a remote actor
//! is treated like any other, whatever its provider calls it (§4.8).

use re_ofscp_types::Actor;
use re_ofscp_types::auth::ED25519;
use re_ofscp_types::wire::InviteRedeemResponse;

use super::Groups;
use super::access::{self, actions, roles};
use super::invite_store::StoredInvite;
use super::invites::By;
use super::join_flow::Unjoined;
use super::model::StoredGroup;
use super::ops::GroupError;
use super::placing::Placed;
use crate::accounts::{GuestBinding, StoreError, User};
use crate::db::DbError;

pub(super) const NOT_BOUND_HERE: &str =
    "a guest account may join only the group it was created for, and only until it expires (§4.8)";
pub(super) const GUESTS_CREATE_NO_GROUPS: &str = "a guest account cannot create groups (§4.8)";
pub(super) const GUESTS_STAY_GUESTS: &str =
    "a guest account's role is always `guest` (§4.8); it cannot be given another";
const NO_GUESTS: &str = "this invite does not grant guest accounts (`grantsGuest` is false); redeem it with an existing account";
const STALE_GUEST_INVITE: &str =
    "this invite no longer admits anyone: its creator no longer manages the group";

/// An invite that may provision a guest account, as
/// [`Groups::guest_invite`] found it.
#[derive(Debug, Clone)]
pub struct GuestInvite(StoredInvite);

impl GuestInvite {
    /// The group the guest will be bound to and join.
    pub fn group_id(&self) -> &str {
        &self.0.group_id
    }
}

/// A guest account to provision: what the request asked for, checked.
#[derive(Debug, Clone)]
pub struct NewGuest {
    /// Its display name.
    pub display_name: String,
    /// Its first device key, base64 Ed25519.
    pub public_key: String,
    /// That key's device name.
    pub device_name: String,
    /// When it expires (unix seconds).
    pub expires_at: i64,
}

/// A guest account provisioned and joined to its group.
#[derive(Debug)]
pub struct ProvisionedGuest {
    /// The guest.
    pub actor: Actor,
    /// Its device key's id.
    pub key_id: String,
    /// Its join, as a redemption answers it.
    pub joined: InviteRedeemResponse,
}

/// A store failure, as groups report one.
fn store_error(e: StoreError) -> GroupError {
    match e {
        StoreError::Db(e) => e.into(),
        StoreError::HandleTaken => GroupError::Unknown(DbError::Query(
            "an account store answered `handle taken`".to_owned(),
        )),
    }
}

impl Groups {
    /// `actor`'s guest binding if it is a guest account this provider
    /// holds; `None` for every other actor, remote ones included.
    pub(super) async fn local_guest(
        &self,
        actor: &Actor,
    ) -> Result<Option<GuestBinding>, GroupError> {
        if !actor.is_local_to(&self.home) {
            return Ok(None);
        }
        let user = self
            .accounts
            .find_user(actor.handle())
            .await
            .map_err(store_error)?;
        Ok(user.and_then(|u| u.guest))
    }

    /// Whether `actor` is a guest account this provider holds.
    pub(super) async fn is_local_guest(&self, actor: &Actor) -> Result<bool, GroupError> {
        Ok(self.local_guest(actor).await?.is_some())
    }

    /// Whether `actor`, not a member, joins `group_id` as a guest: `true`
    /// for a guest account bound to the group and not expired, `403` for
    /// any other guest account, `false` for everyone else (§4.8).
    pub(super) async fn joins_as_guest(
        &self,
        actor: &Actor,
        group_id: &str,
    ) -> Result<bool, GroupError> {
        match self.local_guest(actor).await? {
            None => Ok(false),
            Some(binding) if binding.may_join(group_id, self.now()) => Ok(true),
            Some(_) => Err(GroupError::Forbidden(NOT_BOUND_HERE)),
        }
    }

    /// The role `actor`, not a member, joins `group_id` with, where anyone
    /// else would get `role`: see [`Self::joins_as_guest`].
    pub(super) async fn joining_role<'r>(
        &self,
        actor: &Actor,
        group_id: &str,
        role: &'r str,
    ) -> Result<&'r str, GroupError> {
        Ok(if self.joins_as_guest(actor, group_id).await? {
            roles::GUEST
        } else {
            role
        })
    }

    /// `403` unless `invite`'s creator still holds `manage` in `group`:
    /// what a guest's redemption needs of the invite beyond it being
    /// unrevoked. A guest joins as `guest` whatever the invite's role, so
    /// whether that role is still granted is not asked (§4.8, §5.6).
    pub(super) async fn still_grants_guest(
        &self,
        invite: &StoredInvite,
        group: &StoredGroup,
    ) -> Result<(), GroupError> {
        let Placed {
            group,
            standing: creator,
            ..
        } = self.place_to_act(&invite.created_by, group.clone()).await?;
        if access::may(&creator, &group.policy(), actions::MANAGE) {
            Ok(())
        } else {
            Err(GroupError::Forbidden(STALE_GUEST_INVITE))
        }
    }

    /// Whether `invite` still admits a guest to `group`: judged around the
    /// join's write ([`super::admission::Admission::GuestInvite`]).
    pub(super) async fn still_redeems_as_guest(
        &self,
        invite: &StoredInvite,
        group: &StoredGroup,
    ) -> Result<(), GroupError> {
        self.unrevoked(invite).await?;
        self.still_grants_guest(invite, group).await
    }

    /// `POST /api/invites/{token}/guest`, before the account exists: the
    /// invite, if it may provision a guest (§5.6). `404` and `409` as for a
    /// redemption ([`Self::usable_invite`]), then `403` when it does not
    /// grant guests or its creator no longer manages the group.
    pub async fn guest_invite(&self, token: &str) -> Result<GuestInvite, GroupError> {
        let (invite, group) = self.usable_invite(token).await?;
        if !invite.grants_guest {
            return Err(GroupError::Forbidden(NO_GUESTS));
        }
        self.still_grants_guest(&invite, &group).await?;
        Ok(GuestInvite(invite))
    }

    /// Provision `new` from `invite`: the account, its device key, and its
    /// join as `guest`, taking a use of the invite as a redemption does.
    ///
    /// It runs in a task of its own, so a client gone away midway cannot
    /// leave an account that never joined; a shutdown waits for it
    /// ([`Groups::flush`]). A failure known to have left no membership
    /// deletes the account and its key, so a refusal leaves nothing behind
    /// (§5.6 "Uses"). A failure that may have left one keeps the account:
    /// a membership whose account is gone would count against the group's
    /// cap for good, while a kept guest expires and the sweeper revokes it.
    pub async fn provision_guest(
        &self,
        GuestInvite(invite): &GuestInvite,
        new: NewGuest,
    ) -> Result<ProvisionedGuest, GroupError> {
        let (this, invite) = (self.clone(), invite.clone());
        let task = self
            .tasks
            .spawn(async move { this.provision_in_task(&invite, &new).await });
        task.await.unwrap_or_else(|e| {
            Err(GroupError::Unknown(DbError::Query(format!(
                "provisioning a guest failed: {e}"
            ))))
        })
    }

    async fn provision_in_task(
        &self,
        invite: &StoredInvite,
        new: &NewGuest,
    ) -> Result<ProvisionedGuest, GroupError> {
        let now = self.now();
        let user = self
            .accounts
            .create_guest(&new.display_name, &invite.group_id, new.expires_at, now)
            .await
            .map_err(store_error)?;
        let provisioned = self.key_and_join(invite, &user, new, now).await;
        if let Err(Unjoined::Out(_)) = &provisioned
            && let Err(e) = self.accounts.delete_unjoined_guest(&user).await
        {
            // The account then expires and the sweeper revokes it.
            tracing::warn!(error = %e, handle = %user.handle, "taking back an unjoined guest failed");
        }
        Ok(provisioned?)
    }

    /// The new guest `user`'s device key, then its join.
    async fn key_and_join(
        &self,
        invite: &StoredInvite,
        user: &User,
        new: &NewGuest,
        now: i64,
    ) -> Result<ProvisionedGuest, Unjoined> {
        let out = |e: StoreError| Unjoined::Out(store_error(e));
        let key = self
            .accounts
            .add_device_key(user, &new.public_key, ED25519, &new.device_name, now)
            .await
            .map_err(out)?;
        let actor = Actor::new(&user.handle, self.home.clone())
            .map_err(|e| Unjoined::Out(GroupError::Unknown(DbError::Query(e.to_string()))))?;
        let joined = self.use_invite(invite, &actor, By::Guest).await?;
        // Joined: whatever fails from here, the membership stands.
        let answer = async {
            let group = self.live_group(&invite.group_id).await?;
            let member = self
                .member_of(&group, &actor)
                .await?
                .ok_or(GroupError::Conflict(
                    "the membership changed meanwhile; retry",
                ))?;
            Ok::<_, GroupError>(self.redeemed(invite, member.role, joined).await?.response)
        };
        let joined = answer.await.map_err(Unjoined::Unknown)?;
        Ok(ProvisionedGuest {
            actor,
            key_id: key.key_id,
            joined,
        })
    }

    /// `403` if `actor` is a guest account and `role` is not `guest`: what
    /// a role change or an ownership transfer to it must not give (§4.8).
    pub(super) async fn guest_keeps_guest_role(
        &self,
        actor: &Actor,
        role: &str,
    ) -> Result<(), GroupError> {
        if role != roles::GUEST && self.is_local_guest(actor).await? {
            return Err(GroupError::Forbidden(GUESTS_STAY_GUESTS));
        }
        Ok(())
    }
}
