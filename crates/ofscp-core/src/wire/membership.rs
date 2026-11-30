//! Invites, members and join requests (spec §5.6, §5.7).

use core::fmt;

use serde::{Deserialize, Deserializer, Serialize};

use super::auth::REDACTED;
use super::common::object_only;
use super::{Role, Timestamp, open_enum, some};
use crate::{Actor, LocalId};

/// A link that lets people join a group (§5.6). Its `token` is a bearer
/// secret: `Debug` never shows it.
///
/// Only the `201` that creates an invite must carry the token
/// ([`InviteCreateResponse`]); a provider may omit it from every other
/// `Invite` it serves, such as its listing, to keep only a digest
/// (lost-conn/ofscp#40).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Invite {
    /// The invite's local id.
    pub id: LocalId,
    /// The group it is for.
    pub group_id: LocalId,
    /// The channel to land in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<LocalId>,
    /// The secret token in the link, when the provider serves it (always
    /// in the create's answer, [`InviteCreateResponse`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// The role it gives.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<Role>,
    /// Whether someone without an account may use it as a guest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grants_guest: Option<bool>,
    /// How many times it may be used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_uses: Option<u32>,
    /// How many times it has been used.
    pub uses: u32,
    /// When it stops working.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    /// Who made it.
    pub created_by: Actor,
    /// When.
    pub created_at: Timestamp,
}

impl fmt::Debug for Invite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Invite")
            .field("id", &self.id)
            .field("group_id", &self.group_id)
            .field("channel_id", &self.channel_id)
            .field("token", &self.token.as_ref().map(|_| REDACTED))
            .field("role", &self.role)
            .field("grants_guest", &self.grants_guest)
            .field("max_uses", &self.max_uses)
            .field("uses", &self.uses)
            .field("expires_at", &self.expires_at)
            .field("created_by", &self.created_by)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// The answer to `POST /api/groups/{groupId}/invites`: the created
/// [`Invite`], which must carry its `token` (§5.6,
/// `invite-create-response.json`, lost-conn/ofscp#40). `Debug` never shows
/// the token.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteCreateResponse {
    /// The invite's local id.
    pub id: LocalId,
    /// The group it is for.
    pub group_id: LocalId,
    /// The channel to land in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<LocalId>,
    /// The secret token in the link.
    pub token: String,
    /// The role it gives.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<Role>,
    /// Whether someone without an account may use it as a guest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grants_guest: Option<bool>,
    /// How many times it may be used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_uses: Option<u32>,
    /// How many times it has been used.
    pub uses: u32,
    /// When it stops working.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    /// Who made it.
    pub created_by: Actor,
    /// When.
    pub created_at: Timestamp,
}

impl fmt::Debug for InviteCreateResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteCreateResponse")
            .field("id", &self.id)
            .field("group_id", &self.group_id)
            .field("channel_id", &self.channel_id)
            .field("token", &REDACTED)
            .field("role", &self.role)
            .field("grants_guest", &self.grants_guest)
            .field("max_uses", &self.max_uses)
            .field("uses", &self.uses)
            .field("expires_at", &self.expires_at)
            .field("created_by", &self.created_by)
            .field("created_at", &self.created_at)
            .finish()
    }
}

impl From<InviteCreateResponse> for Invite {
    fn from(r: InviteCreateResponse) -> Self {
        Self {
            id: r.id,
            group_id: r.group_id,
            channel_id: r.channel_id,
            token: Some(r.token),
            role: r.role,
            grants_guest: r.grants_guest,
            max_uses: r.max_uses,
            uses: r.uses,
            expires_at: r.expires_at,
            created_by: r.created_by,
            created_at: r.created_at,
        }
    }
}

/// The answer to `POST /api/invites/{token}/redeem`, redeeming an invite
/// as an existing account (§5.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteRedeemResponse {
    /// The group joined.
    pub group_id: LocalId,
    /// The invite's channel, if it names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<LocalId>,
    /// The role the invite gave.
    pub role: Role,
}

/// The body of `POST /api/groups/{groupId}/invites` (§5.6,
/// `invite-create-request.json`). Every field is optional, but a present one
/// must hold a value: `null` is refused. Only an object decodes, as for
/// [`JoinCreate`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteCreateRequest {
    /// The channel to land in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<LocalId>,
    /// The role it gives.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<Role>,
    /// Whether someone without an account may use it as a guest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grants_guest: Option<bool>,
    /// How many times it may be used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_uses: Option<u32>,
    /// When it stops working.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
}

impl<'de> Deserialize<'de> for InviteCreateRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// [`InviteCreateRequest`]'s fields, read only from a map.
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Fields {
            #[serde(default, deserialize_with = "some")]
            channel_id: Option<LocalId>,
            #[serde(default, deserialize_with = "some")]
            role: Option<Role>,
            #[serde(default, deserialize_with = "some")]
            grants_guest: Option<bool>,
            #[serde(default, deserialize_with = "some")]
            max_uses: Option<u32>,
            #[serde(default, deserialize_with = "some")]
            expires_at: Option<Timestamp>,
        }

        let Fields {
            channel_id,
            role,
            grants_guest,
            max_uses,
            expires_at,
        } = object_only(deserializer)?;
        Ok(Self {
            channel_id,
            role,
            grants_guest,
            max_uses,
            expires_at,
        })
    }
}

/// A member of a group (§5.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Member {
    /// Who.
    pub user: Actor,
    /// Their role.
    pub role: Role,
    /// Their nickname in this group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name_override: Option<String>,
    /// When they joined.
    pub joined_at: Timestamp,
}

/// The caller's own membership of a group, `Group.membership` (§5.5):
/// sent only to a signed member, and authoritative, unlike a membership
/// pointer's role hint (§5.7, *My groups*). Its absence does not prove the
/// caller is not a member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Membership {
    /// The caller's role.
    pub role: Role,
    /// When the caller joined.
    pub joined_at: Timestamp,
    /// The caller's nickname in this group (§5.7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name_override: Option<String>,
}

/// The body of `POST /api/groups/{groupId}/join` (§5.7,
/// `join-create-request.json`, lost-conn/ofscp#44). The body is optional
/// and so is the field: a request with no body, like `{}`, is
/// [`JoinCreate::default`]. `message`, when present, is a string (`null` is
/// refused); a provider may set its own maximum length for it. Only an
/// object decodes: a derived struct would also read an array, field by field.
///
/// Only a join that records a request uses it: one by a non-member, under
/// the `request` join policy. Any other ignores it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct JoinCreate {
    /// A note to whoever reviews the request, kept as
    /// [`JoinRequest::message`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl<'de> Deserialize<'de> for JoinCreate {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// [`JoinCreate`]'s fields, read only from a map.
        #[derive(Deserialize)]
        struct Fields {
            #[serde(default, deserialize_with = "some")]
            message: Option<String>,
        }

        let Fields { message } = object_only(deserializer)?;
        Ok(Self { message })
    }
}

open_enum! {
    /// Where a join request stands (§5.7).
    pub enum JoinRequestState {
        /// Waiting for a manager.
        Pending = "pending",
        /// Let in.
        Approved = "approved",
        /// Turned down.
        Denied = "denied",
    }
}

/// A request to join a group whose policy is `request` (§5.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinRequest {
    /// The request's local id.
    pub id: LocalId,
    /// The group.
    pub group_id: LocalId,
    /// Who asked.
    pub user: Actor,
    /// Where it stands.
    pub state: JoinRequestState,
    /// What they said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// When they asked.
    pub requested_at: Timestamp,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn an_invites_token_stays_out_of_debug() {
        let invite: Invite = serde_json::from_value(json!({
            "id": "inv_1", "groupId": "grp_1", "token": "kQ8sJ2mZ0rV1xN6bC3dF9wYt",
            "uses": 0, "createdBy": "jane@a.com", "createdAt": "2025-03-01T12:00:00Z"
        }))
        .unwrap();
        let shown = format!("{invite:?}");
        assert!(shown.contains("inv_1") && !shown.contains("kQ8sJ2mZ0rV1xN6bC3dF9wYt"));
    }

    #[test]
    fn a_listed_invite_may_omit_its_token() {
        let body = json!({
            "id": "inv_1", "groupId": "grp_1", "uses": 2,
            "createdBy": "jane@a.com", "createdAt": "2025-03-01T12:00:00Z"
        });
        let invite: Invite = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(invite.token, None);
        assert_eq!(serde_json::to_value(&invite).unwrap(), body);
        assert!(format!("{invite:?}").contains("token: None"));
    }

    #[test]
    fn the_create_answer_requires_its_token_and_hides_it_from_debug() {
        let mut body = json!({
            "id": "inv_1", "groupId": "grp_1", "token": "kQ8sJ2mZ0rV1xN6bC3dF9wYt",
            "uses": 0, "createdBy": "jane@a.com", "createdAt": "2025-03-01T12:00:00Z"
        });
        let created: InviteCreateResponse = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(serde_json::to_value(&created).unwrap(), body);
        assert!(!format!("{created:?}").contains("kQ8sJ2mZ0rV1xN6bC3dF9wYt"));
        let invite = Invite::from(created);
        assert_eq!(invite.token.as_deref(), Some("kQ8sJ2mZ0rV1xN6bC3dF9wYt"));
        body.as_object_mut().unwrap().remove("token");
        assert!(serde_json::from_value::<InviteCreateResponse>(body).is_err());
    }

    #[test]
    fn the_redeem_answer_round_trips() {
        let body = json!({"groupId": "grp_1", "channelId": "chn_general", "role": "member"});
        let r: InviteRedeemResponse = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(r.role, "member");
        assert_eq!(serde_json::to_value(&r).unwrap(), body);
    }
}
