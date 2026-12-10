//! Groups and channels as this provider stores them, and how requests turn
//! into stored state (§5.2, §5.5).
//!
//! Scalar fields the server queries or decides on (`tier`, `join_policy`,
//! `owner`, `kind`) are their own columns; the rest of each object (its
//! description or topic, permission map, role catalogue, tags, metadata) is
//! one JSON document column, written and read whole (docs/decisions/0014).

use std::num::NonZeroU32;

use re_ofscp_types::Actor;
use re_ofscp_types::groups::{
    Channel, ChannelCreateRequest, ChannelType, ChannelUpdateRequest, Group, GroupCreateRequest,
    GroupUpdateRequest, JoinPolicy, MetadataObject, PermissionMap, RoleDefinition, Tier,
};
use re_ofscp_types::wire::{CallSummary, Patch};
use serde::{Deserialize, Serialize};

use super::access::{self, ChannelPolicy, GroupPolicy, actions, effective_permissions};
use super::validate::{self, Invalid};
use crate::db::stored_json::StoredList;
use crate::db::unreadable;

/// The tier of a group created without one (§5.5 RECOMMENDED).
pub const DEFAULT_GROUP_TIER: Tier = Tier::Private;
/// The join policy of a group created without one (§5.5 RECOMMENDED).
pub const DEFAULT_JOIN_POLICY: JoinPolicy = JoinPolicy::Invite;
/// The tier of a channel created without one: members only, the
/// conservative choice (docs/decisions/0014).
pub const DEFAULT_CHANNEL_TIER: Tier = Tier::Private;

/// The group fields kept in its JSON document column.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct GroupDoc {
    /// Description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The permission map as the owner or a manager set it; the effective
    /// map (defaults filled in) is derived on every read.
    #[serde(default)]
    pub permissions: PermissionMap,
    /// Role catalogue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roles: Option<Vec<RoleDefinition>>,
    /// Metadata objects.
    #[serde(default)]
    pub metadata: StoredList<MetadataObject>,
    /// Whether what is stored could not be read, and this stands in for it
    /// (docs/decisions/0025).
    #[serde(skip)]
    pub unreadable: bool,
}

impl GroupDoc {
    /// The document stored as `text` in group `id`. For one that cannot be
    /// read, a document that grants `post`, `moderate` and `manage` to the
    /// owner alone, as what it allowed others is not known. A channel's own
    /// entries still apply, as they do in any group.
    pub fn from_stored(id: &str, text: &str) -> Self {
        let doc = serde_json::from_str(text).unwrap_or_else(|_| Self {
            permissions: access::default_permissions()
                .iter()
                .map(|(action, _)| ((*action).to_owned(), Vec::new()))
                .collect(),
            unreadable: true,
            ..Self::default()
        });
        if doc.unreadable {
            unreadable::log("group", id);
        } else if doc.metadata.is_unreadable() {
            unreadable::log("group metadata", id);
        }
        doc
    }
}

/// A group, as stored.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredGroup {
    /// Local id (`grp_…`).
    pub id: String,
    /// The owner.
    pub owner: Actor,
    /// Name.
    pub name: String,
    /// The avatar URL as stored, if any. Only an `https` one is ever
    /// returned ([`Self::avatar`]).
    pub avatar: Option<String>,
    /// Tier.
    pub tier: Tier,
    /// Stored join policy.
    pub join_policy: JoinPolicy,
    /// Optimistic-concurrency revision, bumped by every update.
    pub revision: i64,
    /// The JSON-document fields.
    pub doc: GroupDoc,
    /// RFC 3339 creation time.
    pub created_at: String,
    /// RFC 3339 time of the last change.
    pub updated_at: String,
    /// The owner's group-scoped nickname (§5.7): the owner has no
    /// membership row to hold it.
    pub owner_display_name: Option<String>,
    /// When the owner joined (unix seconds), if they were handed the group:
    /// their membership's `joinedAt`, kept (lost-conn/ofscp#35). `None` for
    /// the creator, who joined at `created_at`.
    pub owner_joined_at: Option<i64>,
    /// RFC 3339 time the owner was handed the group, if they were: their
    /// group-list entry dates from it (§5.7, decision 0018).
    pub owner_since: Option<String>,
    /// The old release's ownership transfer to the owner not yet
    /// settled, if any (`legacy_transfer.rs`).
    pub transfer: Option<PendingTransfer>,
}

/// An ownership transfer the old release committed (the group names its
/// new owner) but did not finish: it is settled (`legacy_transfer.rs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingTransfer {
    /// The former owner.
    pub from: Actor,
    /// The transfer's id (`xfr_…`).
    pub id: String,
}

impl StoredGroup {
    /// What access decisions need.
    pub fn policy(&self) -> GroupPolicy {
        GroupPolicy::new(
            self.tier,
            self.join_policy,
            self.doc.permissions.clone(),
            self.doc.roles.as_deref(),
        )
    }

    /// The avatar this provider returns for the group: the stored one if it
    /// is an `https` URL, else none (§5.5 MUST NOT return a non-`https`
    /// one).
    pub fn avatar(&self) -> Option<&str> {
        self.avatar.as_deref().filter(|a| validate::is_https_url(a))
    }

    /// The canonical `Group` object (§5.2).
    pub fn to_wire(&self) -> Group {
        Group {
            id: self.id.clone(),
            name: self.name.clone(),
            description: self.doc.description.clone(),
            avatar: self.avatar().map(str::to_owned),
            owner: self.owner.to_string(),
            join_policy: self.join_policy,
            tier: self.tier,
            permissions: effective_permissions(self.doc.permissions.clone()),
            roles: self.doc.roles.clone(),
            created_at: self.created_at.clone(),
            updated_at: self.updated_at.clone(),
            metadata: self.doc.metadata.to_vec(),
            membership: None,
        }
    }
}

/// The scalar and document fields of a group about to be written.
#[derive(Debug, Clone, PartialEq)]
pub struct GroupFields {
    /// Name.
    pub name: String,
    /// Avatar URL, if any (`https`; whether it may be set is checked
    /// against the media, `avatar.rs`).
    pub avatar: Option<String>,
    /// Tier.
    pub tier: Tier,
    /// Join policy.
    pub join_policy: JoinPolicy,
    /// Document fields.
    pub doc: GroupDoc,
}

impl GroupFields {
    /// The avatar these fields set that `group` (as read) does not return:
    /// a change, which `avatar.rs` checks (§5.5). `None` when the avatar is
    /// kept, cleared, or set to the very value returned.
    pub fn new_avatar(&self, group: Option<&StoredGroup>) -> Option<&str> {
        let current = group.and_then(StoredGroup::avatar);
        self.avatar.as_deref().filter(|a| Some(*a) != current)
    }

    /// Whether writing these fields over `group` changes its stored
    /// avatar, so the uploads it held are to be rechecked.
    pub fn changes_avatar(&self, group: &StoredGroup) -> bool {
        self.avatar != group.avatar
    }
}

/// An avatar in a request: it must be an `https` URL (§5.5 MUST), in
/// canonical form and at most [`validate::MAX_AVATAR_BYTES`] long.
fn avatar(url: &str) -> Result<(), Invalid> {
    if url.len() > validate::MAX_AVATAR_BYTES {
        return Err(Invalid(format!(
            "avatar is limited to {} bytes",
            validate::MAX_AVATAR_BYTES
        )));
    }
    if validate::is_https_url(url) {
        Ok(())
    } else {
        Err(Invalid(
            "avatar must be an https URL in canonical form".to_owned(),
        ))
    }
}

fn check_group_doc(doc: &GroupDoc) -> Result<(), Invalid> {
    if let Some(d) = &doc.description {
        validate::description(d)?;
    }
    validate::group_permissions(&doc.permissions)?;
    if let Some(r) = &doc.roles {
        validate::roles(r)?;
    }
    validate::metadata(&doc.metadata)
}

/// A new group's fields, defaults applied (§5.5).
pub fn new_group(req: GroupCreateRequest) -> Result<GroupFields, Invalid> {
    validate::name(&req.name)?;
    let doc = GroupDoc {
        description: req.description,
        permissions: req.permissions.unwrap_or_default(),
        roles: req.roles,
        metadata: req.metadata.unwrap_or_default().into(),
        unreadable: false,
    };
    check_group_doc(&doc)?;
    if let Some(url) = &req.avatar {
        avatar(url)?;
    }
    Ok(GroupFields {
        name: req.name,
        avatar: req.avatar,
        tier: req.tier.unwrap_or(DEFAULT_GROUP_TIER),
        join_policy: req.join_policy.unwrap_or(DEFAULT_JOIN_POLICY),
        doc,
    })
}

/// `group` with `patch` applied, or `None` when the patch changes nothing.
/// Omitted fields are unchanged (§5.5).
pub fn patch_group(
    group: &StoredGroup,
    patch: &GroupUpdateRequest,
) -> Result<Option<GroupFields>, Invalid> {
    let mut next = GroupFields {
        name: group.name.clone(),
        // A stored avatar that is not `https` is never returned, and is
        // cleared by the next write (§5.5 SHOULD).
        avatar: group.avatar().map(str::to_owned),
        tier: group.tier,
        join_policy: group.join_policy,
        doc: group.doc.clone(),
    };
    if let Some(name) = &patch.name {
        validate::name(name)?;
        next.name = name.clone();
    }
    if let Some(d) = &patch.description {
        next.doc.description = Some(d.clone());
    }
    match &patch.avatar {
        Patch::Keep => {}
        Patch::Clear => next.avatar = None,
        // The avatar returned, sent back: no change, and no check (§5.5).
        Patch::Set(url) if Some(url.as_str()) == group.avatar() => {}
        Patch::Set(url) => {
            avatar(url)?;
            next.avatar = Some(url.clone());
        }
    }
    if let Some(t) = patch.tier {
        next.tier = t;
    }
    if let Some(p) = patch.join_policy {
        next.join_policy = p;
    }
    if let Some(p) = &patch.permissions {
        next.doc.permissions = p.clone();
    }
    if let Some(r) = &patch.roles {
        next.doc.roles = Some(r.clone());
    }
    if let Some(m) = &patch.metadata {
        next.doc.metadata = m.clone().into();
    }
    check_group_doc(&next.doc)?;
    let unchanged = next.name == group.name
        && next.avatar == group.avatar
        && next.tier == group.tier
        && next.join_policy == group.join_policy
        && next.doc == group.doc;
    Ok((!unchanged).then_some(next))
}

/// The channel fields kept in its JSON document column.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ChannelDoc {
    /// Name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Topic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topic: Option<String>,
    /// Tags.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    /// Per-channel permissions (§5.2.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<PermissionMap>,
    /// Metadata objects.
    #[serde(default)]
    pub metadata: StoredList<MetadataObject>,
    /// Whether what is stored could not be read, and this stands in for it
    /// (docs/decisions/0025).
    #[serde(skip)]
    pub unreadable: bool,
}

impl ChannelDoc {
    /// The document stored as `text` in channel `id`. For one that cannot be
    /// read, a document under which only the owner may read the channel, as
    /// what it allowed others is not known.
    pub fn from_stored(id: &str, text: &str) -> Self {
        let doc = serde_json::from_str(text).unwrap_or_else(|_| Self {
            permissions: Some([(actions::VIEW.to_owned(), Vec::new())].into()),
            unreadable: true,
            ..Self::default()
        });
        if doc.unreadable {
            unreadable::log("channel", id);
        } else if doc.metadata.is_unreadable() {
            unreadable::log("channel metadata", id);
        }
        doc
    }
}

/// A channel, as stored.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredChannel {
    /// Local id (`chn_…`).
    pub id: String,
    /// The parent group's local id.
    pub group_id: String,
    /// Type; immutable.
    pub kind: ChannelType,
    /// Tier.
    pub tier: Tier,
    /// Optimistic-concurrency revision.
    pub revision: i64,
    /// The JSON-document fields.
    pub doc: ChannelDoc,
    /// The most participants its call may hold (`call` channels only,
    /// §9.6); `None` for no limit.
    pub call_limit: Option<NonZeroU32>,
    /// RFC 3339 creation time.
    pub created_at: String,
    /// RFC 3339 time of the last change.
    pub updated_at: String,
}

impl StoredChannel {
    /// What access decisions need.
    pub fn policy(&self) -> ChannelPolicy {
        ChannelPolicy {
            tier: self.tier,
            permissions: self.doc.permissions.clone(),
        }
    }

    /// The canonical `Channel` object (§5.2), its `call` summary inactive.
    /// A provider that hosts calls replaces the summary with its live one
    /// (`Groups::channel_wire`, §9.2).
    pub fn to_wire(&self) -> Channel {
        Channel {
            id: self.id.clone(),
            group_id: self.group_id.clone(),
            name: self.doc.name.clone(),
            kind: self.kind,
            tier: self.tier,
            topic: self.doc.topic.clone(),
            tags: self.doc.tags.clone(),
            permissions: self.doc.permissions.clone(),
            call_limit: self.call_limit,
            call: (self.kind == ChannelType::Call).then(CallSummary::inactive),
            created_at: self.created_at.clone(),
            updated_at: self.updated_at.clone(),
            metadata: self.doc.metadata.to_vec(),
        }
    }
}

/// The scalar and document fields of a channel about to be written.
#[derive(Debug, Clone, PartialEq)]
pub struct ChannelFields {
    /// Tier.
    pub tier: Tier,
    /// Document fields.
    pub doc: ChannelDoc,
    /// The call limit (`call` channels only, §9.6).
    pub call_limit: Option<NonZeroU32>,
}

fn check_channel_doc(doc: &ChannelDoc) -> Result<(), Invalid> {
    if let Some(n) = &doc.name {
        validate::name(n)?;
    }
    if let Some(t) = &doc.topic {
        validate::topic(t)?;
    }
    if let Some(t) = &doc.tags {
        validate::tags(t)?;
    }
    if let Some(p) = &doc.permissions {
        validate::channel_permissions(p)?;
    }
    validate::metadata(&doc.metadata)
}

/// Why a `call` channel cannot be created: this provider does not
/// advertise `capabilities.calls` (§9.1).
pub const NO_CALLS: &str = "this provider hosts no calls, so it cannot create a `call` channel";

/// Why `callLimit` is refused on a `text` channel (§5.5, §9.6).
pub const TEXT_CALL_LIMIT: &str = "`callLimit` is for `call` channels only";

/// Why `callLimit` is refused on a stored `call` channel while no calls are
/// hosted (§9.1, docs/decisions/0028).
pub const NO_CALL_LIMIT: &str =
    "this provider hosts no calls, so a channel's `callLimit` cannot be set";

/// A new channel's type and fields, defaults applied. A `call` channel is
/// refused unless this provider hosts calls (`hosts_calls`, §9.1), and
/// `callLimit` is refused on a `text` channel (§5.5).
pub fn new_channel(
    req: ChannelCreateRequest,
    hosts_calls: bool,
) -> Result<(ChannelType, ChannelFields), Invalid> {
    if req.kind == ChannelType::Call && !hosts_calls {
        return Err(Invalid(NO_CALLS.to_owned()));
    }
    if req.kind != ChannelType::Call && req.call_limit.is_some() {
        return Err(Invalid(TEXT_CALL_LIMIT.to_owned()));
    }
    let doc = ChannelDoc {
        name: req.name,
        topic: req.topic,
        tags: req.tags,
        permissions: req.permissions,
        metadata: req.metadata.unwrap_or_default().into(),
        unreadable: false,
    };
    check_channel_doc(&doc)?;
    Ok((
        req.kind,
        ChannelFields {
            tier: req.tier.unwrap_or(DEFAULT_CHANNEL_TIER),
            doc,
            call_limit: req.call_limit,
        },
    ))
}

/// `channel` with `patch` applied, or `None` when it changes nothing.
/// `type` may be repeated unchanged; a different one is refused (§5.2).
/// `callLimit` is refused on a `text` channel, and on a `call` channel
/// unless this provider hosts calls (`hosts_calls`); `null` clears it
/// (§5.5, §9.6).
pub fn patch_channel(
    channel: &StoredChannel,
    patch: &ChannelUpdateRequest,
    hosts_calls: bool,
) -> Result<Option<ChannelFields>, Invalid> {
    if patch.kind.is_some_and(|k| k != channel.kind) {
        return Err(Invalid("a channel's `type` cannot be changed".to_owned()));
    }
    // Where it is refused, it is refused whatever its value, `null`
    // included (§5.5).
    let limit_refused = match channel.kind {
        ChannelType::Call if hosts_calls => None,
        ChannelType::Call => Some(NO_CALL_LIMIT),
        _ => Some(TEXT_CALL_LIMIT),
    };
    if let Some(why) = limit_refused.filter(|_| !patch.call_limit.is_keep()) {
        return Err(Invalid(why.to_owned()));
    }
    let mut next = ChannelFields {
        tier: channel.tier,
        doc: channel.doc.clone(),
        call_limit: channel.call_limit,
    };
    match patch.call_limit {
        Patch::Keep => {}
        Patch::Clear => next.call_limit = None,
        Patch::Set(n) => next.call_limit = Some(n),
    }
    if let Some(n) = &patch.name {
        next.doc.name = Some(n.clone());
    }
    if let Some(t) = patch.tier {
        next.tier = t;
    }
    if let Some(t) = &patch.topic {
        next.doc.topic = Some(t.clone());
    }
    if let Some(t) = &patch.tags {
        next.doc.tags = Some(t.clone());
    }
    if let Some(p) = &patch.permissions {
        next.doc.permissions = Some(p.clone());
    }
    if let Some(m) = &patch.metadata {
        next.doc.metadata = m.clone().into();
    }
    check_channel_doc(&next.doc)?;
    let unchanged = next.tier == channel.tier
        && next.doc == channel.doc
        && next.call_limit == channel.call_limit;
    Ok((!unchanged).then_some(next))
}

#[cfg(test)]
#[path = "model_tests.rs"]
mod tests;
