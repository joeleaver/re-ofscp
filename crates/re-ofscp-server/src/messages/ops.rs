//! The channel-facing message operations (§7.1, §7.2): each checks what
//! only a channel has, in the order §7.1 gives: visibility (`404`, §11.3),
//! then permissions (`403`: `post:<type>`, reply restrictions, `moderate`),
//! then the body (`400`), and hands the authorized rest to the channel's
//! [`ScopedLog`] (`scoped.rs`), which every log shares.

use ofscp_core::Actor;
use ofscp_core::wire::{MessageCreate, MessagesPage, ReferenceKind};
use serde_json::Value;

use super::Messages;
use super::error::MessageError;
use super::fanout::Origin;
use super::model::StoredMessage;
use super::scope::Scope;
use super::scoped::{Draft, Parent, ScopedLog};
use super::scoped_write::{Created, Deleted, bad};
use super::validate::{self, Invalid};
use crate::groups::Caller;
use crate::groups::access::{self, ReplyRule, actions};
use crate::groups::model::StoredChannel;
use crate::groups::ops::ReadableGroup;
use crate::query::QueryParams;

const NO_CHANNEL: &str = "no such channel";
const MAY_NOT_POST: &str = "you may not post messages of this type in this channel";
const REPLIES_ONLY: &str = "you may only reply in this channel";
const REPLY_TYPE: &str = "you may not reply to messages of this type in this channel";

/// The scope of channel `channel_id` of `group_id`, once the caller has
/// found it readable: a stored channel's ids are always local ids, so
/// anything else names no channel (`404`).
pub(super) fn channel_scope(group_id: &str, channel_id: &str) -> Result<Scope, MessageError> {
    Scope::channel(group_id, channel_id).ok_or(MessageError::NotFound(NO_CHANNEL))
}

impl Messages {
    /// The channel, if `caller` can read it (`404` otherwise, §11.3).
    pub(super) async fn readable(
        &self,
        caller: &Caller,
        group_id: &str,
        channel_id: &str,
    ) -> Result<(ReadableGroup, StoredChannel), MessageError> {
        Ok(self
            .groups
            .read_channel(caller, group_id, channel_id)
            .await?)
    }

    /// `POST …/messages` and `message.create` (§7.1): `body` is the
    /// `MessageCreate` as received.
    pub async fn create(
        &self,
        actor: &Actor,
        group_id: &str,
        channel_id: &str,
        body: Value,
        origin: Option<&Origin>,
    ) -> Result<Created, MessageError> {
        // 1. What the next steps need from the body.
        let head = validate::head(&body)?;
        // 2. Visibility.
        let caller = Caller::Actor(actor.clone());
        let (g, channel) = self.readable(&caller, group_id, channel_id).await?;
        let scope = channel_scope(group_id, channel_id)?;
        let log = self.in_scope(&scope);
        let (policy, cpolicy) = (g.group.policy(), channel.policy());
        // 3. Permissions that depend only on the actor and the request.
        if !access::may_post(&g.standing, &policy, &cpolicy, head.kind.as_str()) {
            return Err(MessageError::Forbidden(MAY_NOT_POST));
        }
        let rule = access::reply_rule(&g.standing, &policy, &cpolicy);
        if matches!(rule, ReplyRule::RepliesOnly { .. }) && !head.has_reference {
            return Err(MessageError::Forbidden(REPLIES_ONLY));
        }
        // 4. Duplicate lookup.
        if let Some(cmid) = &head.client_message_id
            && let Some(m) = log.duplicate(actor, cmid).await?
        {
            return Ok(Created::Existing(m));
        }
        // 5. Everything else.
        let req: MessageCreate = serde_json::from_value(body).map_err(bad)?;
        let parent = self.parent(&log, &req, &rule).await?;
        let attachments = validate::attachments(
            self.uploads.as_ref(),
            actor,
            actor.is_local_to(&self.home),
            req.attachments.as_deref().unwrap_or_default(),
        )
        .await?;
        let doc = validate::new_doc(&head.kind, &req, attachments)?;
        let parent_author = parent.as_ref().and_then(|p| p.author().cloned());
        let draft = Draft {
            actor,
            kind: &head.kind,
            client_message_id: head.client_message_id.as_deref(),
            parent,
            doc: &doc,
        };
        let created = log.create(&draft, origin).await?;
        if let Created::New(message) = &created {
            self.notify_created(message.clone(), parent_author).await;
        }
        Ok(created)
    }

    /// Hand a new message to the notification feed (`notify.rs`): in a
    /// task of its own, so a dropped request cannot cut it short, awaited
    /// so the entries the notifier promises up front (mentions and replies)
    /// exist when the create answers.
    async fn notify_created(&self, message: StoredMessage, parent_author: Option<Actor>) {
        let work = self.notify.clone().message_created(message, parent_author);
        if let Err(e) = tokio::spawn(work).await {
            tracing::error!(error = %e, "making notification entries failed");
        }
    }

    /// The parent a create's `reference` names, checked (§7.1, §7.2): a
    /// message of this channel (a tombstone too), of a type `replyOnlyTo`
    /// lists when the author is reply-restricted.
    async fn parent(
        &self,
        log: &ScopedLog<'_>,
        req: &MessageCreate,
        rule: &ReplyRule,
    ) -> Result<Option<Parent>, MessageError> {
        let Some(reference) = &req.reference else {
            return Ok(None);
        };
        if reference.kind != ReferenceKind::Reply {
            return Err(Invalid("reference.type must be \"reply\"".to_owned()).into());
        }
        // A channel reply's parent is in the same channel, so a present
        // provider must be this one (§7.2; lost-conn/ofscp#34). The
        // authority arrives canonical: `Authority` refuses any other form.
        if reference.provider.as_ref().is_some_and(|p| *p != self.home) {
            return Err(
                Invalid("reference.provider must be the channel's provider".to_owned()).into(),
            );
        }
        let parent = match log.message(reference.id.as_str()).await {
            Ok(p) => p,
            Err(MessageError::NotFound(_)) => {
                return Err(
                    Invalid("reference.id is not a message in this channel".to_owned()).into(),
                );
            }
            Err(e) => return Err(e),
        };
        if let ReplyRule::RepliesOnly { to: Some(types) } = rule
            && !types.iter().any(|t| t == parent.kind.as_str())
        {
            return Err(MessageError::Forbidden(REPLY_TYPE));
        }
        Ok(Some(Parent::InLog(Box::new(parent))))
    }

    /// `PATCH …/messages/{messageId}` and `message.update` (§7.1): `body`
    /// is the `MessageUpdate` as received. See [`ScopedLog::edit`].
    pub async fn edit(
        &self,
        actor: &Actor,
        group_id: &str,
        channel_id: &str,
        message_id: &str,
        body: Value,
        origin: Option<&Origin>,
    ) -> Result<StoredMessage, MessageError> {
        // §7.1 *Edits and deletes of a tombstone*, step 1.
        if !body.is_object() {
            return Err(Invalid("the body must be a JSON object".to_owned()).into());
        }
        let caller = Caller::Actor(actor.clone());
        self.readable(&caller, group_id, channel_id).await?;
        let scope = channel_scope(group_id, channel_id)?;
        self.in_scope(&scope)
            .edit(actor, message_id, body, origin)
            .await
    }

    /// `DELETE …/messages/{messageId}` and `message.delete` (§7.1): the
    /// author or a holder of the group's `moderate` may delete. Deleting a
    /// tombstone again changes nothing and fans out nothing.
    pub async fn delete(
        &self,
        actor: &Actor,
        group_id: &str,
        channel_id: &str,
        message_id: &str,
        origin: Option<&Origin>,
    ) -> Result<Deleted, MessageError> {
        let caller = Caller::Actor(actor.clone());
        let (g, _) = self.readable(&caller, group_id, channel_id).await?;
        let scope = channel_scope(group_id, channel_id)?;
        let moderator = access::may(&g.standing, &g.group.policy(), actions::MODERATE);
        self.in_scope(&scope)
            .delete(actor, message_id, moderator, origin)
            .await
    }

    /// `GET …/messages/{messageId}`: the message, a tombstone too.
    pub async fn get(
        &self,
        caller: &Caller,
        group_id: &str,
        channel_id: &str,
        message_id: &str,
    ) -> Result<StoredMessage, MessageError> {
        self.readable(caller, group_id, channel_id).await?;
        let scope = channel_scope(group_id, channel_id)?;
        self.in_scope(&scope).message(message_id).await
    }

    /// `GET …/messages` (§7.2): one page of the channel's messages,
    /// tombstones included, in timeline order.
    pub async fn history(
        &self,
        caller: &Caller,
        group_id: &str,
        channel_id: &str,
        query: &QueryParams,
    ) -> Result<MessagesPage, MessageError> {
        self.readable(caller, group_id, channel_id).await?;
        // The parameters are checked after any `404` (§2.5).
        let scope = channel_scope(group_id, channel_id)?;
        self.in_scope(&scope).history(query).await
    }

    /// `GET …/messages/{messageId}/replies` (§7.2): one page of the
    /// message's replies, in the order they were written.
    pub async fn replies(
        &self,
        caller: &Caller,
        group_id: &str,
        channel_id: &str,
        message_id: &str,
        query: &QueryParams,
    ) -> Result<MessagesPage, MessageError> {
        self.readable(caller, group_id, channel_id).await?;
        let scope = channel_scope(group_id, channel_id)?;
        self.in_scope(&scope).replies(message_id, query).await
    }
}
