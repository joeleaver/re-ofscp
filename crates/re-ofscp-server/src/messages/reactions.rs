//! Reactions on channel messages (§7.1 *Reactions*): adding, removing and
//! listing them. A user holds at most one reaction per `key` per message,
//! and adding it again is idempotent.

use ofscp_core::Actor;
use ofscp_core::wire::{Paged, Reaction, ReactionPut};
use ofscp_core::ws::{ReactionAdded, ReactionRemoved};

use super::Messages;
use super::error::MessageError;
use super::fanout::{Live, Origin};
use super::model::{StoredMessage, StoredReaction};
use super::pager::{self, CursorKind, PageRequest};
use super::store::Counter;
use super::store_reactions::NewReaction;
use super::validate::Invalid;
use crate::db::DbError;
use crate::groups::Caller;
use crate::groups::access;
use crate::query::QueryParams;

/// Longest reaction `key`, in bytes.
pub const MAX_KEY_BYTES: usize = 64;
/// Longest `unicode`, in bytes.
pub const MAX_UNICODE_BYTES: usize = 64;
/// Longest `image` URL, in bytes.
pub const MAX_IMAGE_BYTES: usize = 2048;

const NO_MESSAGE: &str = "no such message";
const MAY_NOT_REACT: &str = "you may not react in this channel";

/// How an add was answered.
#[derive(Debug, Clone, PartialEq)]
pub enum Added {
    /// A new reaction (`201`).
    New(StoredReaction),
    /// The caller already held it (`200`); nothing changed.
    Existing(StoredReaction),
}

/// A reaction `key` (§5.3): a non-empty string of at most
/// [`MAX_KEY_BYTES`] bytes with no control characters. It is a path
/// segment over REST, so it arrives percent-decoded.
pub fn check_key(key: &str) -> Result<(), Invalid> {
    if key.is_empty() || key.len() > MAX_KEY_BYTES || key.chars().any(char::is_control) {
        return Err(Invalid(format!(
            "a reaction key is 1 to {MAX_KEY_BYTES} bytes, with no control characters"
        )));
    }
    Ok(())
}

/// The `key` of an **add** (§7.1): a valid [`check_key`], and not exactly
/// `.` or `..`. No conforming target can carry such a key (§4.4.2,
/// *Targets*), so an add is refused on every transport, even when the
/// actor already holds that reaction. A reaction already stored with one
/// is served unchanged and can still be removed: removes check only
/// [`check_key`].
pub fn check_new_key(key: &str) -> Result<(), Invalid> {
    check_key(key)?;
    if key == "." || key == ".." {
        return Err(Invalid(
            "a reaction key cannot be `.` or `..`: no request target can name it".to_owned(),
        ));
    }
    Ok(())
}

/// The optional fields of an add (`reaction-put-request.json`): `unicode`
/// short, `image` an `https` URL.
pub fn check_put(put: &ReactionPut) -> Result<(), Invalid> {
    if let Some(u) = &put.unicode
        && (u.is_empty() || u.len() > MAX_UNICODE_BYTES || u.chars().any(char::is_control))
    {
        return Err(Invalid(format!(
            "unicode is 1 to {MAX_UNICODE_BYTES} bytes, with no control characters"
        )));
    }
    if let Some(i) = &put.image {
        let https =
            url::Url::parse(i).is_ok_and(|u| u.scheme() == "https" && u.host_str().is_some());
        if !https || i.len() > MAX_IMAGE_BYTES {
            return Err(Invalid(format!(
                "image must be an https URL of at most {MAX_IMAGE_BYTES} bytes"
            )));
        }
    }
    Ok(())
}

impl Messages {
    /// `PUT …/reactions/{key}` and `reaction.add`, in §7.1's order of
    /// checks. `put` is the body as read, or why it is malformed: that is
    /// answered only at the last step, so it tells a caller refused by an
    /// earlier one nothing.
    #[allow(clippy::too_many_arguments)]
    pub async fn add_reaction(
        &self,
        actor: &Actor,
        group_id: &str,
        channel_id: &str,
        message_id: &str,
        key: &str,
        put: Result<&ReactionPut, Invalid>,
        origin: Option<&Origin>,
    ) -> Result<Added, MessageError> {
        let caller = Caller::Actor(actor.clone());
        let (g, channel) = self.readable(&caller, group_id, channel_id).await?;
        if !access::may_react(&g.standing, &g.group.policy(), &channel.policy()) {
            return Err(MessageError::Forbidden(MAY_NOT_REACT));
        }
        let message = self.existing(channel_id, message_id).await?;
        // A tombstone takes no new reactions (decision 0017).
        if message.is_deleted() {
            return Err(MessageError::NotFound(NO_MESSAGE));
        }
        check_new_key(key)?;
        let put = put?;
        check_put(put)?;
        // The existing reaction is looked for under the lock, so that its
        // answer is ordered as a change found then (§7.1, Q104).
        let _turn = self.locks.lock(channel_id).await;
        if let Some(r) = self.store.reaction(&message.id, actor, key).await? {
            return Ok(self.existing_reaction(&message, r, origin));
        }
        let n = self
            .store
            .take_counter(&message.id, Counter::Reactions)
            .await?
            .ok_or(MessageError::NotFound(NO_MESSAGE))?;
        let new = NewReaction {
            message_id: &message.id,
            channel_id,
            group_id,
            n,
            author: actor,
            key,
            unicode: put.unicode.as_deref(),
            image: put.image.as_deref(),
            now: self.now(),
        };
        let reaction = match self.store.insert_reaction(&new).await {
            Ok(r) => r,
            // Added meanwhile by another process.
            Err(DbError::Conflict(e)) => {
                return match self.store.reaction(&message.id, actor, key).await? {
                    Some(r) => Ok(self.existing_reaction(&message, r, origin)),
                    None => Err(DbError::Conflict(e).into()),
                };
            }
            Err(e) => return Err(e.into()),
        };
        let live = Live::ReactionAdded(ReactionAdded {
            group_id: message.group_id.clone(),
            channel_id: message.channel_id.clone(),
            reaction: reaction.to_wire(),
        });
        self.fanout
            .deliver(group_id, channel_id, live, origin)
            .await;
        Ok(Added::New(reaction))
    }

    /// A repeated add (§7.1): nothing changes, and a WebSocket requester
    /// alone gets the existing reaction as `reaction.added`. The caller
    /// holds the channel's lock.
    fn existing_reaction(
        &self,
        message: &StoredMessage,
        r: StoredReaction,
        origin: Option<&Origin>,
    ) -> Added {
        if let Some(origin) = origin {
            let live = Live::ReactionAdded(ReactionAdded {
                group_id: message.group_id.clone(),
                channel_id: message.channel_id.clone(),
                reaction: r.to_wire(),
            });
            self.fanout
                .answer(message.channel_id.as_str(), live, origin);
        }
        Added::Existing(r)
    }

    /// `DELETE …/reactions/{key}` and `reaction.remove`. Removing a
    /// reaction the caller does not hold changes nothing and fans out
    /// nothing; on a WebSocket the requester alone gets its answer, sent
    /// under the channel's lock so it is ordered with the reaction's
    /// events (§7.1, Q104). Whether one was removed.
    pub async fn remove_reaction(
        &self,
        actor: &Actor,
        group_id: &str,
        channel_id: &str,
        message_id: &str,
        key: &str,
        origin: Option<&Origin>,
    ) -> Result<bool, MessageError> {
        let caller = Caller::Actor(actor.clone());
        self.readable(&caller, group_id, channel_id).await?;
        let message = self.existing(channel_id, message_id).await?;
        check_key(key)?;
        let _turn = self.locks.lock(channel_id).await;
        let removed = self.store.remove_reaction(&message.id, actor, key).await?;
        let live = Live::ReactionRemoved(ReactionRemoved {
            group_id: message.group_id.clone(),
            channel_id: message.channel_id.clone(),
            message_id: message.id.clone(),
            key: key.to_owned(),
            author: actor.clone(),
        });
        if !removed {
            if let Some(origin) = origin {
                self.fanout
                    .answer(message.channel_id.as_str(), live, origin);
            }
            return Ok(false);
        }
        self.fanout
            .deliver(group_id, channel_id, live, origin)
            .await;
        Ok(true)
    }

    /// `GET …/messages/{messageId}/reactions`: one page of the message's
    /// reactions, in the order they were added.
    pub async fn reactions(
        &self,
        caller: &Caller,
        group_id: &str,
        channel_id: &str,
        message_id: &str,
        query: &QueryParams,
    ) -> Result<Paged<Reaction>, MessageError> {
        self.readable(caller, group_id, channel_id).await?;
        let message = self.existing(channel_id, message_id).await?;
        // The parameters are checked after any `404` (§2.5).
        let req = PageRequest::from_query(CursorKind::Reactions, query)?;
        let store = &self.store;
        let id = &message.id;
        let walked = pager::walk(
            CursorKind::Reactions,
            req,
            message.reaction_seq,
            |ns| async move { store.reactions_at(id, &ns).await },
        )
        .await?;
        Ok(Paged {
            items: walked.items.into_iter().map(|(_, r)| r.to_wire()).collect(),
            page: walked.page,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_and_put_bodies_are_bounded() {
        assert!(check_key("heart").is_ok());
        assert!(check_key("❤️").is_ok());
        for bad in ["", "a\nb", &"k".repeat(MAX_KEY_BYTES + 1)] {
            assert!(check_key(bad).is_err(), "{bad:?}");
        }
        // An add refuses exactly `.` and `..` (§7.1); a remove does not.
        for dots in [".", ".."] {
            assert!(check_new_key(dots).is_err(), "{dots:?}");
            assert!(check_key(dots).is_ok(), "{dots:?}");
        }
        for fine in ["...", ".a", "a.", ". ", "heart"] {
            assert!(check_new_key(fine).is_ok(), "{fine:?}");
        }
        assert!(check_new_key("").is_err());
        let put = |unicode: Option<&str>, image: Option<&str>| ReactionPut {
            unicode: unicode.map(str::to_owned),
            image: image.map(str::to_owned),
        };
        assert!(check_put(&ReactionPut::default()).is_ok());
        assert!(check_put(&put(Some("❤️"), Some("https://cdn.example/h.png"))).is_ok());
        for bad in [
            put(Some(""), None),
            put(None, Some("http://cdn.example/h.png")),
            put(None, Some("not a url")),
            put(
                None,
                Some(&format!(
                    "https://e.example/{}",
                    "a".repeat(MAX_IMAGE_BYTES)
                )),
            ),
        ] {
            assert!(check_put(&bad).is_err(), "{bad:?}");
        }
    }
}
