//! Re-keying what the guest wrote, uploaded and was told (§4.8.1): the
//! messages of every log (channel or direct conversation), reactions,
//! uploads and notifications.

use futures_util::future::BoxFuture;

use super::rekey::{Keyed, Rekey, RekeyStep, move_keyed, owner_prefix};
use crate::db::{DbError, Ql};
use crate::media::rows::MediaRows;

/// `Message`, `MessageTally` and a `ChannelLog`'s pending create: every
/// message the guest wrote becomes the target's, renumbered among the
/// target's own, its `clientMessageId` cleared where the target used the
/// same one in that log (`messages/rekey.rs`). Messages are never dropped.
/// Logs are found by their key (`channel_id`), which is a channel id or a
/// `dmId` (`messages::Scope`), so a direct conversation's messages move as
/// a channel's do; the conversation keeps its `dmId` here.
pub struct Messages;

impl RekeyStep for Messages {
    fn tables(&self) -> &'static [&'static str] {
        &["Message", "MessageTally", "ChannelLog"]
    }

    fn run<'a>(&'a self, r: &'a Rekey<'a>) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            let messages = &r.state.messages;
            for channel in messages.channels_of_author(&r.guest).await? {
                messages.move_author(&channel, &r.guest, &r.target).await?;
            }
            Ok(())
        })
    }
}

/// A reaction key `"{messageId} {author} {reactionKey}"` re-keyed from
/// `from` to `to`.
fn reaction_key(key: &str, from: &str, to: &str) -> Option<String> {
    let (message_id, rest) = key.split_once(' ')?;
    let reaction = rest.strip_prefix(from)?.strip_prefix(' ')?;
    Some(format!("{message_id} {to} {reaction}"))
}

const REACTIONS: Keyed = Keyed {
    list: "Reaction.filter(.author == ",
    by_key: "Reaction.filter(.key == ",
    set_actor: "author: ",
    and_actor: " && .author == ",
    rekey: reaction_key,
};

/// `Reaction`: the target's same reaction to the same message wins.
pub struct Reactions;

impl RekeyStep for Reactions {
    fn tables(&self) -> &'static [&'static str] {
        &["Reaction"]
    }

    fn run<'a>(&'a self, r: &'a Rekey<'a>) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            move_keyed(r.db(), &REACTIONS, &r.from(), &r.to())
                .await
                .map(drop)
        })
    }
}

/// `Upload` and `MediaUsage`: the guest's uploads become the target's, and
/// so do the bytes they charge, even past the target's quota (it then
/// uploads nothing more until under it; docs/decisions/0032, *Caps*).
pub struct Media;

impl RekeyStep for Media {
    fn tables(&self) -> &'static [&'static str] {
        &["Upload", "MediaUsage"]
    }

    fn run<'a>(&'a self, r: &'a Rekey<'a>) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            let rows = MediaRows::new(r.state.db.clone());
            let (from, to) = (r.from(), r.to());
            rows.move_uploads(&from, &to).await?;
            rows.move_usage(&from, &to).await
        })
    }
}

const SETTINGS: Keyed = Keyed {
    list: "NotificationSetting.filter(.owner == ",
    by_key: "NotificationSetting.filter(.key == ",
    set_actor: "owner: ",
    and_actor: " && .owner == ",
    rekey: owner_prefix,
};

/// `NotificationFeed`, `Notification` and `NotificationSetting`: the
/// guest's feed joins the end of the target's (an entry for a message the
/// target was already told of is dropped), entries about the guest's
/// messages name the target as their author, and the guest's per-scope
/// settings move where the target has none for that scope.
pub struct Notifications;

impl RekeyStep for Notifications {
    fn tables(&self) -> &'static [&'static str] {
        &["NotificationFeed", "Notification", "NotificationSetting"]
    }

    fn run<'a>(&'a self, r: &'a Rekey<'a>) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            let (from, to) = (r.from(), r.to());
            r.state.notifications.move_feed(&r.guest, &r.target).await?;
            let q = Ql::new("Notification.filter(.author == ")
                .str(&from)
                .raw(").update({ author: ")
                .str(&to)
                .raw(" })");
            r.db().execute(&q).await?;
            move_keyed(r.db(), &SETTINGS, &from, &to).await.map(drop)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::reaction_key;

    #[test]
    fn a_reaction_key_is_rekeyed_in_its_author_part() {
        let (g, t) = ("guest_1@p.example", "ada@p.example");
        assert_eq!(
            reaction_key("msg_1 guest_1@p.example :party parrot:", g, t).as_deref(),
            Some("msg_1 ada@p.example :party parrot:")
        );
        assert_eq!(reaction_key("msg_1 guest_10@p.example x", g, t), None);
        assert_eq!(reaction_key("msg_1", g, t), None);
    }
}
