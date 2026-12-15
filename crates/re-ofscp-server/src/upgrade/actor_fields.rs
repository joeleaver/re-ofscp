//! The fields that hold actors or local handles, per table the re-keying
//! registry covers (docs/decisions/0032; the guard of decision 0040).
//!
//! Debug builds hold every write to these fields to its declarations
//! ([`crate::db::declared`]). The tests below keep this list true to
//! `schema.rhype` and to [`super::rekey::registry`]: every text field of a
//! covered table is either an actor field here or in [`NOT_ACTORS`], with
//! what it holds instead, and every field named here exists. Adding a
//! table to the registry, or a text field to a covered table, means
//! choosing which.

use crate::db::declared::Holds::{List, Whole, Words};
use crate::db::declared::{ActorField, Holds};

/// An actor field of `table`.
const fn field(table: &'static str, field: &'static str, holds: Holds) -> ActorField {
    ActorField {
        table,
        field,
        holds,
    }
}

/// Every actor field of the covered tables. Keys are the `format!`s of
/// their stores, described in `schema.rhype`.
const FIELDS: &[ActorField] = &[
    // steps_accounts
    field("DeviceKey", "handle", Whole),
    field("PrivacySettings", "handle", Whole),
    field("PrivacySettings", "allow_list", List),
    field("PrivacySettings", "deny_list", List),
    field("Presence", "handle", Whole),
    // steps_groups
    field("Group", "owner", Whole),
    field("Group", "transfer_from", Whole),
    // "{group_id} {actor}"
    field("Membership", "key", Words(&[1])),
    field("Membership", "actor", Whole),
    field("JoinRequest", "key", Words(&[1])),
    field("JoinRequest", "actor", Whole),
    field("GroupInvite", "created_by", Whole),
    field("GroupInviteUse", "actor", Whole),
    // steps_content
    field("Message", "author", Whole),
    // "c {channel_id} {author} {clientMessageId}"
    field("Message", "client_key", Words(&[2])),
    // "{channel_id} {author} {author_n}"
    field("Message", "apos", Words(&[1])),
    // "{channel_id} {author}"
    field("MessageTally", "key", Words(&[1])),
    field("ChannelLog", "pending_author", Whole),
    // "{message_id} {author} {reaction key}": the reaction key is the
    // user's, never an actor.
    field("Reaction", "key", Words(&[1])),
    field("Reaction", "author", Whole),
    field("NotificationFeed", "owner", Whole),
    field("Notification", "owner", Whole),
    field("Notification", "author", Whole),
    // "{owner} {message_id}"
    field("Notification", "source_key", Words(&[0])),
    // "{owner} {scope_type} {scope_id}"
    field("NotificationSetting", "key", Words(&[0])),
    field("NotificationSetting", "owner", Whole),
    // steps_personal: keys "{owner} {…}"
    field("ReadMarker", "key", Words(&[0])),
    field("ReadMarker", "owner", Whole),
    field("Follow", "key", Words(&[0])),
    field("Follow", "slot", Words(&[0])),
    field("Follow", "owner", Whole),
    field("GroupPointer", "key", Words(&[0])),
    field("GroupPointer", "owner", Whole),
    field("PushSubscription", "owner", Whole),
    // steps_relations: keys "{owner} {blocked}", "{lo} {hi}"
    field("Block", "key", Words(&[0, 1])),
    field("Block", "owner", Whole),
    field("Block", "blocked", Whole),
    field("BlockCount", "owner", Whole),
    field("ContactPair", "key", Words(&[0, 1])),
    field("ContactPair", "a", Whole),
    field("ContactPair", "b", Whole),
    field("ContactPair", "requester", Whole),
    field("DmPreferences", "owner", Whole),
    // dms::rekey: `key` is "{owner} {dmId}"
    field("DmPair", "a", Whole),
    field("DmPair", "b", Whole),
    field("DmEntry", "key", Words(&[0])),
    field("DmEntry", "owner", Whole),
    field("DmEntry", "peer", Whole),
    // steps_media
    field("Upload", "uploader", Whole),
    field("MediaUsage", "owner", Whole),
    // "{upload_id} {holder}", and `holder` is "a {handle}" for an
    // avatar's use ("m {message_id}", "r {reaction_id}" and the group
    // avatar's "g {group_id}" name ids).
    field("UploadUse", "key", Words(&[2])),
    field("UploadUse", "holder", Words(&[1])),
];

/// Every actor field of the covered tables.
pub fn all() -> &'static [ActorField] {
    FIELDS
}

/// The other text fields of the covered tables, per table: none holds an
/// actor or a local handle, whole or in part. Ids, keys made of ids,
/// enumerations, the stored JSON documents (`doc`: a message's content, a
/// group's description and roles, an upload's attachment), what a user
/// wrote (a reaction's key, a join request's message, a nickname, presence
/// metadata) and revisions.
#[cfg(test)]
const NOT_ACTORS: &[(&str, &[&str])] = &[
    ("Block", &["rev"]),
    ("BlockCount", &["rev", "seen_rev"]),
    // "{channel_id}" (or a `dmId`), and a create's message ids.
    (
        "ChannelLog",
        &[
            "channel_id",
            "group_id",
            "state",
            "pending_id",
            "pending_parent",
        ],
    ),
    ("ContactPair", &["state", "rev"]),
    (
        "DeviceKey",
        &[
            "key_id",
            "public_key",
            "algorithm",
            "device_name",
            // A random value (docs/decisions/0033).
            "credential_stamp",
        ],
    ),
    // Enumerations ("sharedGroups", "requests", ...).
    ("DmPreferences", &["allow", "others"]),
    // A `dmId` is derived from the pair, re-derived rather than re-keyed;
    // `sent_doc` is a message document (as `Message.doc`), `received_id`
    // a message id, `consent` an enumeration.
    ("DmPair", &["dm_id"]),
    (
        "DmEntry",
        &["dm_id", "received_id", "sent_doc", "consent", "rev"],
    ),
    ("Follow", &["channel"]),
    (
        "Group",
        &[
            "group_id",
            "name",
            "tier",
            "join_policy",
            "status",
            "doc",
            // A URL (§5.5).
            "avatar",
            "owner_display_name",
            "transfer_id",
        ],
    ),
    (
        "GroupInvite",
        &["invite_id", "token_hash", "group_id", "channel_id", "role"],
    ),
    // `slot`: "{invite_id} {n}".
    ("GroupInviteUse", &["slot", "invite_id", "group_id"]),
    ("GroupPointer", &["group", "role"]),
    ("JoinRequest", &["request_id", "group_id", "message"]),
    (
        "Membership",
        &[
            "group_id",
            "role",
            "status",
            "display_name_override",
            "transfer_id",
            "join_id",
        ],
    ),
    // `pos`: "{channel_id}:{seq}"; `reply_pos`: "{parent_id}:{n}" or
    // "m {message_id}"; `foreign_parent`: "{dmId} {provider} {messageId}",
    // a DM reply's parent on another provider (a `dmId` is re-derived with
    // `channel_id`, never re-keyed as an actor).
    (
        "Message",
        &[
            "message_id",
            "channel_id",
            "group_id",
            "pos",
            "kind",
            "parent_id",
            "reply_pos",
            "foreign_parent",
            "doc",
        ],
    ),
    ("MessageTally", &["channel_id"]),
    // `call_id`: a missed call's; its `dmId` is derived from
    // `owner` and `author`, never stored.
    (
        "Notification",
        &[
            "id",
            "kind",
            "message_id",
            "channel_id",
            "group_id",
            "call_id",
        ],
    ),
    ("NotificationSetting", &["scope_type", "scope_id", "mode"]),
    ("Presence", &["availability", "status", "metadata"]),
    (
        "PrivacySettings",
        &[
            "presence_visibility",
            "profile_visibility",
            "membership_visibility",
            "metadata",
        ],
    ),
    // `key`: the endpoint's key, not its owner.
    (
        "PushSubscription",
        &[
            "key", "id", "endpoint", "p256dh", "auth", "vapid", "key_id", "rev",
        ],
    ),
    // `rpos`: "{message_id}:{n}"; `rkey`, `unicode`, `image`: the reaction.
    (
        "Reaction",
        &[
            "rpos",
            "reaction_id",
            "message_id",
            "channel_id",
            "group_id",
            "rkey",
            "unicode",
            "image",
        ],
    ),
    ("ReadMarker", &["scope_id", "message_id"]),
    // `target`: an authority, not an actor.
    ("Upload", &["upload_id", "target", "doc", "state"]),
    // `scope`: a channel id or `dmId`, "" for an avatar.
    ("UploadUse", &["upload_id", "scope"]),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upgrade::rekey::covered_tables;

    /// The fields of type `table` in `schema.rhype` that can hold text
    /// (`String` or `Json`).
    fn string_fields(schema: &str, table: &str) -> Vec<String> {
        let head = format!("type {table} {{");
        schema
            .lines()
            .skip_while(|l| l.trim_end() != head)
            .skip(1)
            .take_while(|l| !l.starts_with('}'))
            .filter(|l| !l.trim_start().starts_with("//"))
            .filter_map(|l| {
                let (name, ty) = l.trim().split_once(':')?;
                let ty = ty.trim();
                (ty.starts_with("String") || ty.starts_with("Json")).then(|| name.trim().to_owned())
            })
            .collect()
    }

    /// The fields [`NOT_ACTORS`] lists for `table`.
    fn not_actors(table: &str) -> &'static [&'static str] {
        NOT_ACTORS
            .iter()
            .find(|(t, _)| *t == table)
            .map_or(&[], |(_, fields)| fields)
    }

    #[test]
    fn every_field_is_a_string_field_of_a_covered_table() {
        let schema = include_str!("../../../../schema.rhype");
        let covered = covered_tables();
        for f in all() {
            assert!(covered.contains(&f.table), "{f:?}: not a covered table");
            assert!(
                string_fields(schema, f.table).iter().any(|n| n == f.field),
                "{f:?}: no such String field in schema.rhype"
            );
        }
    }

    #[test]
    fn every_covered_table_has_its_actor_fields() {
        let schema = include_str!("../../../../schema.rhype");
        for table in covered_tables() {
            assert!(
                all().iter().any(|f| f.table == table),
                "covered table {table} lists no actor field"
            );
            for name in string_fields(schema, table) {
                let actor = all().iter().any(|f| f.table == table && f.field == name);
                let other = not_actors(table).contains(&name.as_str());
                assert!(
                    actor != other,
                    "{table}.{name}: list it as an actor field or in NOT_ACTORS, once"
                );
            }
        }
    }

    #[test]
    fn every_field_not_an_actor_is_a_text_field_of_a_covered_table() {
        let schema = include_str!("../../../../schema.rhype");
        let covered = covered_tables();
        for (table, fields) in NOT_ACTORS {
            assert!(covered.contains(table), "{table}: not a covered table");
            let text = string_fields(schema, table);
            for f in *fields {
                assert!(
                    text.iter().any(|n| n == f),
                    "{table}.{f}: no such text field in schema.rhype"
                );
            }
        }
    }

    #[test]
    fn each_field_is_listed_once() {
        let mut seen: Vec<(&str, &str)> = all().iter().map(|f| (f.table, f.field)).collect();
        seen.sort_unstable();
        let n = seen.len();
        seen.dedup();
        assert_eq!(seen.len(), n);
    }
}
