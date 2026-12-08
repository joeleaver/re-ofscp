//! The fields that hold actors or local handles, per table the re-keying
//! registry covers (docs/decisions/0032, *Writes that land late*).
//!
//! Debug builds hold every write to these fields to its declarations
//! ([`crate::db::declared`]). The tests below keep this list true to
//! `schema.rhype` and to [`super::rekey::registry`]: every covered table
//! has its actor fields here, and every field named here exists. Adding a
//! table to the registry, or an actor field to a covered table, adds it
//! here.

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
    field("ContactPair", "key", Words(&[0, 1])),
    field("ContactPair", "a", Whole),
    field("ContactPair", "b", Whole),
    field("ContactPair", "requester", Whole),
    field("DmPreferences", "owner", Whole),
    // steps_media
    field("Upload", "uploader", Whole),
    field("MediaUsage", "owner", Whole),
];

/// Every actor field of the covered tables.
pub fn all() -> &'static [ActorField] {
    FIELDS
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upgrade::rekey::covered_tables;

    /// The `String` fields of type `table` in `schema.rhype`.
    fn string_fields(schema: &str, table: &str) -> Vec<String> {
        let head = format!("type {table} {{");
        schema
            .lines()
            .skip_while(|l| l.trim_end() != head)
            .skip(1)
            .take_while(|l| !l.starts_with('}'))
            .filter_map(|l| {
                let (name, ty) = l.trim().split_once(':')?;
                ty.trim()
                    .starts_with("String")
                    .then(|| name.trim().to_owned())
            })
            .collect()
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
        for table in covered_tables() {
            assert!(
                all().iter().any(|f| f.table == table),
                "covered table {table} lists no actor field"
            );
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
