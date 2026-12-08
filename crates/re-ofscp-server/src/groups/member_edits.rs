//! The member-changing endpoints of §5.7: leave, kick, role change and
//! nickname. Each is one member edit (`removal.rs`): it reads the group,
//! authorizes against the caller's standing *then*, applies the subset rule
//! ([`access::may_act_on`]) where §5.7 asks for it, judging the target's
//! row at every read, and writes only the row as judged. Authorization
//! comes before body validation (decision 0014).

use re_ofscp_types::Actor;

use super::Groups;
use super::access::{self, Standing, actions, roles};
use super::detached::News;
use super::guests::GUESTS_STAY_GUESTS;
use super::member_ops::{NO_MEMBER, Updated, owner_member, row_member};
use super::model::StoredGroup;
use super::ops::{GroupError, NOT_MANAGER};
use super::removal::{Edit, Edited, Mode, Rounds, Seen, Verdict};
use super::row_write::Change;
use super::validate::Invalid;
use crate::person_name;

/// Longest nickname, in characters, after trimming (§5.7).
pub const MAX_DISPLAY_NAME: usize = 64;

const NOT_A_MEMBER: &str = "you are not a member of this group";
const NOT_MODERATOR: &str = "you may not remove members of this group";
const OUTRANKED: &str = "that member holds a permission you do not";
const OUTRANKED_ROLE: &str = "that role holds a permission you do not";
const OWNER_STAYS: &str = "the owner cannot be removed";
const OWNER_LEAVES: &str = "the owner must transfer ownership before leaving";
const OWNER_DEMOTED: &str = "the owner's role changes only by transferring ownership";
const NO_NICKNAMES: &str = "you may not set other members' nicknames";

/// A nickname as stored (§5.7): trimmed of Unicode `White_Space`, and
/// `None` when nothing is left. Longer than [`MAX_DISPLAY_NAME`]
/// characters, or holding a C0, DEL or C1 control character after
/// trimming (§5.1.1), is `400`. Whoever sets it, a remote member included:
/// this provider stores it.
pub fn display_name(raw: Option<&str>) -> Result<Option<String>, Invalid> {
    let Some(trimmed) = raw.map(person_name::trim).filter(|t| !t.is_empty()) else {
        return Ok(None);
    };
    if trimmed.chars().count() > MAX_DISPLAY_NAME {
        return Err(Invalid(format!(
            "`displayNameOverride` is longer than {MAX_DISPLAY_NAME} characters"
        )));
    }
    if person_name::has_control_char(trimmed) {
        return Err(Invalid(
            "`displayNameOverride` must not contain control characters".to_owned(),
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

impl Groups {
    /// The group and where `actor` stands in it now.
    async fn acting(
        &self,
        actor: &Actor,
        group_id: &str,
    ) -> Result<(StoredGroup, Standing), GroupError> {
        let group = self.live_group(group_id).await?;
        let placed = self.place_to_act(actor, group).await?;
        Ok((placed.group, placed.standing))
    }

    /// `POST /api/groups/{groupId}/leave`: end the caller's own
    /// membership (`removal.rs`). The owner must transfer first (`409`); a
    /// caller who is not a member gets `404` (default 4 of
    /// docs/decisions/0020).
    pub(super) async fn leave_in_task(
        &self,
        actor: &Actor,
        group_id: &str,
    ) -> Result<(), GroupError> {
        let edit = Edit {
            group_id,
            target: actor,
            caller: None,
            mode: Mode::Member,
        };
        self.edit_member(edit, &mut Rounds::new(), |_, _, seen| match seen {
            Seen::Owner => Err(GroupError::Conflict(OWNER_LEAVES)),
            Seen::Row(_) => Ok(Verdict::Write(Change::Leave)),
            Seen::Absent => Ok(Verdict::Keep),
        })
        .await
        .map(drop)
    }

    /// `DELETE /api/groups/{groupId}/members/{userRef}`: needs `moderate`
    /// and the subset rule against the target's role, judged at every read
    /// of the row; the write ends only the row as judged (`removal.rs`).
    /// The owner is never removed.
    pub(super) async fn kick_in_task(
        &self,
        actor: &Actor,
        group_id: &str,
        target: &Actor,
    ) -> Result<(), GroupError> {
        let edit = Edit {
            group_id,
            target,
            caller: Some(actor),
            mode: Mode::Member,
        };
        self.edit_member(edit, &mut Rounds::new(), |group, standing, seen| {
            let policy = group.policy();
            if !access::may(standing, &policy, actions::MODERATE) {
                return Err(GroupError::Forbidden(NOT_MODERATOR));
            }
            match seen {
                Seen::Owner => Err(GroupError::Forbidden(OWNER_STAYS)),
                Seen::Row(m) if !access::may_act_on(standing, &m.role, &policy) => {
                    Err(GroupError::Forbidden(OUTRANKED))
                }
                Seen::Row(_) => Ok(Verdict::Write(Change::Leave)),
                Seen::Absent => Ok(Verdict::Keep),
            }
        })
        .await
        .map(drop)
    }

    /// `PATCH /api/groups/{groupId}/members/{userRef}`: needs `manage`, and
    /// the subset rule against both the current and the requested role.
    /// `role` is the request body's, or why it is malformed: it is looked
    /// at only once the caller holds `manage` (authorization before body
    /// validation, decision 0014). Then, in §5.7's order
    /// (lost-conn/ofscp#51): the owner rules and the subset rule against
    /// the current role, the role exists in the group (`400`), and the
    /// subset rule against it, judged at every read of the row. `owner` is
    /// an owner-only ownership transfer (`transfer.rs`). Answers each
    /// member whose role changed: the target, and for a transfer also the
    /// former owner.
    pub(super) async fn change_role_in_task(
        &self,
        actor: &Actor,
        group_id: &str,
        target: &Actor,
        role: Result<&str, Invalid>,
    ) -> Result<Vec<Updated>, GroupError> {
        let (group, standing) = self.acting(actor, group_id).await?;
        if !access::may(&standing, &group.policy(), actions::MANAGE) {
            return Err(GroupError::Forbidden(NOT_MANAGER));
        }
        let role = role?;
        // §5.7 *Order of checks*, step 1 (lost-conn/ofscp#51): the owner
        // rules, then the target's current role.
        if role == roles::OWNER {
            return self
                .transfer_ownership(actor, &standing, &group, target)
                .await;
        }
        // Read before the edit, answered at step 2: a guest account stays
        // a guest for good, so the answer cannot go stale meanwhile.
        let target_is_guest = self.is_local_guest(target).await?;
        let edit = Edit {
            group_id,
            target,
            caller: Some(actor),
            mode: Mode::Member,
        };
        let edited = self
            .edit_member(edit, &mut Rounds::new(), |group, standing, seen| {
                let policy = group.policy();
                if !access::may(standing, &policy, actions::MANAGE) {
                    return Err(GroupError::Forbidden(NOT_MANAGER));
                }
                let member = match seen {
                    // Only the owner may act on the owner, and even the
                    // owner changes their own role only by handing
                    // ownership on.
                    Seen::Owner => {
                        return Err(GroupError::Forbidden(if *standing == Standing::Owner {
                            OWNER_DEMOTED
                        } else {
                            OUTRANKED
                        }));
                    }
                    Seen::Row(m) => m,
                    Seen::Absent => return Ok(Verdict::Keep),
                };
                if !access::may_act_on(standing, &member.role, &policy) {
                    return Err(GroupError::Forbidden(OUTRANKED));
                }
                // Step 2: a guest account's role is always `guest`
                // (§4.8). No guest owns a group here (`guests.rs`), so
                // the guest-owner refusals cannot arise.
                if target_is_guest && role != roles::GUEST {
                    return Err(GroupError::Forbidden(GUESTS_STAY_GUESTS));
                }
                // Step 3: the role exists. Step 4: the subset rule
                // against it.
                if !policy.knows_role(role) {
                    return Err(GroupError::Invalid(Invalid(format!(
                        "the group has no role `{role}`"
                    ))));
                }
                if !access::may_act_on(standing, role, &policy) {
                    return Err(GroupError::Forbidden(OUTRANKED_ROLE));
                }
                Ok(if member.role == role {
                    Verdict::Keep
                } else {
                    Verdict::Write(Change::Role(role))
                })
            })
            .await?;
        Ok(vec![row_update(edited)?])
    }

    /// `PATCH /api/groups/{groupId}/members/{userRef}/display-name`: any
    /// member sets their own; another's needs `members.set-nickname` and
    /// the subset rule against their role. `raw` is the request's value
    /// (`None` for `null`), or why the body is malformed, which is answered
    /// only once the caller is authorized; it is trimmed, and empty clears.
    /// A member's is their row's (`removal.rs`); the owner's is the
    /// group's (**N**: a compare-and-set of the group that moves its
    /// revision, so a transfer that read the group before misses its
    /// commit and starts over with the new nickname).
    pub(super) async fn set_display_name_in_task(
        &self,
        actor: &Actor,
        group_id: &str,
        target: &Actor,
        raw: Result<Option<&str>, Invalid>,
    ) -> Result<Updated, GroupError> {
        let name = raw.and_then(display_name);
        let own = actor == target;
        let edit = Edit {
            group_id,
            target,
            caller: Some(actor),
            mode: Mode::Member,
        };
        let mut rounds = Rounds::new();
        loop {
            let edited = self
                .edit_member(edit, &mut rounds, |group, standing, seen| {
                    let policy = group.policy();
                    if !standing.is_member() {
                        return Err(GroupError::Forbidden(NOT_A_MEMBER));
                    }
                    if !own && !access::may(standing, &policy, actions::SET_NICKNAME) {
                        return Err(GroupError::Forbidden(NO_NICKNAMES));
                    }
                    let rank = match seen {
                        Seen::Owner => roles::OWNER,
                        Seen::Row(m) => m.role.as_str(),
                        Seen::Absent => return Ok(Verdict::Keep),
                    };
                    if !own && !access::may_act_on(standing, rank, &policy) {
                        return Err(GroupError::Forbidden(OUTRANKED));
                    }
                    let name = name.as_ref().map_err(Clone::clone)?;
                    Ok(match seen {
                        Seen::Owner => Verdict::Owner,
                        Seen::Row(m) if m.display_name == *name => Verdict::Keep,
                        Seen::Row(_) => Verdict::Write(Change::Nickname(name.as_deref())),
                        Seen::Absent => Verdict::Keep,
                    })
                })
                .await?;
            let Edited::Owner(group) = edited else {
                return row_update(edited);
            };
            // N.
            let name = name.as_ref().map_err(Clone::clone)?.as_deref();
            if group.owner_display_name.as_deref() == name {
                return Ok(Updated {
                    member: owner_member(&group)?,
                    changed: false,
                });
            }
            let guard = self.guard(group_id, vec![News::Member(target.clone())]);
            let set = self.store.set_owner_display_name(&group, name).await;
            guard.settle(&set, Option::is_none);
            match set? {
                Some(written) => {
                    return Ok(Updated {
                        member: owner_member(&written)?,
                        changed: true,
                    });
                }
                None => rounds.spend()?,
            }
        }
    }
}

/// A member edit's answer: the row as written (changed), or as judged
/// (unchanged).
fn row_update(edited: Edited) -> Result<Updated, GroupError> {
    let (row, changed) = match edited {
        Edited::Wrote(row) => (row, true),
        Edited::Kept(row) => (row, false),
        // No member edit's judgement answers the owner but a nickname's.
        Edited::Owner(_) => return Err(GroupError::NotFound(NO_MEMBER)),
    };
    Ok(Updated {
        member: row_member(&row)?,
        changed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nicknames_are_trimmed_and_blank_clears() {
        assert_eq!(display_name(None), Ok(None));
        assert_eq!(display_name(Some("")), Ok(None));
        assert_eq!(display_name(Some(" \t\n ")), Ok(None));
        assert_eq!(
            display_name(Some("  Ada (mod) ")),
            Ok(Some("Ada (mod)".to_owned()))
        );
    }

    #[test]
    fn nicknames_with_a_control_character_are_refused_after_trimming() {
        for bad in [
            "A\u{0}da",
            "A\u{1B}[31m",
            "Ada\u{7F}",
            "A\u{85}da",
            "Ada\u{9F}",
        ] {
            assert!(display_name(Some(bad)).is_err(), "{bad:?}");
        }
        // White_Space (NEL, line feed, NBSP) around the name is trimmed
        // first; bidirectional controls stay.
        assert_eq!(
            display_name(Some("\u{85}\n\u{A0}Ada\u{85}")),
            Ok(Some("Ada".to_owned()))
        );
        assert_eq!(
            display_name(Some("\u{2067}Ada\u{2069}")),
            Ok(Some("\u{2067}Ada\u{2069}".to_owned()))
        );
    }

    #[test]
    fn nicknames_are_at_most_64_characters_after_trimming() {
        let at_limit = "é".repeat(MAX_DISPLAY_NAME);
        assert_eq!(
            display_name(Some(&format!("  {at_limit}  "))),
            Ok(Some(at_limit.clone()))
        );
        assert!(display_name(Some(&format!("{at_limit}x"))).is_err());
    }
}
