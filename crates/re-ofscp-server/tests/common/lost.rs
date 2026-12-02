//! What design section 6 says each write of the protocol answers when its
//! outcome is unknown, and whom it announces (6a), by the write's text
//! (tests/protocol_lost.rs).

use std::collections::BTreeSet;

use re_ofscp_server::groups::AccessChange;
use tokio::sync::broadcast;

use super::protocol::{Answer, Op, Scene, Who};
use super::proxy::Loss;

/// A write of the protocol, as its text shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// T5: proven by nothing.
    Commit,
    /// N, the owner's nickname: proven by nothing.
    OwnerNickname,
    /// Settling the old release's transfer: proven by nothing.
    Settle,
    /// D2: proven by nothing.
    Deleting,
    /// W3: proven by the revision having moved past the one it guarded on.
    Fence,
    /// A row write that sets a fresh version: proven by the row bearing it.
    /// `visible` for the one write of an edit (W4, unmarked).
    Row { visible: bool },
    /// J4: proven by the row bearing its version.
    Activate,
    /// The delete of a `leaving` row.
    DeleteLeaving,
    /// J3's delete of its own pending row.
    DeletePending,
    /// A join's delete of a pending request once it is a member.
    DeleteRequest,
    /// Group deletion's D3 (channels, `ended` rows, the purge).
    Purge,
}

/// Whether `text`, a query, is a write.
pub fn is_write(text: &str) -> bool {
    text.contains(".update(") || text.contains(".create(") || text.contains(".delete()")
}

/// The kind of the write `text`.
pub fn kind(text: &str) -> Kind {
    let update = text.split(".update({ ").nth(1).unwrap_or("");
    if text.contains("Group.filter(") && !update.is_empty() {
        let fence = update
            .strip_prefix("revision: ")
            .and_then(|r| r.strip_suffix(" })"))
            .is_some_and(|r| r.chars().all(|c| c.is_ascii_digit()));
        return if update.contains("transfer_from: null") {
            Kind::Settle
        } else if update.contains(", owner: ") {
            Kind::Commit
        } else if update.contains("\"deleting\"") {
            Kind::Deleting
        } else if update.contains("owner_display_name: ") {
            Kind::OwnerNickname
        } else if fence {
            Kind::Fence
        } else {
            Kind::Purge
        };
    }
    if text.contains("JoinRequest.") {
        return Kind::DeleteRequest;
    }
    if !text.contains("Membership.") || update.contains("\"ended\"") {
        return Kind::Purge;
    }
    if text.contains("\"leaving\").delete()") {
        Kind::DeleteLeaving
    } else if text.contains("\"pending\").delete()") {
        Kind::DeletePending
    } else if text.contains("\"pending\").update(") {
        Kind::Activate
    } else if text.contains("Membership.create(") {
        Kind::Row { visible: false }
    } else if text.contains(".delete()") {
        Kind::Purge
    } else {
        Kind::Row {
            visible: update.starts_with("transfer_id: \"u:"),
        }
    }
}

/// What `op`, which answered `alone` running alone, answers when the write
/// `kind` is lost as `loss` says (sections 5a.1 and 6).
pub fn expected(op: Op, kind: Kind, loss: Loss, alone: &Answer) -> Answer {
    let landed = loss == Loss::Answer;
    let proven = match kind {
        Kind::Commit | Kind::OwnerNickname | Kind::Settle | Kind::Deleting => false,
        Kind::DeletePending => false,
        // Deletion's are part of D3's purge; a join's, nothing proves.
        Kind::DeleteRequest => matches!(op, Op::D(_)),
        Kind::Fence | Kind::Row { .. } | Kind::Activate => landed,
        // W5: the removal is done whatever became of it. T3b's and J1's:
        // nothing proves them.
        Kind::DeleteLeaving => matches!(op, Op::K(..) | Op::L(_)),
        Kind::Purge => true,
    };
    if proven {
        alone.clone()
    } else {
        Answer::Unknown
    }
}

/// Whether a lost `kind` must be announced even though its outcome is
/// unknown: a statement that can change what a reader sees (6a.3).
pub fn announces(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::Commit
            | Kind::OwnerNickname
            | Kind::Settle
            | Kind::Deleting
            | Kind::Activate
            | Kind::Row { visible: true }
    )
}

/// What a run's own provider announced of `scene`'s group.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Heard {
    pub members: BTreeSet<Who>,
    pub group: bool,
}

impl Heard {
    pub fn drain(rx: &mut broadcast::Receiver<AccessChange>, scene: &Scene) -> Self {
        let mut heard = Self::default();
        while let Ok(change) = rx.try_recv() {
            match change {
                AccessChange::Member { group_id, actor } if group_id == scene.gid => {
                    if let Some(w) = scene.who(&actor) {
                        heard.members.insert(w);
                    }
                }
                AccessChange::Group { group_id } if group_id == scene.gid => heard.group = true,
                _ => {}
            }
        }
        heard
    }

    /// Whether everything `need` names was heard.
    pub fn covers(&self, need: &Heard) -> bool {
        need.members.is_subset(&self.members) && (!need.group || self.group)
    }
}

/// What an unknown `kind` of `op` must announce at least.
pub fn must_hear(op: Op, kind: Kind) -> Heard {
    match (op, kind) {
        (_, Kind::Deleting) => Heard {
            members: BTreeSet::new(),
            group: true,
        },
        // The transfer's two, as the old release left them.
        (_, Kind::Settle) => Heard {
            members: BTreeSet::from([Who::A, Who::B]),
            group: false,
        },
        _ => Heard {
            members: op.concerned().into_iter().collect(),
            group: false,
        },
    }
}
