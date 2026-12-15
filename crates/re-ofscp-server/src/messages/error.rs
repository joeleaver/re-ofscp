//! How a message operation fails ([`MessageError`]), and what a database
//! error leaves of one ([`DbOutcome`]), which decides its answer (§7.3).

use super::ordinals::CountError;
use super::pager::BadCursor;
use super::validate::{AttachmentError, Invalid};
use crate::db::DbError;
use crate::groups::ops::GroupError;

/// Why a message operation failed. Each maps to one problem (§7.3).
#[derive(Debug, thiserror::Error)]
pub enum MessageError {
    /// `404`: no such group, channel or message, or a channel the caller
    /// cannot read (§11.3).
    #[error("{0}")]
    NotFound(&'static str),
    /// `403`: the caller may not do this.
    #[error("{0}")]
    Forbidden(&'static str),
    /// `400`: the request is invalid.
    #[error(transparent)]
    Invalid(#[from] Invalid),
    /// `400`: a cursor this endpoint did not issue.
    #[error(transparent)]
    BadCursor(#[from] BadCursor),
    /// `409`: the change could not be applied; retry.
    #[error("{0}")]
    Conflict(&'static str),
    /// `503` with `Retry-After`: the channel predates message ordinals and
    /// is being numbered (`numbering.rs`).
    #[error("channel {0} is being numbered")]
    Numbering(String),
    /// `503` with `Retry-After`: a group operation this one ran on failed
    /// with its outcome unknown ([`GroupError::Unknown`]).
    #[error(transparent)]
    Unknown(DbError),
    /// The database failed: answered as [`db_outcome`] says.
    #[error(transparent)]
    Db(#[from] DbError),
    /// `403`: the recipient's consent refuses the change ([`WriteGate`],
    /// §6.9; only a direct conversation's writes are gated).
    ///
    /// [`WriteGate`]: super::WriteGate
    #[error("refused by the recipient's consent")]
    Refused(Refusal),
}

/// Which consent refusal a gated write met (§6.9), each answered the same
/// whichever rule caused it (§6.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// `dm_refused`: the actor's next DM would be refused.
    Refused,
    /// `dm_request_pending`: the actor's next DM would be a message
    /// request.
    Pending,
}

/// What a database error leaves of a message operation, which decides its
/// answer (decision 0014, "Outcomes").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbOutcome {
    /// It may have taken effect or not (or, for a read, nothing was
    /// learned): `503` with `Retry-After`, as a retry finds out.
    Unknown,
    /// Other writers kept winning: `503` with `Retry-After`.
    Busy,
    /// A guest's guard refused it: an account it names is being, or has
    /// been, claimed or merged (docs/decisions/0040). Nothing was written:
    /// `503` with `Retry-After`, and a retry meets the upgrade's result.
    GuestUpgrading,
    /// Known to have had no effect ([`crate::db::had_no_effect`]), and not
    /// to be cured by retrying: `500`.
    Failed,
}

/// [`DbOutcome`] of `e`. Every write error that may have had an effect is
/// [`DbOutcome::Unknown`], never `500`.
pub fn db_outcome(e: &DbError) -> DbOutcome {
    match e {
        DbError::Unavailable(_) | DbError::Query(_) | DbError::Decode(_) => DbOutcome::Unknown,
        DbError::Contended(_) => DbOutcome::Busy,
        DbError::GuestUpgrading(_) | DbError::GuestUpgraded { .. } => DbOutcome::GuestUpgrading,
        DbError::Conflict(_) | DbError::Vanished(_) => DbOutcome::Failed,
    }
}

impl From<CountError> for MessageError {
    fn from(e: CountError) -> Self {
        match e {
            CountError::Db(e) => Self::Db(e),
            CountError::Numbering(c) => Self::Numbering(c),
        }
    }
}

impl From<GroupError> for MessageError {
    fn from(e: GroupError) -> Self {
        match e {
            GroupError::NotFound(d) => Self::NotFound(d),
            GroupError::Forbidden(d) => Self::Forbidden(d),
            GroupError::Invalid(i) => Self::Invalid(Invalid(i.0)),
            GroupError::Conflict(d) => Self::Conflict(d),
            // No message operation changes a group or takes a group permit
            // (they only read groups), so none can meet these; were one to,
            // it would be too many changes at once: `503`.
            GroupError::Busy
            | GroupError::OverShare
            | GroupError::RateLimited(_)
            | GroupError::Slow => Self::Db(DbError::Contended(e.to_string())),
            GroupError::Unknown(e) => Self::Unknown(e),
        }
    }
}

impl From<AttachmentError> for MessageError {
    fn from(e: AttachmentError) -> Self {
        match e {
            AttachmentError::Invalid(i) => Self::Invalid(i),
            AttachmentError::Db(e) => Self::Db(e),
        }
    }
}
