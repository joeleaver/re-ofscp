//! Why the machine refused a step. Every refusal changes nothing (§9.3,
//! *Refusals*; §9.5; §9.6).

use crate::problem::{self, ErrorCode};

/// A refused call step, by its §2.6 registry code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CallError {
    /// `bad_request` (400): the step is malformed or names the wrong kind
    /// of thing (§9.3 step 1, a non-`call` channel at step 2, a
    /// `call.update` leaving a participant deafened but not muted, §9.5).
    #[error("bad_request")]
    BadRequest,
    /// `not_found` (404): no such call, channel or participant, or one the
    /// actor may not see (§9.3 step 2, §9.6, §9.7).
    #[error("not_found")]
    NotFound,
    /// `forbidden` (403): the actor lacks `call:join` (§9.3 step 3).
    #[error("forbidden")]
    Forbidden,
    /// `dm_refused` (403): the callee's block, a declined conversation or
    /// their DM settings refuse the caller's ring (§9.3 step 3, §9.7, §6.8,
    /// §6.9).
    #[error("dm_refused")]
    DmRefused,
    /// `dm_request_pending` (403): the caller's DMs reach the callee only
    /// as message requests, which may not ring (§9.3 step 3, §9.7).
    #[error("dm_request_pending")]
    DmRequestPending,
    /// `call_full` (409): the call is at its participant limit (§9.3 step
    /// 4, §9.6 move).
    #[error("call_full")]
    CallFull,
    /// `video_limit` (409): a `call.update` would exceed the call's
    /// `maxVideoTracks` (§9.5).
    #[error("video_limit")]
    VideoLimit,
    /// `conflict` (409): a suspended participant cannot be moved (§9.6).
    #[error("conflict")]
    Conflict,
    /// `too_many_requests` (429): a rate limit refused the step (§9.3 step
    /// 5, §9.9). The machine never decides this itself; the caller's
    /// last check does (see [`super::Calls::join`]).
    #[error("too_many_requests")]
    TooManyRequests {
        /// Seconds until a retry may succeed.
        retry_after_secs: u64,
    },
    /// `service_unavailable` (503): the host has no capacity for the step
    /// (0028, *Egress*), decided by the caller's last check.
    #[error("service_unavailable")]
    ServiceUnavailable {
        /// Seconds until a retry may succeed.
        retry_after_secs: u64,
        /// What is unavailable.
        cause: Unavailable,
    },
}

/// What a `service_unavailable` refusal lacked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unavailable {
    /// The session's `iceServers` could not be minted (the ICE provider
    /// failed).
    Relay,
    /// The forwarding unit is too far behind to take a signal.
    Busy,
    /// The month's forwarding-unit meter is not restored yet after a
    /// start (0028, *Monthly quota*).
    Starting,
    /// Even audio and the lowest layers would not fit another `sfu`
    /// receiver within the provider-wide egress budget (0028,
    /// *Provider-wide*).
    Egress,
    /// The forwarding unit's egress this month has reached its ceiling
    /// (0028, *Monthly quota*).
    MonthlyCeiling,
}

impl CallError {
    /// The §2.6 registry code, with the status it pairs with.
    pub fn error_code(&self) -> &'static ErrorCode {
        match self {
            Self::BadRequest => &problem::BAD_REQUEST,
            Self::NotFound => &problem::NOT_FOUND,
            Self::Forbidden => &problem::FORBIDDEN,
            Self::DmRefused => &problem::DM_REFUSED,
            Self::DmRequestPending => &problem::DM_REQUEST_PENDING,
            Self::CallFull => &problem::CALL_FULL,
            Self::VideoLimit => &problem::VIDEO_LIMIT,
            Self::Conflict => &problem::CONFLICT,
            Self::TooManyRequests { .. } => &problem::TOO_MANY_REQUESTS,
            Self::ServiceUnavailable { .. } => &problem::SERVICE_UNAVAILABLE,
        }
    }

    /// The `errorCode`.
    pub fn code(&self) -> &'static str {
        self.error_code().code
    }

    /// The HTTP status the code pairs with (§2.6).
    pub fn status(&self) -> u16 {
        self.error_code().status
    }
}
