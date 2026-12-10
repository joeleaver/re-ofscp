//! The participant state the forwarding unit enforces (§9.5), as the call
//! machine holds it (0028, *How it forwards*).
//!
//! The hub writes the roster under the call lock, in the same step that
//! changes the machine: a session enters when it first signals `"sfu"`
//! (with its flags as they stand then), its flags follow every
//! `call.participant` `updated` or `joined` about it, and it leaves with
//! its `left`. So the roster never holds a session the machine has ended,
//! and never holds flags older than the last step the machine took. A
//! resume (`updated` with `resumed: true`, §9.3) counts in the member's
//! [`Member::resumes`], which the unit follows (0028, *Negotiation*).
//!
//! The media loop reads it only when its version moves, so a packet costs
//! one atomic load, not a lock.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use ofscp_core::LocalId;
use ofscp_core::wire::{CallParticipant, SessionId};
use tokio::sync::Notify;

/// What §9.5 lets a participant send and receive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MediaFlags {
    /// `muted`: it sends no microphone audio (§9.5).
    pub muted: bool,
    /// `camera`: it may send a camera track.
    pub camera: bool,
    /// `screen`: it may send a screen track (and its `screenAudio`).
    pub screen: bool,
    /// `serverMuted`: a moderator silenced it.
    pub server_muted: bool,
    /// `serverDeafened`: it receives no audio, and sends none.
    pub server_deafened: bool,
}

impl MediaFlags {
    /// Whether this participant's microphone audio may be forwarded: not
    /// `muted`, `serverMuted` or `serverDeafened` (§9.5, *Enforcement*).
    pub fn sends_microphone(self) -> bool {
        !self.muted && self.sends_any_audio()
    }

    /// Whether any of this participant's audio may be forwarded, screen
    /// audio included: not `serverMuted` or `serverDeafened` (§9.5,
    /// *Enforcement*). `muted` silences only the microphone.
    pub fn sends_any_audio(self) -> bool {
        !(self.server_muted || self.server_deafened)
    }

    /// Whether audio may be forwarded to this participant: not
    /// `serverDeafened` (§9.5, *Enforcement*).
    pub fn receives_audio(self) -> bool {
        !self.server_deafened
    }
}

impl From<&CallParticipant> for MediaFlags {
    fn from(p: &CallParticipant) -> Self {
        Self {
            muted: p.muted,
            camera: p.camera,
            screen: p.screen,
            server_muted: p.server_muted,
            server_deafened: p.server_deafened,
        }
    }
}

/// One session the forwarding unit serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// Its call.
    pub call: LocalId,
    /// Its flags, as the machine last set them.
    pub flags: MediaFlags,
    /// How many times it has resumed (§9.3, *Reconnecting*) since it
    /// entered the roster.
    pub resumes: u64,
}

/// The sessions of `sfu` calls that have signalled the host, with their
/// flags. Written by the hub under the call lock; read by the media loop.
#[derive(Debug, Default)]
pub struct Roster {
    members: Mutex<HashMap<SessionId, Member>>,
    version: AtomicU64,
    changed: Notify,
}

impl Roster {
    /// Add `session` of `call` with `flags`, or refresh its flags (keeping
    /// its resume count). Returns whether it was not a member before, and
    /// its resume count now: a signal is stamped with it, so the unit can
    /// tell one sent before a resume it has followed (0028,
    /// *Negotiation*).
    pub fn admit(&self, session: &SessionId, call: &LocalId, flags: MediaFlags) -> (bool, u64) {
        let mut members = self.lock();
        match members.get_mut(session) {
            Some(member) if &member.call == call => {
                if member.flags != flags {
                    member.flags = flags;
                    self.bump();
                }
                (false, member.resumes)
            }
            before => {
                let new = before.is_none();
                members.insert(
                    session.clone(),
                    Member {
                        call: call.clone(),
                        flags,
                        resumes: 0,
                    },
                );
                self.bump();
                (new, 0)
            }
        }
    }

    /// `session` resumed (§9.3), if it is a member.
    pub fn resumed(&self, session: &SessionId) {
        let mut members = self.lock();
        if let Some(member) = members.get_mut(session) {
            member.resumes += 1;
            self.bump();
        }
    }

    /// Whether `session` is a member.
    pub fn contains(&self, session: &SessionId) -> bool {
        self.lock().contains_key(session)
    }

    /// Set `session`'s flags, if it is a member.
    pub fn update(&self, session: &SessionId, flags: MediaFlags) {
        let mut members = self.lock();
        if let Some(member) = members.get_mut(session)
            && member.flags != flags
        {
            member.flags = flags;
            self.bump();
        }
    }

    /// Remove `session`: its participation ended.
    pub fn remove(&self, session: &SessionId) {
        let mut members = self.lock();
        if members.remove(session).is_some() {
            self.bump();
        }
    }

    /// The members, with the version they are at, if the roster changed
    /// since version `seen`.
    pub fn changed_since(&self, seen: u64) -> Option<(u64, HashMap<SessionId, Member>)> {
        if self.version.load(Ordering::Acquire) == seen {
            return None;
        }
        let members = self.lock();
        // Read under the lock, which every bump holds: the version and the
        // members agree.
        Some((self.version.load(Ordering::Acquire), members.clone()))
    }

    /// Wait until the roster changes (a change made before the wait
    /// began is waited for only if nobody has seen it yet).
    pub async fn changed(&self) {
        self.changed.notified().await;
    }

    /// Called with the members' lock held.
    fn bump(&self) {
        self.version.fetch_add(1, Ordering::AcqRel);
        self.changed.notify_one();
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<SessionId, Member>> {
        self.members.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_resume_count_survives_a_refresh_and_moves_the_version() {
        let roster = Roster::default();
        let call = LocalId::new("call_1").unwrap();
        let a = SessionId::new("cps_a").unwrap();
        assert_eq!(roster.admit(&a, &call, MediaFlags::default()), (true, 0));
        let (seen, _) = roster.changed_since(0).unwrap();
        roster.resumed(&a);
        let (seen, members) = roster.changed_since(seen).expect("a resume is a change");
        assert_eq!(members[&a].resumes, 1);
        // A refresh of the flags keeps the count.
        let muted = MediaFlags {
            muted: true,
            ..MediaFlags::default()
        };
        assert_eq!(roster.admit(&a, &call, muted), (false, 1));
        let (_, members) = roster.changed_since(seen).unwrap();
        assert_eq!(members[&a].resumes, 1);
        assert!(members[&a].flags.muted);
    }
}
