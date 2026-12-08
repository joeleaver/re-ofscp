//! What the forwarding unit forwards, and to whom (§9.4, §9.5).
//!
//! Two questions, kept apart because they change at different speeds:
//!
//! * **Which sections a receiver gets** ([`visible`]). The host
//!   renegotiates "whenever the set of tracks it forwards to that client
//!   changes (someone joins, leaves, or turns a camera or screen share on
//!   or off)" (§9.4). So a camera or screen section exists only while its
//!   flag is set, and a microphone section exists for as long as its
//!   sender does: muting is not in §9.4's list, so it costs no
//!   renegotiation.
//! * **Which packets cross** ([`forwards`]): §9.5 *Enforcement*, checked
//!   on every packet against the flags as the machine holds them now.
//!
//! `screenAudio` belongs to the screen share ("a screen-share track (with
//! its optional `screenAudio`)", §9.5), so it follows `screen`. It is
//! audio, but `muted` does not silence it: §9.5 has a muted participant
//! send no *microphone* audio (lost-conn/ofscp#75), so a muted presenter's
//! shared video keeps its sound. `serverMuted` and `serverDeafened`
//! silence every audio track, screen audio included.

use ofscp_core::wire::TrackSource;
use str0m::media::MediaKind;

use super::roster::MediaFlags;

/// The media kind a section labelled `source` must carry.
pub fn kind_of(source: TrackSource) -> MediaKind {
    match source {
        TrackSource::Camera | TrackSource::Screen => MediaKind::Video,
        TrackSource::Microphone | TrackSource::ScreenAudio => MediaKind::Audio,
    }
}

/// Whether a section `source` from a sender with `sender` flags is
/// forwarded at all: the set §9.4 renegotiates.
pub fn visible(source: TrackSource, sender: MediaFlags) -> bool {
    match source {
        TrackSource::Microphone => true,
        TrackSource::Camera => sender.camera,
        TrackSource::Screen | TrackSource::ScreenAudio => sender.screen,
    }
}

/// Whether a packet of `source` from a sender with `sender` flags may
/// reach a receiver with `receiver` flags (§9.5, *Enforcement*).
pub fn forwards(source: TrackSource, sender: MediaFlags, receiver: MediaFlags) -> bool {
    if !visible(source, sender) {
        return false;
    }
    match source {
        TrackSource::Microphone => sender.sends_microphone() && receiver.receives_audio(),
        TrackSource::ScreenAudio => sender.sends_any_audio() && receiver.receives_audio(),
        TrackSource::Camera | TrackSource::Screen => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flags(f: impl FnOnce(&mut MediaFlags)) -> MediaFlags {
        let mut m = MediaFlags::default();
        f(&mut m);
        m
    }

    #[test]
    fn a_muted_sender_keeps_its_screen_audio() {
        let open = MediaFlags::default();
        let muted = flags(|f| f.muted = true);
        assert!(forwards(TrackSource::Microphone, open, open));
        assert!(!forwards(TrackSource::Microphone, muted, open));
        let sharing = MediaFlags {
            screen: true,
            ..muted
        };
        assert!(forwards(TrackSource::ScreenAudio, sharing, open));
        // Without `screen` there is no screen audio, muted or not.
        assert!(!forwards(TrackSource::ScreenAudio, muted, open));
        assert!(!forwards(TrackSource::ScreenAudio, open, open));
    }

    #[test]
    fn server_mute_and_deafen_silence_every_audio_track() {
        let open = MediaFlags::default();
        for silenced in [
            flags(|f| f.server_muted = true),
            flags(|f| f.server_deafened = true),
            // Deafened implies muted (§9.5); muted adds nothing here.
            flags(|f| {
                f.server_deafened = true;
                f.muted = true;
            }),
        ] {
            let sharing = MediaFlags {
                screen: true,
                ..silenced
            };
            assert!(!forwards(TrackSource::Microphone, sharing, open));
            assert!(!forwards(TrackSource::ScreenAudio, sharing, open));
            // Video still flows (§9.5: these are about audio).
            assert!(forwards(TrackSource::Screen, sharing, open));
        }
    }

    #[test]
    fn a_server_deafened_receiver_gets_no_screen_audio() {
        let sharing = flags(|f| f.screen = true);
        let deaf = flags(|f| f.server_deafened = true);
        assert!(!forwards(TrackSource::ScreenAudio, sharing, deaf));
        assert!(forwards(TrackSource::Screen, sharing, deaf));
    }

    #[test]
    fn a_server_deafened_receiver_gets_video_but_no_audio() {
        let open = MediaFlags {
            camera: true,
            ..MediaFlags::default()
        };
        let deaf = flags(|f| f.server_deafened = true);
        assert!(!forwards(TrackSource::Microphone, open, deaf));
        assert!(forwards(TrackSource::Camera, open, deaf));
        // A self-deafened receiver is a client matter (§9.5).
        let self_deaf = flags(|f| f.muted = true);
        assert!(forwards(TrackSource::Microphone, open, self_deaf));
    }

    #[test]
    fn video_follows_its_flag() {
        let none = MediaFlags::default();
        for source in [
            TrackSource::Camera,
            TrackSource::Screen,
            TrackSource::ScreenAudio,
        ] {
            assert!(!visible(source, none));
            assert!(!forwards(source, none, none));
        }
        assert!(visible(TrackSource::Camera, flags(|f| f.camera = true)));
        assert!(!visible(TrackSource::Screen, flags(|f| f.camera = true)));
        assert!(visible(
            TrackSource::ScreenAudio,
            flags(|f| f.screen = true)
        ));
        assert!(visible(TrackSource::Microphone, flags(|f| f.muted = true)));
    }
}
