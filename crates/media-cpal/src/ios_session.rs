//! The iPhone's AUDIO SESSION (docs/ios.md). On iOS an app's audio goes through the
//! process-wide `AVAudioSession`, and its default category (`SoloAmbient`) is
//! PLAYBACK-ONLY: the microphone reports zero channels, so cpal cannot build an input
//! stream ("channel count must be at least 1") and iOS never asks for the microphone.
//! cpal does not configure the session itself, so this module does, around a call:
//!
//! - category `PlayAndRecord`, mode `VoiceChat` (the VoIP routes);
//! - `DefaultToSpeaker`: with nothing connected the call plays on the LOUDSPEAKER, never
//!   the earpiece (Alex, 2026-12-24); wired headphones take over by themselves, and
//!   `AllowBluetoothHFP` lets AirPods and other Bluetooth headsets carry the call (with
//!   their microphone);
//! - a preferred 48 kHz rate, the codec's own, so most phones need no resampling.
//!
//! The session is active while at least one [`SessionHold`] lives (the call's source and
//! sink each hold one) and is deactivated with "notify others" when the last goes, so
//! music another app was playing can resume after the call.
//!
//! Off iOS everything here is a no-op: the desktop OSes need no session.
//!
//! MANUAL: none of this runs in CI (no iPhone); the iPhone checklist in docs/ios.md
//! covers it.

/// Whether the person lets Harmony use the microphone (iOS asks once).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MicrophoneAccess {
    /// Allowed (always the case off iOS).
    Granted,
    /// Refused: only the system Settings app can change it now.
    Denied,
    /// Not asked yet: [`request_microphone_access`] shows the system prompt.
    Undetermined,
}

/// Keeps the iPhone's audio session set up for a call while it lives (see the module
/// docs). A no-op off iOS.
pub(crate) struct SessionHold {
    _private: (),
}

#[cfg(not(target_os = "ios"))]
mod imp {
    use super::{MicrophoneAccess, SessionHold};

    impl SessionHold {
        pub(crate) fn acquire() -> Self {
            Self { _private: () }
        }
    }

    pub fn microphone_access() -> MicrophoneAccess {
        MicrophoneAccess::Granted
    }

    pub fn request_microphone_access(done: impl FnOnce(bool) + Send + 'static) {
        done(true);
    }
}

// The crate otherwise has no `unsafe`: the objc2 bindings mark every Objective-C call
// `unsafe` (they cannot prove the arguments' types), so this iOS-only island is the
// crate's one exception. Each call is on the process-wide `AVAudioSession` /
// `AVAudioApplication` singletons with arguments of the types Apple documents.
#[cfg(target_os = "ios")]
#[allow(unsafe_code)]
mod imp {
    use std::sync::Mutex;

    use block2::RcBlock;
    use objc2::runtime::Bool;
    use objc2_avf_audio::{
        AVAudioApplication, AVAudioApplicationRecordPermission, AVAudioSession,
        AVAudioSessionCategoryOptions, AVAudioSessionCategoryPlayAndRecord,
        AVAudioSessionModeVoiceChat, AVAudioSessionSetActiveOptions,
    };

    use super::{MicrophoneAccess, SessionHold};

    /// How many [`SessionHold`]s are alive. The session is set up when this leaves 0
    /// and released when it returns to 0.
    static HOLDS: Mutex<usize> = Mutex::new(0);

    /// The codec's rate (`harmony_media_io`'s 48 kHz): asked for, not required.
    const PREFERRED_RATE: f64 = 48_000.0;

    impl SessionHold {
        pub(crate) fn acquire() -> Self {
            let mut holds = match HOLDS.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            if *holds == 0 {
                configure();
            }
            *holds += 1;
            Self { _private: () }
        }
    }

    impl Drop for SessionHold {
        fn drop(&mut self) {
            let mut holds = match HOLDS.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            *holds = holds.saturating_sub(1);
            if *holds == 0 {
                release();
            }
        }
    }

    /// Put the session in call mode and activate it. Each failure is logged and the
    /// rest still runs: a call with a degraded route beats no call.
    fn configure() {
        let (Some(category), Some(mode)) =
            (unsafe { AVAudioSessionCategoryPlayAndRecord }, unsafe {
                AVAudioSessionModeVoiceChat
            })
        else {
            tracing::error!("iOS audio session constants are missing; the microphone stays off");
            return;
        };
        let options = AVAudioSessionCategoryOptions::DefaultToSpeaker
            | AVAudioSessionCategoryOptions::AllowBluetoothHFP;
        let session = unsafe { AVAudioSession::sharedInstance() };
        if let Err(e) = unsafe { session.setCategory_mode_options_error(category, mode, options) } {
            tracing::error!(error = ?e, "could not put the iOS audio session in call mode");
        }
        if let Err(e) = unsafe { session.setPreferredSampleRate_error(PREFERRED_RATE) } {
            tracing::debug!(error = ?e, "iOS kept its own audio sample rate");
        }
        match unsafe { session.setActive_error(true) } {
            Ok(()) => tracing::info!(
                input_channels = unsafe { session.inputNumberOfChannels() },
                output_channels = unsafe { session.outputNumberOfChannels() },
                sample_rate = unsafe { session.sampleRate() },
                "iOS audio session active for a call"
            ),
            Err(e) => tracing::error!(error = ?e, "could not activate the iOS audio session"),
        }
    }

    /// Deactivate the session after the call, letting other apps' audio resume.
    fn release() {
        let session = unsafe { AVAudioSession::sharedInstance() };
        if let Err(e) = unsafe {
            session.setActive_withOptions_error(
                false,
                AVAudioSessionSetActiveOptions::NotifyOthersOnDeactivation,
            )
        } {
            tracing::debug!(error = ?e, "could not deactivate the iOS audio session");
        }
    }

    pub fn microphone_access() -> MicrophoneAccess {
        let app = unsafe { AVAudioApplication::sharedInstance() };
        let permission = unsafe { app.recordPermission() };
        if permission == AVAudioApplicationRecordPermission::Granted {
            MicrophoneAccess::Granted
        } else if permission == AVAudioApplicationRecordPermission::Denied {
            MicrophoneAccess::Denied
        } else {
            MicrophoneAccess::Undetermined
        }
    }

    pub fn request_microphone_access(done: impl FnOnce(bool) + Send + 'static) {
        // The block is `Fn` and iOS calls it once, maybe on another thread.
        let done = Mutex::new(Some(done));
        let block = RcBlock::new(move |granted: Bool| {
            let callback = match done.lock() {
                Ok(mut guard) => guard.take(),
                Err(poisoned) => poisoned.into_inner().take(),
            };
            if let Some(callback) = callback {
                callback(granted.as_bool());
            }
        });
        unsafe { AVAudioApplication::requestRecordPermissionWithCompletionHandler(&block) };
    }
}

pub use imp::{microphone_access, request_microphone_access};
