//! Process placeholder visibility.
//!
//! Windows decides whether a process sees Cloud Files placeholders as real
//! reparse points or as ordinary files. A process whose executable manifest
//! does not declare Windows 10 1803 or later is put in
//! `PHCM_DISGUISE_PLACEHOLDER` mode: `GetFileAttributes`,
//! `FileAttributeTagInfo` and directory enumeration then hide
//! `FILE_ATTRIBUTE_REPARSE_POINT`, the cloud reparse tag, sparse/offline bits
//! and the placeholder state. Rust binaries (and their test harnesses) have
//! no such manifest, so a sync engine must opt in explicitly before it can
//! classify or guard its own placeholders.
//!
//! The mode is process-wide and must be selected before the first file
//! metadata query. `PHCM_EXPOSE_PLACEHOLDERS` matches Explorer, PowerShell and
//! other placeholder-aware callers; it changes what this process observes,
//! never the files themselves.

use std::sync::Once;

const PHCM_EXPOSE_PLACEHOLDERS: i8 = 2;

#[link(name = "ntdll")]
unsafe extern "system" {
    fn RtlSetProcessPlaceholderCompatibilityMode(mode: i8) -> i8;
}

/// Opt this process into seeing real placeholder attributes. Idempotent and
/// safe to call from any thread before file metadata is queried.
pub(crate) fn expose() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // SAFETY: the ntdll entry point takes and returns an integer mode.
        // Failure (an older OS or an invalid mode) leaves the previous mode
        // untouched; no memory is accessed.
        let _previous =
            unsafe { RtlSetProcessPlaceholderCompatibilityMode(PHCM_EXPOSE_PLACEHOLDERS) };
    });
}
