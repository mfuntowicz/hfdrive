//! Stable registration identities and the `StorageProviderSyncRootManager`
//! registration flow.
//!
//! Frozen product identities (stable across builds and releases):
//!
//! * Provider GUID [`HFDRIVE_PROVIDER_GUID`] — `f727443d-0db5-4746-a08f-16afb2d2f289`.
//! * Sync root ID `HFDrive!<windows-user-sid>!<connection-uuid>` — at most
//!   [`SYNC_ROOT_ID_MAX_LEN`] characters; overlong IDs return
//!   [`CfError::SyncRootIdTooLong`], never truncated or asserted.
//! * [`SYNC_POLICY`] — hydration `Partial` with **no** streaming,
//!   auto-dehydration or validation-required modifiers, population `Full`,
//!   hard links `None`. The single-variant enums make the intended policy the
//!   only expressible one.

use std::borrow::Cow;
use std::path::{Path, PathBuf};

use hfdrive_core::ids::ConnectionId;
use uuid::Uuid;
use windows::Storage::Provider::StorageProviderSyncRootInfo;

use crate::filesystem::validate::ValidatedRoot;
use crate::filesystem::volume::FileIdentity;

use super::{CfError, CfResult};

/// The one provider GUID for HF Drive (never changes between builds).
pub const HFDRIVE_PROVIDER_GUID: Uuid = Uuid::from_u128(0xf727_443d_0db5_4746_a08f_16af_b2d2_f289);

/// The Explorer icon for a registered root: a stable system reference in the
/// icon grammar Windows resolves for `StorageProviderSyncRootInfo` and the
/// shell class's `DefaultIcon` — `<file>,<index>`, `%SystemRoot%` expanded
/// from the REG_EXPAND_SZ record. Never an application binary: a packaged
/// provider lives in a versioned `WindowsApps` folder that is removed on
/// every upgrade, and a dead icon source makes the shell drop the root's
/// record and icon. The `@{...}` indirect-string form is no icon grammar at
/// all — `SHLoadIndirectString` extracts *text* resources and fails on it —
/// so the reference stays plain, the shape the Microsoft CloudMirror sample
/// itself uses (`%SystemRoot%\system32\charmap.exe,0`). `shell32.dll` icon
/// index 3 is the closed folder: on every Windows install for the life of
/// the OS.
pub const ICON_RESOURCE: &str = "%SystemRoot%\\system32\\shell32.dll,3";

/// Maximum `StorageProviderSyncRootInfo.Id` length accepted by Windows.
pub const SYNC_ROOT_ID_MAX_LEN: usize = 174;

/// Hydration policy for HF Drive roots. Only `Partial` is supported: ranges
/// are hydrated on demand through the provider's fetch pipeline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HydrationPolicy {
    Partial,
}

/// Hydration modifiers for HF Drive roots. `None` is the only value: the
/// provider never enables streaming, auto-dehydration or validation-required
/// (it does not acknowledge arbitrary ranges against a whole-file digest).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HydrationModifiers {
    None,
}

/// Population policy for HF Drive roots. `Full`: the directory tree is
/// populated by the provider on connect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PopulationPolicy {
    Full,
}

/// Hard-link policy for HF Drive roots. `None`: placeholders never carry
/// hard links.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HardlinkPolicy {
    None,
}

/// The frozen registration policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyncPolicy {
    pub hydration: HydrationPolicy,
    pub hydration_modifiers: HydrationModifiers,
    pub population: PopulationPolicy,
    pub hardlinks: HardlinkPolicy,
}

pub const SYNC_POLICY: SyncPolicy = SyncPolicy {
    hydration: HydrationPolicy::Partial,
    hydration_modifiers: HydrationModifiers::None,
    population: PopulationPolicy::Full,
    hardlinks: HardlinkPolicy::None,
};

/// Explorer display/icon resources for a registered root.
#[derive(Clone, Debug)]
pub struct RegistrationInfo {
    pub connection: ConnectionId,
    pub display_name: String,
    /// Icon resource reference as shown in Explorer, in the icon grammar
    /// `<file>,<index>` — use [`ICON_RESOURCE`], the upgrade-stable system
    /// reference. An `@{...}` indirect string is not an icon grammar and an
    /// application binary path dies with the next application version.
    pub icon_resource: String,
    /// Provider version shown in Explorer.
    pub version: String,
}

/// Outcome of a registration attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistrationOutcome {
    /// The root was newly registered in this call.
    Registered,
    /// The root was already registered with the same identity; the existing
    /// registration is kept (idempotent reconnect).
    AlreadyRegistered,
    /// The live root was already registered natively under this identity, but
    /// every WinRT surface reported its shell record gone: the same identity
    /// was re-registered over the live root to repair the
    /// `StorageProviderSyncRootInfo` record (and with it Explorer's view).
    /// The live root itself was never unregistered or replaced.
    Repaired,
}

/// A sync root registered with Windows (any provider).
#[derive(Clone, Debug)]
pub struct RegisteredRoot {
    pub id: String,
}

/// Acquire the per-user, cross-process fence for every sync-root registration
/// change. One namespace covers every root and ID rather than only same-ID
/// teardowns: a different ID registering the same path must wait for native
/// path retirement and the old ID's record retirement to finish.
fn acquire_registration_fence() -> CfResult<crate::ffi::syncroot::RegistrationFence> {
    crate::ffi::syncroot::acquire_registration_fence().map_err(|code| CfError::Win32 {
        operation: "CreateMutexW/WaitForSingleObject(SyncRootRegistration)",
        code,
    })
}

/// Build the stable sync root ID for one connection.
///
/// Format: `HFDrive!<user-sid>!<connection-uuid>` (ASCII, ≤ 174 chars).
pub fn sync_root_id(user_sid: &str, connection: ConnectionId) -> CfResult<String> {
    if user_sid.is_empty() || user_sid.contains('!') {
        return Err(CfError::Precondition(
            "user sid must be nonempty and free of '!'",
        ));
    }
    let id = format!("HFDrive!{user_sid}!{connection}");
    if id.chars().count() > SYNC_ROOT_ID_MAX_LEN {
        return Err(CfError::SyncRootIdTooLong {
            max: SYNC_ROOT_ID_MAX_LEN,
        });
    }
    Ok(id)
}

/// Who owns the sync root at a candidate path for one expected registration
/// ID, as Windows itself records it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum RegistrationOwnership {
    /// The live sync root at this path is this registration's root: its own
    /// native `SyncRootIdentity` carries this ID and its `SyncRootFileId` is
    /// the path's own file ID — never merely a containing root. Windows'
    /// recorded root path is returned when the record names this path; when
    /// the record is missing entirely — the state the fenced repair restores —
    /// the candidate path itself is returned, so the caller verifies handle
    /// identity exactly the same way.
    Owned { root_path: PathBuf },
    /// Windows records this ID, but not as the live sync root at this path.
    Mismatched,
    /// Windows records no **live** root for this ID at this path under the
    /// current user's SID: never registered, an interrupted bootstrap, a
    /// removed registration whose WinRT record outlives the retired root
    /// (the native teardown preserves the record), or no record at all. The
    /// candidate is judged unowned.
    Absent,
}

/// Proves which registration, if any, owns the sync root at `path` for the
/// expected ID.
///
/// The proof is exactly the adoption proof — Windows' recorded root for the
/// ID plus the live root's own native `SyncRootIdentity`, with the root's
/// `SyncRootFileId` matched against `path`'s own file ID so a directory merely
/// nested inside someone's root (the CFAPI query reports the *containing* root
/// for descendants) is never proven owned — never a WinRT folder or
/// information lookup (an information lookup can report a fresh root absent,
/// and resolving a deleted folder crashes) and never an enumeration of other
/// registrations. A different live identity at the same path is a replacement,
/// never this ID's root; a record whose native root has retired is absent and
/// may be re-registered. When the record is missing entirely but the live root
/// is exactly this ID's root, the root itself is the proof: that ownership is
/// what lets reconnect admit the candidate and the fenced repair restore the
/// record.
pub(crate) fn sync_root_ownership(
    id: &str,
    path: &std::path::Path,
) -> CfResult<RegistrationOwnership> {
    let recorded = registered_root_path(id)?;
    let live_identity = match native_root_proof(path)? {
        NativeRootProof::RootedAt { identity } => Some(identity),
        NativeRootProof::Absent | NativeRootProof::ContainedElsewhere => None,
    };
    Ok(classify_sync_root_ownership(
        id,
        path,
        recorded,
        live_identity.as_deref(),
    ))
}

/// The teardown-grade native proof: the strict queries only. An unsupported
/// BASIC **or** STANDARD answer is an error here — the teardown refuses
/// before either retirement effect — never an absence answer that would
/// authorize retiring the ID record without establishing ownership at the
/// recorded directory. The first BASIC result is consumed here, not discarded
/// and re-derived leniently.
pub(crate) fn native_root_proof_strict(path: &std::path::Path) -> CfResult<NativeRootProof> {
    let Some(root_file_id) =
        crate::ffi::cfapi::sync_root_root_file_id(path).map_err(|code| CfError::Win32 {
            operation: "CfGetSyncRootInfoByPath(CF_SYNC_ROOT_INFO_BASIC)",
            code,
        })?
    else {
        return Ok(NativeRootProof::Absent);
    };
    let handle = crate::ffi::volume::open_query(path, true).map_err(|code| CfError::Win32 {
        operation: "CreateFileW",
        code,
    })?;
    let candidate = crate::ffi::volume::id_info(&handle).map_err(|code| CfError::Win32 {
        operation: "GetFileInformationByHandleEx(FileIdInfo)",
        code,
    })?;
    if candidate.file_id != root_file_id {
        return Ok(NativeRootProof::ContainedElsewhere);
    }
    let Some(root) =
        crate::ffi::cfapi::sync_root_standard_info_strict(path).map_err(|code| CfError::Win32 {
            operation: "CfGetSyncRootInfoByPath(CF_SYNC_ROOT_INFO_STANDARD)",
            code,
        })?
    else {
        return Ok(NativeRootProof::Absent);
    };
    if candidate.file_id == root.root_file_id {
        Ok(NativeRootProof::RootedAt {
            identity: root.identity,
        })
    } else {
        Ok(NativeRootProof::ContainedElsewhere)
    }
}

/// The teardown-grade ownership proof: [`sync_root_ownership`] over the
/// strict native queries.
pub(crate) fn sync_root_ownership_strict(
    id: &str,
    path: &std::path::Path,
) -> CfResult<RegistrationOwnership> {
    let recorded = registered_root_path(id)?;
    let live_identity = match native_root_proof_strict(path)? {
        NativeRootProof::RootedAt { identity } => Some(identity),
        NativeRootProof::Absent | NativeRootProof::ContainedElsewhere => None,
    };
    Ok(classify_sync_root_ownership(
        id,
        path,
        recorded,
        live_identity.as_deref(),
    ))
}

/// Pure ownership decision. A recorded path alone is insufficient: after A's
/// native teardown, B may legitimately register at that same path while A's
/// WinRT record remains. Only the live root's own context identity proves A —
/// and the live identity reaches this decision only from a root proved to be
/// rooted exactly at the candidate ([`native_root_proof`]), never from a
/// containing root. A missing record does not unown a root the native proof
/// places exactly here with this ID: that is the state the fenced repair
/// restores, and the candidate path stands in for the missing recorded path.
fn classify_sync_root_ownership(
    id: &str,
    path: &std::path::Path,
    recorded: Option<PathBuf>,
    live_identity: Option<&[u8]>,
) -> RegistrationOwnership {
    if recorded
        .as_ref()
        .is_some_and(|recorded| !same_path(recorded, path))
    {
        // This ID is recorded at a different root: a rebinding, refused
        // whatever the candidate's live root carries.
        return RegistrationOwnership::Mismatched;
    }
    match live_identity {
        Some(identity) if identity == id.as_bytes() => RegistrationOwnership::Owned {
            root_path: recorded.unwrap_or_else(|| path.to_path_buf()),
        },
        // A live root carrying another identity is a replacement at this ID's
        // recorded path; with no record at all the live root is simply not
        // this ID's, and the candidate stays unowned.
        Some(_) if recorded.is_some() => RegistrationOwnership::Mismatched,
        Some(_) => RegistrationOwnership::Absent,
        // No live root here: a fresh candidate, or a recorded registration
        // whose native root has retired (the native teardown preserves the
        // record) — re-registered below, never adopted.
        None => RegistrationOwnership::Absent,
    }
}

/// The WinRT shell's registration-record evidence for one sync root ID.
///
/// Two WinRT surfaces observe the `StorageProviderSyncRootInfo` record: the
/// `GetCurrentSyncRoots` enumeration and the per-ID information lookup. The
/// information lookup is documented transient — it answers
/// `ERROR_ELEMENT_NOT_FOUND` right after a successful registration — so its
/// absence alone must never trigger a re-registration. Only when **every**
/// surface reports the record gone is the shell registration actually
/// missing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ShellRecord {
    /// At least one WinRT surface resolves the record and it advertises the
    /// custom-state property; the shell registration is adopted as-is.
    Present,
    /// The record resolves but predates custom-state registration. The live
    /// root is re-registered once so Explorer learns the property definition.
    PresentWithoutCustomState,
    /// Every WinRT surface reports the record absent; the shell registration
    /// is gone and needs repair.
    Missing,
}

impl ShellRecord {
    /// Both surfaces must report the record absent before it counts as gone:
    /// the transient absence of either one alone proves nothing.
    pub(crate) fn from_surfaces(listed: bool, information_lookup: bool) -> Self {
        if listed || information_lookup {
            ShellRecord::Present
        } else {
            ShellRecord::Missing
        }
    }
}

/// What one proven registration state means for the register effect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RegistrationAction {
    /// The live root is this ID's and the shell record is healthy: adopt the
    /// registration and never re-register.
    Adopt,
    /// The live root is this ID's but every WinRT surface reports the shell
    /// record gone: re-register the same identity over the live root to
    /// repair the record. The live root is never unregistered first.
    Repair,
    /// No live root carries this ID at the candidate path: register — a fresh
    /// bootstrap, an interrupted bootstrap, or a recorded registration whose
    /// native root has retired.
    Register,
    /// The state names another root or another registration: refuse with no
    /// effects at all.
    Refuse(&'static str),
}

/// The live native sync-root evidence at a candidate path, proved exactly.
///
/// `CfGetSyncRootInfoByPath` reports the *containing* root for a descendant
/// path, so an identity match alone would "prove" a directory nested inside
/// someone's root. The exact proof additionally matches the root's
/// `SyncRootFileId` against the candidate's own file ID: only a root whose
/// root directory *is* the candidate is ever `RootedAt` it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum NativeRootProof {
    /// No live sync root contains the candidate path.
    Absent,
    /// A live sync root is rooted exactly at the candidate and carries
    /// `identity` as its registration context.
    RootedAt { identity: Vec<u8> },
    /// A live sync root contains the candidate but is rooted at an ancestor;
    /// the candidate is never that root and is never registered over.
    ContainedElsewhere,
}

/// Whether no live sync root is rooted at exactly this directory. A path
/// merely inside another root is **not** a root at that directory — the CFAPI
/// query reports the containing root for descendants — so it counts as
/// retired here and can never block a removal forever; only a root proved
/// rooted at the exact directory is live there. The check compares file IDs
/// from the small fixed-size *basic* query: a foreign root carrying a maximal
/// identity blob can never make it fail.
pub fn native_root_retired_at(path: &std::path::Path) -> CfResult<bool> {
    let Some(root_file_id) =
        crate::ffi::cfapi::sync_root_root_file_id(path).map_err(|code| CfError::Win32 {
            operation: "CfGetSyncRootInfoByPath(CF_SYNC_ROOT_INFO_BASIC)",
            code,
        })?
    else {
        return Ok(true);
    };
    Ok(probe_directory(path)?.file_id != root_file_id)
}

/// The exact native sync-root proof at `path`: the root's own
/// `SyncRootIdentity` plus its `SyncRootFileId` matched against `path`'s own
/// file ID. Never a WinRT lookup and never an enumeration.
///
/// The cheap fixed-size BASIC query decides first whether any root is rooted
/// at this exact directory; only then is the variable-size standard identity
/// fetched at all. A foreign ancestor carrying a legal maximal-size identity
/// can therefore never fail this proof's query (its identity is simply never
/// requested), and a directory merely inside someone's root is classified
/// without reading the identity blob.
pub(crate) fn native_root_proof(path: &std::path::Path) -> CfResult<NativeRootProof> {
    let Some(root_file_id) =
        crate::ffi::cfapi::sync_root_root_file_id_lenient(path).map_err(|code| CfError::Win32 {
            operation: "CfGetSyncRootInfoByPath(CF_SYNC_ROOT_INFO_BASIC)",
            code,
        })?
    else {
        return Ok(NativeRootProof::Absent);
    };
    let handle = crate::ffi::volume::open_query(path, true).map_err(|code| CfError::Win32 {
        operation: "CreateFileW",
        code,
    })?;
    let candidate = crate::ffi::volume::id_info(&handle).map_err(|code| CfError::Win32 {
        operation: "GetFileInformationByHandleEx(FileIdInfo)",
        code,
    })?;
    if candidate.file_id != root_file_id {
        return Ok(NativeRootProof::ContainedElsewhere);
    }
    let Some(root) =
        crate::ffi::cfapi::sync_root_standard_info(path).map_err(|code| CfError::Win32 {
            operation: "CfGetSyncRootInfoByPath(CF_SYNC_ROOT_INFO_STANDARD)",
            code,
        })?
    else {
        // The BASIC query saw a root here a moment ago; one that vanished in
        // between authorizes nothing and is treated as absence.
        return Ok(NativeRootProof::Absent);
    };
    if candidate.file_id == root.root_file_id {
        Ok(NativeRootProof::RootedAt {
            identity: root.identity,
        })
    } else {
        Ok(NativeRootProof::ContainedElsewhere)
    }
}

/// The registration states that need no WinRT shell evidence at all, decided
/// from the recorded path and the exact native proof alone: proven mismatches
/// are refused and a recorded registration whose root has retired registers,
/// exactly as before — recovery of those states never depends on the shell
/// surfaces. `None` means the shell record must decide
/// ([`classify_by_shell`]).
fn classify_proven_registration(
    id: &str,
    path: &std::path::Path,
    recorded: Option<&std::path::Path>,
    proof: &NativeRootProof,
) -> Option<RegistrationAction> {
    // This ID recorded at a *different* root is refused regardless of
    // anything else: the overlap check should have caught it, and the id
    // never rebinds to another root.
    if recorded.is_some_and(|recorded| !same_path(recorded, path)) {
        return Some(RegistrationAction::Refuse(
            "the Windows registration does not match the validated root",
        ));
    }
    match proof {
        // A candidate inside someone else's sync root is never registered
        // over (the CFAPI query reports the containing root for descendants).
        NativeRootProof::ContainedElsewhere => Some(RegistrationAction::Refuse(
            "the root is contained in another sync root",
        )),
        NativeRootProof::RootedAt { identity } if identity == id.as_bytes() => {
            if recorded.is_none() {
                // The live root is exactly this registration's but the record
                // lost its `UserSyncRoots` path: presence is unprovable and
                // teardown could never retire the native root by path. The
                // record is re-asserted here, before any shell consultation —
                // a WinRT surface listing the ID does not make a path-less
                // record adoptable.
                Some(RegistrationAction::Repair)
            } else {
                // The live root's own native identity is the ownership proof;
                // the shell record only decides adopt versus repair.
                None
            }
        }
        // A live root carrying another identity — a replacement or a foreign
        // provider's root — is never registered over.
        NativeRootProof::RootedAt { .. } => Some(RegistrationAction::Refuse(
            "the Windows registration does not match the validated root",
        )),
        // No live root here: a recorded registration whose native root has
        // retired re-registers like an interrupted bootstrap without any
        // shell probe; a fresh candidate needs the shell record to separate
        // an unplaceable known ID from a real bootstrap.
        NativeRootProof::Absent if recorded.is_some() => Some(RegistrationAction::Register),
        NativeRootProof::Absent => None,
    }
}

/// The shell-dependent half of the decision. A root proved native-owned is
/// adopted when any WinRT surface still resolves its record and repaired when
/// every surface reports it gone; an unproven candidate whose ID the shell
/// knows without a registry path is refused exactly as before — adoption is
/// never inferred from the id alone — and an unproven, shell-silent candidate
/// is a plain bootstrap.
fn classify_by_shell(proof: &NativeRootProof, shell: ShellRecord) -> RegistrationAction {
    match (proof, shell) {
        (NativeRootProof::RootedAt { .. }, ShellRecord::Present) => RegistrationAction::Adopt,
        (
            NativeRootProof::RootedAt { .. },
            ShellRecord::PresentWithoutCustomState | ShellRecord::Missing,
        ) => RegistrationAction::Repair,
        (_, ShellRecord::Present | ShellRecord::PresentWithoutCustomState) => {
            RegistrationAction::Refuse("the registered root path is unavailable")
        }
        (_, ShellRecord::Missing) => RegistrationAction::Register,
    }
}

/// Whether the WinRT shell record for `id` resolves — presence only, with
/// every WinRT object dropped inside its own apartment guard. This is the
/// exact probe [`shell_record`] consults; hard failures are errors, never
/// reported as absence.
pub fn sync_root_record_present(id: &str) -> CfResult<bool> {
    crate::ffi::syncroot::sync_root_record_present(id).map_err(|code| CfError::Win32 {
        operation: "StorageProviderSyncRootManager.GetSyncRootInformationForId",
        code,
    })
}

/// The shell-record evidence for one ID. The registry's `UserSyncRoots` value
/// is the authoritative presence surface for packaged roots: WinRT's
/// enumeration and per-ID lookup omit AUMID-tagged registrations even for the
/// provider that created them. The WinRT surfaces remain as a fallback for
/// legacy roots, and hard failures are surfaced, never guessed away.
fn shell_record(id: &str) -> CfResult<ShellRecord> {
    let registry_present = registered_root_path(id)?.is_some();
    let listed = registered_sync_roots()?.iter().any(|root| root.id == id);
    let information_lookup = if listed {
        true
    } else {
        sync_root_record_present(id)?
    };
    let record = ShellRecord::from_surfaces(
        listed || registry_present,
        information_lookup || registry_present,
    );
    if record == ShellRecord::Present {
        let custom_state = crate::ffi::syncroot::recorded_custom_state_name(
            id,
            crate::ffi::syncroot::SYNC_STATUS_PROPERTY_ID,
        )
        .map_err(|code| CfError::Win32 {
            operation: "RegGetValueW(SyncRootManager\\CustomStates)",
            code,
        })?
        .is_some();
        if !custom_state {
            return Ok(ShellRecord::PresentWithoutCustomState);
        }
    }
    Ok(record)
}

/// The volume serial and file ID of the directory a candidate root resolves
/// to right now — the two fields of the admission's [`FileIdentity`] that
/// name the file itself. A path can be retargeted to a different ordinary
/// directory between admission and registration; nothing but these rules that
/// out.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DirectoryIdentity {
    pub volume_serial_number: u64,
    pub file_id: [u8; 16],
}

/// Whether the directory bound under the registration fence is still the
/// file admission validated.
fn same_directory(identity: &FileIdentity, observed: &DirectoryIdentity) -> bool {
    identity.volume_serial_number == observed.volume_serial_number
        && identity.file_id == observed.file_id
}

/// The icon reference the Windows record stores for this ID (the raw
/// REG_EXPAND_SZ text, unexpanded), or `None` when the record carries none.
fn stored_icon(id: &str) -> CfResult<Option<String>> {
    crate::ffi::syncroot::recorded_icon_resource(id).map_err(|code| CfError::Win32 {
        operation: "RegGetValueW(SyncRootManager\\IconResource)",
        code,
    })
}

/// On an otherwise adoptable root the stored record must already carry the
/// icon this registration asserts: a legacy versioned or broken reference is
/// re-registered once so the stable [`ICON_RESOURCE`] reaches Windows; the
/// stable icon stays a no-op. The comparison is against the request's own
/// icon, so a caller asserting a custom icon converges instead of looping.
fn adopt_with_stored_icon(asserted: &str, stored: Option<&str>) -> RegistrationAction {
    if stored == Some(asserted) {
        RegistrationAction::Adopt
    } else {
        RegistrationAction::Repair
    }
}

/// The candidate directory's identity, read through a shared handle (delete
/// sharing allowed): enough to prove the path still names the admitted file
/// for a no-op adoption, without ever contending with another component's
/// delete-denying handle. The delete-denying binding is acquired only when a
/// registration effect will run.
fn probe_directory(path: &std::path::Path) -> CfResult<DirectoryIdentity> {
    let handle = crate::ffi::volume::open_query(path, true).map_err(|code| CfError::Win32 {
        operation: "CreateFileW",
        code,
    })?;
    let id = crate::ffi::volume::id_info(&handle).map_err(|code| CfError::Win32 {
        operation: "GetFileInformationByHandleEx(FileIdInfo)",
        code,
    })?;
    Ok(DirectoryIdentity {
        volume_serial_number: id.volume_serial_number,
        file_id: id.file_id,
    })
}

/// Binds the directory at `path` for one registration effect: an open handle
/// held through the WinRT effect — with delete sharing denied, so the path
/// cannot be renamed or replaced while the registration resolves it — plus
/// the volume serial and file ID the effect revalidates against the
/// admission.
fn bind_directory(
    path: &std::path::Path,
) -> CfResult<(DirectoryIdentity, crate::ffi::handle::OwnedHandle)> {
    let handle = crate::ffi::volume::open_bound(path).map_err(|code| CfError::Win32 {
        operation: "CreateFileW",
        code,
    })?;
    let id = crate::ffi::volume::id_info(&handle).map_err(|code| CfError::Win32 {
        operation: "GetFileInformationByHandleEx(FileIdInfo)",
        code,
    })?;
    Ok((
        DirectoryIdentity {
            volume_serial_number: id.volume_serial_number,
            file_id: id.file_id,
        },
        handle,
    ))
}

/// Build the WinRT registration request for one validated root: the stable ID
/// as identity and context, the DOS/UNC registration path, the frozen policy.
fn registration_request(
    root: &ValidatedRoot,
    user_sid: &str,
    info: &RegistrationInfo,
) -> CfResult<crate::ffi::syncroot::RegistrationRequest> {
    let id = sync_root_id(user_sid, info.connection)?;
    Ok(crate::ffi::syncroot::RegistrationRequest {
        id,
        path: registration_path(&root.final_path).into_owned(),
        provider_guid: HFDRIVE_PROVIDER_GUID,
        display: crate::ffi::syncroot::RootDisplay {
            display_name: info.display_name.clone(),
            icon_resource: info.icon_resource.clone(),
            version: info.version.clone(),
            allow_pinning: true,
        },
        policy: SYNC_POLICY,
    })
}

/// Why a guarded registration produced no effect.
#[derive(Debug)]
pub enum RegisterFailure<E> {
    /// The caller's guard refused inside the registration fence: nothing was
    /// mutated and the caller's reason is returned untouched.
    Guard(E),
    /// A registration failure.
    Windows(CfError),
}

/// Runs the complete registration decision under one fence. The evidence is
/// deliberately taken only after acquisition — a proof carried over from
/// before the fence could name a root that has since been replaced — and the
/// guard remains live through the WinRT registration effect, so another
/// registration or a teardown cannot interleave with a repair. The candidate
/// directory's identity is checked first through a shared handle: a healthy
/// no-op adoption never acquires the delete-denying binding and never
/// contends with another component's delete handle. When an effect will run,
/// the delete-denying binding is acquired, the identity is revalidated under
/// it, and the binding is retained through the WinRT mutation. The WinRT
/// shell surfaces are consulted only where their absence decides adopt versus
/// repair (or bootstrap versus refusal); an otherwise adoptable root is only
/// adopted when its stored record already carries the icon this registration
/// asserts ([`adopt_with_stored_icon`]). The fence wait is unbounded, so the
/// caller's guard runs inside the fence immediately before the WinRT
/// mutation: a revocation during the wait can never produce an effect.
/// A healthy no-op adoption runs none of them: no binding, no guard, no
/// effect. Otherwise the candidate directory is bound first and held through
/// the effect: between the admission and this fence the root could retire and
/// a different ordinary directory take the same path. The caller's guard runs
/// after the registration preparation — which resolves the WinRT folder, a
/// wait that can outlast an account switch — and immediately before the
/// mutation, with the fence and the binding still held.
struct RegistrationHooks<
    Acquire,
    Recorded,
    Native,
    Shell,
    Icon,
    Probe,
    Bind,
    Guard,
    Prepare,
    Register,
> {
    acquire_fence: Acquire,
    registered_path: Recorded,
    native_proof: Native,
    shell: Shell,
    stored_icon: Icon,
    probe_directory: Probe,
    bind_directory: Bind,
    guard: Guard,
    prepare: Prepare,
    register: Register,
}

fn register_with_fence<
    F,
    Binding,
    Prepared,
    E,
    Acquire,
    Recorded,
    Native,
    Shell,
    Icon,
    Probe,
    Bind,
    Guard,
    Prepare,
    Register,
>(
    path: &std::path::Path,
    request: &crate::ffi::syncroot::RegistrationRequest,
    expected: &FileIdentity,
    hooks: RegistrationHooks<
        Acquire,
        Recorded,
        Native,
        Shell,
        Icon,
        Probe,
        Bind,
        Guard,
        Prepare,
        Register,
    >,
) -> Result<RegistrationOutcome, RegisterFailure<E>>
where
    Acquire: FnOnce() -> CfResult<F>,
    Recorded: Fn(&str) -> CfResult<Option<PathBuf>>,
    Native: Fn(&std::path::Path) -> CfResult<NativeRootProof>,
    Shell: FnOnce(&str) -> CfResult<ShellRecord>,
    Icon: FnOnce(&str) -> CfResult<Option<String>>,
    Probe: FnOnce(&std::path::Path) -> CfResult<DirectoryIdentity>,
    Bind: FnOnce(&std::path::Path) -> CfResult<(DirectoryIdentity, Binding)>,
    Guard: FnOnce() -> Result<(), E>,
    Prepare: FnOnce(&crate::ffi::syncroot::RegistrationRequest) -> Result<Prepared, u32>,
    Register: FnOnce(Prepared) -> Result<(), u32>,
{
    let RegistrationHooks {
        acquire_fence,
        registered_path,
        native_proof,
        shell,
        stored_icon,
        probe_directory,
        bind_directory,
        guard,
        prepare,
        register,
    } = hooks;
    let _fence = acquire_fence().map_err(RegisterFailure::Windows)?;
    let id = request.id.as_str();
    if !same_directory(
        expected,
        &probe_directory(path).map_err(RegisterFailure::Windows)?,
    ) {
        return Err(RegisterFailure::Windows(CfError::Precondition(
            "the validated root directory was replaced",
        )));
    }
    let recorded = registered_path(id).map_err(RegisterFailure::Windows)?;
    let proof = native_proof(path).map_err(RegisterFailure::Windows)?;
    let action = match classify_proven_registration(id, path, recorded.as_deref(), &proof) {
        Some(action) => action,
        None => match classify_by_shell(&proof, shell(id).map_err(RegisterFailure::Windows)?) {
            RegistrationAction::Adopt => adopt_with_stored_icon(
                &request.display.icon_resource,
                stored_icon(id)
                    .map_err(RegisterFailure::Windows)?
                    .as_deref(),
            ),
            action => action,
        },
    };
    if let RegistrationAction::Refuse(message) = action {
        tracing::warn!(message, "sync root registration refused");
        return Err(RegisterFailure::Windows(CfError::Precondition(message)));
    }
    if action == RegistrationAction::Adopt {
        // A healthy adoption with identical metadata is a pure no-op: no
        // binding, no guard, no effect, no write.
        return Ok(RegistrationOutcome::AlreadyRegistered);
    }
    let (observed, _bound) = bind_directory(path).map_err(RegisterFailure::Windows)?;
    if !same_directory(expected, &observed) {
        return Err(RegisterFailure::Windows(CfError::Precondition(
            "the validated root directory was replaced",
        )));
    }
    // Preparation resolves the WinRT folder object - a wait that can outlast
    // an account switch - so the caller's admission is revalidated after it
    // and immediately before the mutation, with the fence and the directory
    // binding still held.
    let prepared = prepare(request).map_err(|code| {
        RegisterFailure::Windows(CfError::Win32 {
            operation: "StorageProviderSyncRootManager.Register",
            code,
        })
    })?;
    guard().map_err(RegisterFailure::Guard)?;
    register(prepared).map_err(|code| {
        RegisterFailure::Windows(CfError::Win32 {
            operation: "StorageProviderSyncRootManager.Register",
            code,
        })
    })?;
    Ok(match action {
        RegistrationAction::Repair => RegistrationOutcome::Repaired,
        _ => RegistrationOutcome::Registered,
    })
}

/// Register (or idempotently re-register) a validated root.
///
/// Registration goes through `StorageProviderSyncRootManager` only;
/// `CfRegisterSyncRoot` is never called. An existing registration with the
/// same id and the same Windows-recorded root path whose WinRT shell record
/// is healthy is kept as-is ([`RegistrationOutcome::AlreadyRegistered`]) —
/// this is the provider restart adoption: the durable record and the
/// registration survive, and the same root is never re-registered. Shell
/// health is proven by either WinRT surface — the `GetCurrentSyncRoots`
/// enumeration or the per-ID information lookup — so the documented
/// transient absence of the information lookup right after a successful
/// registration can never by itself trigger a re-registration.
///
/// A **live** root whose native `SyncRootIdentity` is exactly this ID — and
/// whose `SyncRootFileId` is the root's own file ID, never merely a
/// containing root ([`native_root_proof`]) — while every WinRT surface reports
/// the shell record gone is repaired ([`RegistrationOutcome::Repaired`]): the
/// identical registration is re-asserted over the live root to restore the
/// `StorageProviderSyncRootInfo` record and with it Explorer's overlays. This
/// is reachable with or without a Windows record naming the root: reconnect
/// admission accepts the exact native proof when the record is missing
/// entirely ([`sync_root_ownership`]), which is precisely the state where the
/// record must be restored. The live root is never unregistered or replaced
/// first, and the repair takes the same registration fence as every other
/// registration change. Because both surfaces must agree the record is gone,
/// the documented transient lookup absence cannot fire the repair on a
/// healthy root; the worst case is one extra idempotent re-assertion of the
/// identical record and identity, which never disturbs the live root (pinned
/// by `re_registering_over_a_live_same_identity_root_never_disturbs_it`).
///
/// A recorded root for this id at this path whose sync root has retired is a
/// removed registration (the native teardown preserves the WinRT registration
/// record): it is re-registered here, exactly like an interrupted bootstrap,
/// never mistaken for a live registration to adopt. A registration under this
/// id at a *different* root is an error (the overlap check in
/// [`crate::filesystem::validate`] should have refused it), and so is a live
/// root at the path carrying a foreign identity — a replacement or another
/// provider's root is never registered over — and so is an existing
/// registration whose recorded root cannot be read: adoption is never
/// inferred from the id alone.
pub fn register_sync_root(
    root: &ValidatedRoot,
    user_sid: &str,
    info: &RegistrationInfo,
) -> CfResult<RegistrationOutcome> {
    match register_sync_root_guarded(root, user_sid, info, || {
        Ok::<(), std::convert::Infallible>(())
    }) {
        Ok(outcome) => Ok(outcome),
        Err(RegisterFailure::Windows(error)) => Err(error),
        Err(RegisterFailure::Guard(never)) => match never {},
    }
}

/// [`register_sync_root`] with a caller-side guard: the guard runs inside the
/// registration fence immediately before the WinRT mutation (the fence wait
/// is unbounded, so a revocation during the wait must not produce an effect)
/// and never runs for a healthy no-op adoption. A refusal surfaces as
/// [`RegisterFailure::Guard`] with the caller's own reason, untouched, and
/// mutates nothing.
pub fn register_sync_root_guarded<E>(
    root: &ValidatedRoot,
    user_sid: &str,
    info: &RegistrationInfo,
    guard: impl FnOnce() -> Result<(), E>,
) -> Result<RegistrationOutcome, RegisterFailure<E>> {
    let request = registration_request(root, user_sid, info).map_err(RegisterFailure::Windows)?;
    register_with_fence(
        &root.final_path,
        &request,
        &root.identity,
        RegistrationHooks {
            acquire_fence: acquire_registration_fence,
            registered_path: registered_root_path,
            native_proof: native_root_proof,
            shell: shell_record,
            stored_icon,
            probe_directory,
            bind_directory,
            guard,
            prepare: crate::ffi::syncroot::prepare,
            register: crate::ffi::syncroot::register_prepared,
        },
    )
}

/// Unregister the connection's sync root. A missing registration is a
/// success (idempotent teardown).
///
/// Teardown runs the native `CfUnregisterSyncRoot` on the root path Windows
/// recorded at registration — the one **synchronous** removal: it answers
/// only after the cloud-files filter has retired the root, so every effect
/// that follows an unregistration — a presence check or the deletion of the
/// root tree — observes a root that is already gone instead of racing a
/// dying one. The WinRT `StorageProviderSyncRootManager::Unregister` has no
/// such boundary: it drops the registry record first while the filter
/// retires the root later, and a presence check or root deletion in that
/// window can take the process down with an access violation. The call's
/// answer is the settle proof: the only query taken afterwards is the small
/// fixed-size native presence check at `known_root` ([`native_root_retired_at`],
/// which cannot crash on a maximal foreign identity blob), and its answer is
/// returned as this call's retirement proof.
///
/// The exact codes that prove the owned path holds no sync root keep the
/// idempotent not-found handling ([`absent_sync_root`]); every other failure
/// is a real error and is surfaced. Before any path removal, the live root's
/// native identity must equal this registration ID. The per-user native fence
/// is acquired before that proof and held through both retirement steps and
/// the retirement probe; registration takes the same fence, so a same-path
/// replacement cannot slip between proof and removal — and one registered
/// after this call returns can never be misattributed to it. Once native
/// retirement settles — or when only a stale/replaced record remains — the
/// WinRT record is retired strictly by ID, never by the replacement's path.
pub fn unregister_sync_root(
    user_sid: &str,
    connection: ConnectionId,
    known_root: &std::path::Path,
) -> CfResult<bool> {
    Ok(
        unregister_sync_root_if(user_sid, connection, known_root, |_| true)?
            .expect("an unconditional teardown cannot refuse itself"),
    )
}

/// [`unregister_sync_root`] with a teardown precondition, re-checked inside
/// the registration fence immediately before anything is removed: a
/// precondition that stopped holding while the request waited for the fence
/// — an offline root that reappeared, say — refuses the teardown outright
/// (`Ok(None)`) and nothing is retired or unregistered. The caller then
/// reports its own refusal (`PreviewChanged`) instead of tearing down a live
/// root without the live preservation and residue scan it needs.
pub fn unregister_sync_root_if(
    user_sid: &str,
    connection: ConnectionId,
    known_root: &std::path::Path,
    proceed: impl FnMut(Option<bool>) -> bool,
) -> CfResult<Option<bool>> {
    let id = sync_root_id(user_sid, connection)?;
    unregister_with_fence(
        &id,
        known_root,
        UnregistrationHooks {
            acquire_fence: acquire_registration_fence,
            registered_path: registered_root_path,
            ownership: sync_root_ownership_strict,
            unregister_path: crate::ffi::syncroot::unregister,
            retire_id: retire_registration,
            retired_at: native_root_retired_at,
            proceed,
        },
    )
}

/// Runs the complete retirement under one fence. The ownership proof is
/// deliberately taken only after acquisition: a proof carried over from
/// before the fence could name an A that has already been replaced by B.
/// The guard remains live through both native path retirement and ID-scoped
/// WinRT record retirement, including the stale-record-only branch, and the
/// retirement proof at `known_root` is sampled under it — resampling after
/// the fence is released would let a replacement registered in between be
/// misattributed to this removal. The returned proof answers whether the
/// known directory is free of a live sync root.
struct UnregistrationHooks<Acquire, Recorded, Ownership, Unregister, Retire, Retired, Proceed> {
    acquire_fence: Acquire,
    registered_path: Recorded,
    ownership: Ownership,
    unregister_path: Unregister,
    retire_id: Retire,
    retired_at: Retired,
    proceed: Proceed,
}

fn unregister_with_fence<F, Acquire, Recorded, Ownership, Unregister, Retire, Retired, Proceed>(
    id: &str,
    known_root: &std::path::Path,
    hooks: UnregistrationHooks<Acquire, Recorded, Ownership, Unregister, Retire, Retired, Proceed>,
) -> CfResult<Option<bool>>
where
    Acquire: FnOnce() -> CfResult<F>,
    Recorded: Fn(&str) -> CfResult<Option<PathBuf>>,
    Ownership: Fn(&str, &Path) -> CfResult<RegistrationOwnership>,
    Unregister: FnOnce(&Path) -> Result<(), u32>,
    Retire: FnOnce(&str) -> CfResult<()>,
    Retired: FnOnce(&std::path::Path) -> CfResult<bool>,
    Proceed: FnMut(Option<bool>) -> bool,
{
    let UnregistrationHooks {
        acquire_fence,
        registered_path,
        ownership,
        unregister_path,
        retire_id,
        retired_at,
        mut proceed,
    } = hooks;
    let _fence = acquire_fence()?;
    // The caller's teardown precondition is re-checked inside the fence: the
    // fence wait is unbounded and the world can change during it — an offline
    // root can reappear with its volume — and a teardown authorized under a
    // precondition that no longer holds must refuse outright rather than
    // remove a live root without the live checks its caller would have run.
    if !proceed(None) {
        return Ok(None);
    }
    // The recorded path is the primary authority; a native-only state — the
    // record gone while the native root still carries exactly this
    // registration's identity — is authorized by the ownership proof at the
    // connection's known root (its own identity and root file ID), never by
    // the id alone. A foreign or merely-containing root is never torn down.
    let path = match registered_path(id)? {
        Some(path) => path,
        None => known_root.to_path_buf(),
    };
    let ownership = ownership(id, &path)?;
    // The ownership lookup itself spans registry and native queries and can
    // wait — and it is the authority on whether a root is live at the
    // registered directory, whatever spelling the caller saved. The
    // precondition is re-checked against that result: an offline teardown
    // whose absence claim is falsified by live ownership refuses outright,
    // before either retirement effect, and demands a fresh live preview.
    if !proceed(Some(matches!(
        ownership,
        RegistrationOwnership::Owned { .. }
    ))) {
        return Ok(None);
    }
    let settled_at = unregister_proven_root(id, ownership, unregister_path, retire_id)?;
    if settled_at.is_some_and(|root_path| same_path(&root_path, known_root)) {
        // The synchronous native teardown is itself the absence proof for the
        // exact directory it retired — under this fence nothing else can
        // register it — so no query is needed here, including where the
        // packaged query reports an unsupported function instead of absence.
        return Ok(Some(true));
    }
    retired_at(known_root).map(Some)
}

/// Retires only an ID-scoped WinRT record. No path-based CFAPI teardown is
/// involved, so a replacement registration at the same path is untouched.
fn retire_registration(id: &str) -> CfResult<()> {
    crate::ffi::syncroot::unregister_id(id)
        .map(|_| ())
        .map_err(|code| CfError::Win32 {
            operation: "StorageProviderSyncRootManager.Unregister",
            code,
        })
}

/// Applies the ownership decision to teardown. Path removal is available only
/// for `Owned`; stale or replaced records are retired exclusively by ID.
/// Returns the root path whose native teardown settled, when one ran: that
/// settlement is itself the absence proof for that exact directory.
fn unregister_proven_root(
    id: &str,
    ownership: RegistrationOwnership,
    unregister_path: impl FnOnce(&std::path::Path) -> Result<(), u32>,
    retire_id: impl FnOnce(&str) -> CfResult<()>,
) -> CfResult<Option<std::path::PathBuf>> {
    if let RegistrationOwnership::Owned { root_path } = ownership {
        match unregister_path(&root_path) {
            Ok(()) => {}
            Err(code) if absent_sync_root(code) => {}
            Err(code) => {
                return Err(CfError::Win32 {
                    operation: "CfUnregisterSyncRoot",
                    code,
                });
            }
        }
        // Native retirement has settled, so removing this ID's WinRT record
        // cannot race a dying root.
        retire_id(id)?;
        return Ok(Some(root_path));
    }
    // Mismatched means the live root belongs to another ID; Absent means no
    // live root remains. Neither authorizes a path-based unregister.
    retire_id(id)?;
    Ok(None)
}

/// `CfUnregisterSyncRoot` answers for a path that holds no sync root to
/// remove — the exact idempotent-teardown proof, and nothing else:
/// `ERROR_FILE_NOT_FOUND` (2) and `ERROR_PATH_NOT_FOUND` (3) — the recorded
/// root itself is gone, so nothing can be live under it;
/// `ERROR_CLOUD_FILE_NOT_UNDER_SYNC_ROOT` (390) — the documented answer for a
/// sync root never registered at the path; `ERROR_NOT_A_CLOUD_SYNC_ROOT`
/// (405) and `ERROR_ELEMENT_NOT_FOUND` (1168) — the idempotent teardown of a
/// missing registration. Every other answer — a still-connected provider
/// (`ERROR_CLOUD_FILE_INVALID_REQUEST`), an access failure
/// (`ERROR_CLOUD_FILE_ACCESS_DENIED`) — is a real error and is surfaced. The
/// raw `HRESULT_FROM_WIN32` forms are matched as well so no projection
/// normalization detail can turn a proven absence into an error.
fn absent_sync_root(code: u32) -> bool {
    matches!(
        code,
        2 | 3
            | 390
            | 405
            | 1168
            | 0x8007_0002
            | 0x8007_0003
            | 0x8007_0186
            | 0x8007_0195
            | 0x8007_0490
    )
}

/// Checks whether any registered sync root contains `path`, without
/// enumerating other roots or resolving their possibly deleted folders.
pub fn sync_root_registered_at_path(path: &std::path::Path) -> CfResult<bool> {
    crate::ffi::cfapi::sync_root_registered(path).map_err(|code| CfError::Win32 {
        operation: "CfGetSyncRootInfoByPath",
        code,
    })
}

/// Gets one registration by stable ID without resolving its folder object.
pub fn sync_root_info_for_id(id: &str) -> CfResult<Option<StorageProviderSyncRootInfo>> {
    match crate::ffi::syncroot::sync_root_info_for_id(id) {
        Ok(info) => Ok(Some(info)),
        Err(code) if crate::ffi::syncroot::record_absent(code) => Ok(None),
        Err(code) => Err(CfError::Win32 {
            operation: "StorageProviderSyncRootManager.GetSyncRootInformationForId",
            code,
        }),
    }
}

/// Checks one registration by stable ID without resolving its folder object.
/// Presence is proved exactly the way adoption is — Windows' own recorded root
/// for this ID plus the native CFAPI query at that root — never the WinRT
/// information lookup, which can report an existing root absent (it answers
/// `ERROR_ELEMENT_NOT_FOUND` right after a successful registration). A
/// deleted folder therefore cannot crash or block teardown verification: the
/// CFAPI query reports no live root and the check is false.
pub fn sync_root_registered(user_sid: &str, connection: ConnectionId) -> CfResult<bool> {
    let id = sync_root_id(user_sid, connection)?;
    let Some(path) = registered_root_path(&id)? else {
        return Ok(false);
    };
    Ok(matches!(
        sync_root_ownership(&id, &path)?,
        RegistrationOwnership::Owned { .. }
    ))
}

/// All sync roots registered with Windows (any provider), by stable ID only;
/// no registered folder is ever resolved. Overlap validation never enumerates
/// roots — see [`sync_root_ownership`].
pub fn registered_sync_roots() -> CfResult<Vec<RegisteredRoot>> {
    let roots = crate::ffi::syncroot::current_roots().map_err(|code| CfError::Win32 {
        operation: "StorageProviderSyncRootManager.GetCurrentSyncRoots",
        code,
    })?;
    Ok(roots
        .into_iter()
        .map(|root| RegisteredRoot { id: root.id })
        .collect())
}

/// The HF Drive registration recorded at exactly `path`, if any. Only our own
/// IDs are considered; foreign providers' roots are never inspected or
/// resolved. The recorded path is returned without opening the folder object.
pub fn registered_hfdrive_root_at_path(
    path: &std::path::Path,
) -> CfResult<Option<(String, std::path::PathBuf)>> {
    for root in registered_sync_roots()? {
        if !root.id.starts_with("HFDrive!") {
            continue;
        }
        if let Some(recorded) = registered_root_path(&root.id)?
            && same_path(&recorded, path)
        {
            return Ok(Some((root.id, recorded)));
        }
    }
    Ok(None)
}

/// The root Windows recorded for this ID under the current user's SID.
/// This never opens the registration's WinRT folder.
fn registered_root_path(id: &str) -> CfResult<Option<PathBuf>> {
    let sid = crate::ffi::token::current_process_user_sid()
        .map_err(|error| CfError::Win32 {
            operation: "GetTokenInformation(TokenUser)",
            code: crate::ffi::error_code(&error),
        })?
        .to_string()
        .ok_or(CfError::Precondition(
            "the current Windows user SID is unavailable",
        ))?;
    crate::ffi::syncroot::recorded_root_path(id, &sid).map_err(|code| CfError::Win32 {
        operation: "RegGetValueW(SyncRootManager\\UserSyncRoots)",
        code,
    })
}

/// `StorageFolder.GetFolderFromPathAsync` rejects extended `\\?\` paths.
/// Keep the validated extended path for identity/CFAPI, but register the
/// equivalent ordinary DOS or UNC path through WinRT.
fn registration_path(path: &std::path::Path) -> Cow<'_, std::path::Path> {
    let Some(text) = path.to_str() else {
        return Cow::Borrowed(path);
    };
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return Cow::Owned(std::path::PathBuf::from(format!(r"\\{rest}")));
    }
    if let Some(rest) = text.strip_prefix(r"\\?\") {
        return Cow::Borrowed(std::path::Path::new(rest));
    }
    Cow::Borrowed(path)
}

pub(crate) fn same_path(a: &std::path::Path, b: &std::path::Path) -> bool {
    let a = registration_path(a);
    let b = registration_path(b);
    let a_owned = a.to_string_lossy();
    let b_owned = b.to_string_lossy();
    // Slash direction is not a spelling difference on Windows: `C:/Sync/Drive`
    // and `C:\Sync\Drive` name the same directory, and the fenced teardown
    // must recognize its own settled retirement under either spelling.
    let a = a_owned
        .trim_end_matches(['\\', '/'])
        .replace('/', "\\")
        .replace("\\\\", "\\");
    let b = b_owned
        .trim_end_matches(['\\', '/'])
        .replace('/', "\\")
        .replace("\\\\", "\\");
    crate::filesystem::names::windows_case_equivalent(&a, &b)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestFence<'a>(&'a std::cell::Cell<bool>);

    impl Drop for TestFence<'_> {
        fn drop(&mut self) {
            self.0.set(false);
        }
    }

    #[test]
    fn provider_guid_is_frozen() {
        assert_eq!(
            HFDRIVE_PROVIDER_GUID.to_string(),
            "f727443d-0db5-4746-a08f-16afb2d2f289"
        );
    }

    #[test]
    fn icon_resource_is_frozen_to_a_stable_system_reference() {
        // Frozen contract: the Explorer icon must survive application
        // upgrades and relocations, so it names a system file — never an
        // application binary whose versioned install folder dies on upgrade.
        assert_eq!(ICON_RESOURCE, "%SystemRoot%\\system32\\shell32.dll,3");
    }

    #[test]
    fn icon_resource_resolves_to_a_real_system_icon() {
        use std::os::windows::ffi::OsStrExt;
        // The exact resolution Windows performs on the stored REG_EXPAND_SZ
        // value: `%SystemRoot%` is expanded, then the referenced icon is
        // loaded from the named file. (The `@{...}` indirect-string form is
        // no icon grammar — `SHLoadIndirectString` extracts text resources
        // and answers E_FAIL on it — which is why the reference stays plain.)
        let expanded = ICON_RESOURCE.replacen(
            "%SystemRoot%",
            &std::env::var("SystemRoot").expect("SystemRoot is set on Windows"),
            1,
        );
        let (file, index) = expanded
            .rsplit_once(',')
            .expect("an icon reference names <file>,<index>");
        let index: i32 = index.parse().expect("the icon index is a number");
        let file_wide: Vec<u16> = std::ffi::OsStr::new(file)
            .encode_wide()
            .chain(Some(0))
            .collect();
        let mut icon = windows::Win32::UI::WindowsAndMessaging::HICON::default();
        // SAFETY: `file_wide` is a NUL-terminated system path and `icon` is
        // the single output handle the count is bounded to.
        let count = unsafe {
            windows::Win32::UI::Shell::ExtractIconExW(
                windows::core::PCWSTR(file_wide.as_ptr()),
                index,
                None,
                Some(&mut icon as *mut _),
                1,
            )
        };
        assert!(count >= 1, "the icon reference names a real icon");
        // SAFETY: the handle is the one produced by the extraction above.
        unsafe { windows::Win32::UI::WindowsAndMessaging::DestroyIcon(icon) }
            .expect("the extracted icon handle is destroyed");
        // The shell's string pipeline accepts the reference form: an
        // indirect string passes plain icon references through unchanged.
        let source: Vec<u16> = std::ffi::OsStr::new(ICON_RESOURCE)
            .encode_wide()
            .chain(Some(0))
            .collect();
        let mut out = [0u16; 260];
        // SAFETY: terminated input and a writable output buffer.
        let resolved = unsafe {
            windows::Win32::UI::Shell::SHLoadIndirectString(
                windows::core::PCWSTR(source.as_ptr()),
                &mut out,
                None,
            )
        };
        assert!(resolved.is_ok(), "the shell resolves the reference");
    }

    #[test]
    fn sync_root_id_format_and_bounds() {
        let connection = ConnectionId::new();
        let id = sync_root_id("S-1-5-21-1-2-3-1001", connection).unwrap();
        assert_eq!(id, format!("HFDrive!S-1-5-21-1-2-3-1001!{connection}"));
        assert!(id.len() <= SYNC_ROOT_ID_MAX_LEN);
        // Overlong ids are rejected, not truncated or asserted away.
        let long_sid = format!("S-1-5-21-{}", "1".repeat(200));
        assert!(matches!(
            sync_root_id(&long_sid, connection),
            Err(CfError::SyncRootIdTooLong { .. })
        ));
        assert!(sync_root_id("", connection).is_err());
        assert!(sync_root_id("bad!sid", connection).is_err());
    }

    #[test]
    fn policy_is_frozen_to_the_supported_combination() {
        assert_eq!(SYNC_POLICY.hydration, HydrationPolicy::Partial);
        assert_eq!(SYNC_POLICY.hydration_modifiers, HydrationModifiers::None);
        assert_eq!(SYNC_POLICY.population, PopulationPolicy::Full);
        assert_eq!(SYNC_POLICY.hardlinks, HardlinkPolicy::None);
    }

    #[test]
    fn registration_path_uses_winrt_compatible_dos_and_unc_paths() {
        assert_eq!(
            registration_path(std::path::Path::new(r"\\?\F:\Data\Root")).as_ref(),
            std::path::Path::new(r"F:\Data\Root")
        );
        assert_eq!(
            registration_path(std::path::Path::new(r"\\?\UNC\server\share\Root")).as_ref(),
            std::path::Path::new(r"\\server\share\Root")
        );
        assert_eq!(
            registration_path(std::path::Path::new(r"F:\Data\Root")).as_ref(),
            std::path::Path::new(r"F:\Data\Root")
        );
    }

    #[test]
    fn reconnect_adopts_the_same_dos_or_unc_root_without_re_registering() {
        for (registered, candidate) in [
            (r"F:\Data\Root", r"\\?\F:\Data\Root"),
            (r"f:\data\ROOT\", r"\\?\F:\Data\Root"),
            (r"\\server\share\Root", r"\\?\UNC\server\share\Root"),
        ] {
            assert!(same_path(
                std::path::Path::new(registered),
                std::path::Path::new(candidate),
            ));
        }
        assert!(!same_path(
            std::path::Path::new(r"F:\Data\Root2"),
            std::path::Path::new(r"\\?\F:\Data\Root"),
        ));
        assert!(!same_path(
            std::path::Path::new(r"\\server\other\Root"),
            std::path::Path::new(r"\\?\UNC\server\share\Root"),
        ));
    }

    #[test]
    fn stale_unregister_retry_retires_a_without_touching_replacement_b() {
        let user_sid = "S-1-5-21-1-2-3-1001";
        let a = sync_root_id(
            user_sid,
            ConnectionId::from_uuid(uuid::Uuid::from_bytes([1; 16])).unwrap(),
        )
        .unwrap();
        let b = sync_root_id(
            user_sid,
            ConnectionId::from_uuid(uuid::Uuid::from_bytes([2; 16])).unwrap(),
        )
        .unwrap();
        let path = PathBuf::from(r"F:\Data\SameRoot");

        // A's first native unregister retired its live root, but interruption
        // left A's WinRT record. B then registered the same path with B's
        // context. A's stale retry must classify the live root as B's.
        let ownership =
            classify_sync_root_ownership(&a, &path, Some(path.clone()), Some(b.as_bytes()));
        assert_eq!(ownership, RegistrationOwnership::Mismatched);

        let live_owner = std::cell::Cell::new(Some(b.as_str()));
        let path_unregisters = std::cell::Cell::new(0);
        let retired_ids = std::cell::RefCell::new(Vec::new());
        unregister_proven_root(
            &a,
            ownership,
            |_| {
                path_unregisters.set(path_unregisters.get() + 1);
                live_owner.set(None);
                Ok(())
            },
            |id| {
                retired_ids.borrow_mut().push(id.to_owned());
                Ok(())
            },
        )
        .unwrap();

        assert_eq!(path_unregisters.get(), 0, "B's path was never removed");
        assert_eq!(live_owner.get(), Some(b.as_str()), "B remains live");
        assert_eq!(retired_ids.into_inner(), vec![a], "only stale A retired");
    }

    #[test]
    fn replacement_after_stale_identity_proof_is_not_unregistered() {
        let user_sid = "S-1-5-21-1-2-3-1001";
        let a = sync_root_id(
            user_sid,
            ConnectionId::from_uuid(uuid::Uuid::from_bytes([3; 16])).unwrap(),
        )
        .unwrap();
        let b = sync_root_id(
            user_sid,
            ConnectionId::from_uuid(uuid::Uuid::from_bytes([4; 16])).unwrap(),
        )
        .unwrap();
        let path = PathBuf::from(r"F:\Data\SameRoot");
        let live_owner = std::cell::Cell::new(Some(a.as_str()));

        // This is A's proof before the old race window. It must not authorize
        // anything after B completes a registration at the same path.
        let stale = classify_sync_root_ownership(
            &a,
            &path,
            Some(path.clone()),
            live_owner.get().map(str::as_bytes),
        );
        assert_eq!(
            stale,
            RegistrationOwnership::Owned {
                root_path: path.clone()
            }
        );

        let fence_held = std::cell::Cell::new(false);
        let path_unregisters = std::cell::Cell::new(0);
        let retired_ids = std::cell::RefCell::new(Vec::new());
        let retired = unregister_with_fence(
            &a,
            &path,
            UnregistrationHooks {
                acquire_fence: || {
                    assert!(!fence_held.get());
                    // B wins the registration fence while A is paused after its
                    // stale proof, then releases it before A resumes retirement.
                    fence_held.set(true);
                    live_owner.set(Some(b.as_str()));
                    fence_held.set(false);
                    fence_held.set(true);
                    Ok(TestFence(&fence_held))
                },
                registered_path: |id: &str| {
                    assert!(fence_held.get(), "record lookup is fenced");
                    assert_eq!(id, a);
                    Ok(Some(path.clone()))
                },
                ownership: |id: &str, queried: &Path| {
                    assert!(fence_held.get(), "live identity proof is fenced");
                    assert_eq!(id, a);
                    assert_eq!(queried, path);
                    Ok(classify_sync_root_ownership(
                        id,
                        queried,
                        Some(path.clone()),
                        live_owner.get().map(str::as_bytes),
                    ))
                },
                unregister_path: |_: &Path| {
                    assert!(fence_held.get());
                    path_unregisters.set(path_unregisters.get() + 1);
                    live_owner.set(None);
                    Ok(())
                },
                retire_id: |id: &str| {
                    assert!(fence_held.get(), "ID record retirement is fenced");
                    retired_ids.borrow_mut().push(id.to_owned());
                    Ok(())
                },
                retired_at: |queried: &Path| {
                    assert!(fence_held.get(), "the retirement proof is fenced");
                    assert_eq!(queried, path);
                    Ok(live_owner.get().is_none())
                },
                proceed: |_| true,
            },
        )
        .unwrap()
        .expect("the unconditional teardown runs");

        assert_eq!(path_unregisters.get(), 0, "A never unregisters B by path");
        assert_eq!(live_owner.get(), Some(b.as_str()), "B remains registered");
        assert_eq!(retired_ids.into_inner(), vec![a], "only A's record retires");
        assert!(!retired, "B's live root is never misread as A's retirement");
        assert!(!fence_held.get(), "the fence is released on return");
    }

    #[test]
    fn owned_native_and_record_retirement_share_one_fence() {
        let id = "HFDrive!S-1-5-21-1-2-3-1001!owned-teardown";
        let path = PathBuf::from(r"F:\Data\OwnedRoot");
        let fence_held = std::cell::Cell::new(false);
        let live = std::cell::Cell::new(true);
        let path_unregisters = std::cell::Cell::new(0);
        let retired_ids = std::cell::RefCell::new(Vec::new());

        let retired = unregister_with_fence(
            id,
            &path,
            UnregistrationHooks {
                acquire_fence: || {
                    assert!(!fence_held.get());
                    fence_held.set(true);
                    Ok(TestFence(&fence_held))
                },
                registered_path: |_: &str| {
                    assert!(fence_held.get());
                    Ok(Some(path.clone()))
                },
                ownership: |expected: &str, queried: &Path| {
                    assert!(fence_held.get());
                    Ok(classify_sync_root_ownership(
                        expected,
                        queried,
                        Some(path.clone()),
                        live.get().then_some(expected.as_bytes()),
                    ))
                },
                unregister_path: |recorded: &Path| {
                    assert!(fence_held.get(), "native path retirement is fenced");
                    assert_eq!(recorded, path);
                    path_unregisters.set(path_unregisters.get() + 1);
                    live.set(false);
                    Ok(())
                },
                retire_id: |retired: &str| {
                    assert!(fence_held.get(), "ID record retirement is fenced");
                    retired_ids.borrow_mut().push(retired.to_owned());
                    Ok(())
                },
                retired_at: |queried: &Path| {
                    assert!(fence_held.get(), "the retirement proof is fenced");
                    assert_eq!(queried, path);
                    Ok(!live.get())
                },
                proceed: |_| true,
            },
        )
        .unwrap()
        .expect("the unconditional teardown runs");

        assert_eq!(path_unregisters.get(), 1);
        assert!(!live.get());
        assert!(retired, "the fenced proof reports the root retired");
        assert_eq!(retired_ids.into_inner(), vec![id]);
        assert!(!fence_held.get(), "both steps finish before fence release");
    }

    #[test]
    fn a_native_only_owned_root_is_retired_by_the_settled_teardown() {
        // The WinRT record is gone while the native root still carries this
        // registration's identity: the fenced teardown retires the owned root
        // through the exact ownership proof at the connection's known root —
        // a repeated unlink must never leave the owned registration behind —
        // and the settled teardown is itself the absence proof, so no probe
        // is consulted (and none may turn an unsupported query into
        // "retired").
        let id = "HFDrive!S-1-5-21-1-2-3-1001!native-only";
        let path = PathBuf::from(r"F:\Data\NativeOnly");
        let fence_held = std::cell::Cell::new(false);
        let live = std::cell::Cell::new(true);
        let path_unregisters = std::cell::Cell::new(0);
        let retired_ids = std::cell::RefCell::new(Vec::new());
        let probes = std::cell::Cell::new(0);

        let retired = unregister_with_fence(
            id,
            &path,
            UnregistrationHooks {
                acquire_fence: || {
                    fence_held.set(true);
                    Ok(TestFence(&fence_held))
                },
                registered_path: |_: &str| {
                    assert!(fence_held.get(), "the record lookup is fenced");
                    Ok(None)
                },
                ownership: |expected: &str, queried: &Path| {
                    assert!(fence_held.get(), "the ownership proof is fenced");
                    assert_eq!(queried, path);
                    Ok(classify_sync_root_ownership(
                        expected,
                        queried,
                        None,
                        live.get().then_some(expected.as_bytes()),
                    ))
                },
                unregister_path: |recorded: &Path| {
                    assert!(fence_held.get(), "native path retirement is fenced");
                    assert_eq!(recorded, path);
                    path_unregisters.set(path_unregisters.get() + 1);
                    live.set(false);
                    Ok(())
                },
                retire_id: |retired: &str| {
                    assert!(fence_held.get(), "ID record retirement is fenced");
                    retired_ids.borrow_mut().push(retired.to_owned());
                    Ok(())
                },
                retired_at: |_: &Path| {
                    probes.set(probes.get() + 1);
                    Ok(false)
                },
                proceed: |_| true,
            },
        )
        .unwrap()
        .expect("the unconditional teardown runs");

        assert!(retired, "the settled teardown is its own absence proof");
        assert_eq!(
            path_unregisters.get(),
            1,
            "the owned root is retired by path even without a record"
        );
        assert_eq!(probes.get(), 0, "no probe follows a settled teardown");
        assert_eq!(retired_ids.into_inner(), vec![id]);
    }

    #[test]
    fn a_foreign_root_without_a_record_is_never_torn_down() {
        // No WinRT record and a live root carrying another identity at the
        // known root: nothing authorizes a path teardown — the foreign root
        // is untouched, only this ID's record retires, and the fenced proof
        // reports the directory still live (blocking durable removal).
        let id = "HFDrive!S-1-5-21-1-2-3-1001!foreign-only";
        let foreign = "HFDrive!S-1-5-21-1-2-3-1001!someone-else";
        let path = PathBuf::from(r"F:\Data\ForeignOnly");
        let fence_held = std::cell::Cell::new(false);
        let path_unregisters = std::cell::Cell::new(0);
        let retired_ids = std::cell::RefCell::new(Vec::new());

        let retired = unregister_with_fence(
            id,
            &path,
            UnregistrationHooks {
                acquire_fence: || {
                    fence_held.set(true);
                    Ok(TestFence(&fence_held))
                },
                registered_path: |_: &str| Ok(None),
                ownership: |expected: &str, queried: &Path| {
                    Ok(classify_sync_root_ownership(
                        expected,
                        queried,
                        None,
                        Some(foreign.as_bytes()),
                    ))
                },
                unregister_path: |_: &Path| {
                    path_unregisters.set(path_unregisters.get() + 1);
                    Ok(())
                },
                retire_id: |retired: &str| {
                    retired_ids.borrow_mut().push(retired.to_owned());
                    Ok(())
                },
                retired_at: |queried: &Path| {
                    assert!(fence_held.get(), "the retirement proof is fenced");
                    assert_eq!(queried, path);
                    Ok(false)
                },
                proceed: |_| true,
            },
        )
        .unwrap()
        .expect("the unconditional teardown runs");

        assert!(!retired, "the foreign root is live at the known root");
        assert_eq!(
            path_unregisters.get(),
            0,
            "a foreign root is never unregistered"
        );
        assert_eq!(
            retired_ids.into_inner(),
            vec![id],
            "only the ID record retires"
        );
    }

    #[test]
    fn a_teardown_precondition_is_rechecked_inside_the_fence() {
        // The fence wait is unbounded: an offline root can reappear with its
        // volume while the request waits. A precondition that stopped holding
        // refuses the teardown outright — nothing is removed and nothing is
        // retired — so the caller reports a fresh preview instead of tearing
        // down a live root without its live preservation and residue scan.
        let id = "HFDrive!S-1-5-21-1-2-3-1001!precondition";
        let path = PathBuf::from(r"F:\Data\Reappeared");
        let fence_held = std::cell::Cell::new(false);
        let path_unregisters = std::cell::Cell::new(0);
        let retired_ids = std::cell::RefCell::new(Vec::new());

        let outcome = unregister_with_fence(
            id,
            &path,
            UnregistrationHooks {
                acquire_fence: || {
                    fence_held.set(true);
                    Ok(TestFence(&fence_held))
                },
                registered_path: |_: &str| {
                    assert!(fence_held.get(), "the record lookup is fenced");
                    Ok(Some(path.clone()))
                },
                ownership: |expected: &str, queried: &Path| {
                    assert!(fence_held.get(), "the ownership proof is fenced");
                    assert_eq!(queried, path);
                    Ok(classify_sync_root_ownership(
                        expected,
                        queried,
                        Some(path.clone()),
                        Some(expected.as_bytes()),
                    ))
                },
                unregister_path: |_: &Path| {
                    path_unregisters.set(path_unregisters.get() + 1);
                    Ok(())
                },
                retire_id: |retired: &str| {
                    retired_ids.borrow_mut().push(retired.to_owned());
                    Ok(())
                },
                retired_at: |_: &Path| {
                    panic!("a refused teardown never probes retirement");
                },
                proceed: |owned: Option<bool>| {
                    // The precondition is checked twice inside the fence: before
                    // the lookup (the saved spelling) and against the lookup's
                    // own answer (the registered directory, whatever spelling).
                    assert!(
                        fence_held.get(),
                        "the precondition is rechecked inside the fence"
                    );
                    match owned {
                        // The pre-lookup check: the saved spelling is gone.
                        None => true,
                        // The lookup reports the root live at the registered
                        // directory: the absence claim is falsified and the
                        // teardown refuses.
                        Some(live) => {
                            assert!(live, "the lookup answers live ownership");
                            false
                        }
                    }
                },
            },
        )
        .unwrap();

        assert_eq!(outcome, None, "the refused teardown reports no retirement");
        assert_eq!(path_unregisters.get(), 0, "nothing is unregistered");
        assert!(retired_ids.borrow().is_empty(), "no record is retired");
    }

    fn test_request(id: &str, path: &Path) -> crate::ffi::syncroot::RegistrationRequest {
        crate::ffi::syncroot::RegistrationRequest {
            id: id.to_owned(),
            path: path.to_path_buf(),
            provider_guid: HFDRIVE_PROVIDER_GUID,
            display: crate::ffi::syncroot::RootDisplay {
                display_name: "HF Drive registration test".to_owned(),
                icon_resource: ICON_RESOURCE.to_owned(),
                version: "0.1.0".to_owned(),
                allow_pinning: true,
            },
            policy: SYNC_POLICY,
        }
    }

    fn owned_proof(id: &str) -> NativeRootProof {
        NativeRootProof::RootedAt {
            identity: id.as_bytes().to_vec(),
        }
    }

    type CapturedRegistration = (
        Result<RegistrationOutcome, CfError>,
        Option<Option<PathBuf>>,
        Option<ShellRecord>,
        Option<Option<String>>,
    );

    /// Runs the real unforced registration decision, capturing the three
    /// observations the decision itself consumed — the recorded path, the
    /// shell probe and the stored icon — from inside its fence. A probe taken
    /// before the call can disagree with what the decision saw; only the
    /// captured evidence is a race-free basis for an outcome expectation.
    fn register_capturing_evidence(
        root: &ValidatedRoot,
        user_sid: &str,
        info: &RegistrationInfo,
    ) -> CapturedRegistration {
        let request = registration_request(root, user_sid, info).expect("the request builds");
        let recorded_seen = std::cell::Cell::new(None);
        let shell_seen = std::cell::Cell::new(None);
        let icon_seen = std::cell::Cell::new(None);
        let outcome = register_with_fence(
            &root.final_path,
            &request,
            &root.identity,
            RegistrationHooks {
                acquire_fence: acquire_registration_fence,
                registered_path: |queried: &str| {
                    let recorded = registered_root_path(queried)?;
                    recorded_seen.set(Some(recorded.clone()));
                    Ok(recorded)
                },
                native_proof: native_root_proof,
                shell: |queried: &str| {
                    let record = shell_record(queried)?;
                    shell_seen.set(Some(record));
                    Ok(record)
                },
                stored_icon: |queried: &str| {
                    let icon = stored_icon(queried)?;
                    icon_seen.set(Some(icon.clone()));
                    Ok(icon)
                },
                probe_directory,
                bind_directory,
                guard: || Ok::<(), std::convert::Infallible>(()),
                prepare: crate::ffi::syncroot::prepare,
                register: crate::ffi::syncroot::register_prepared,
            },
        );
        (
            outcome.map_err(|failure| match failure {
                RegisterFailure::Windows(error) => error,
                RegisterFailure::Guard(never) => match never {},
            }),
            recorded_seen.into_inner(),
            shell_seen.into_inner(),
            icon_seen.into_inner(),
        )
    }

    fn test_identity() -> FileIdentity {
        FileIdentity {
            volume_serial_number: 7,
            file_id: [9; 16],
            link_count: 1,
            attributes: 0x10,
            reparse_tag: 0,
        }
    }

    /// Runs the fenced registration decision over one fixed evidence state
    /// whose stored record already carries the asserted icon (the adoptable
    /// shape).
    fn run_registration(
        id: &str,
        path: &Path,
        recorded: Option<PathBuf>,
        proof: NativeRootProof,
        shell: ShellRecord,
    ) -> (Result<RegistrationOutcome, CfError>, usize) {
        run_registration_with_icon(
            id,
            path,
            recorded,
            proof,
            shell,
            Some(ICON_RESOURCE.to_owned()),
        )
    }

    /// The same decision with an explicit stored icon reference: an otherwise
    /// adoptable root whose record carries a legacy or broken icon is
    /// re-registered once so the asserted icon reaches Windows. Every closure
    /// asserts the fence is held while it runs; the return carries the outcome
    /// and how many times the register effect fired.
    fn run_registration_with_icon(
        id: &str,
        path: &Path,
        recorded: Option<PathBuf>,
        proof: NativeRootProof,
        shell: ShellRecord,
        icon: Option<String>,
    ) -> (Result<RegistrationOutcome, CfError>, usize) {
        let request = test_request(id, path);
        let expected = test_identity();
        let fence_held = std::cell::Cell::new(false);
        let registers = std::cell::Cell::new(0);
        let outcome = register_with_fence(
            path,
            &request,
            &expected,
            RegistrationHooks {
                acquire_fence: || {
                    assert!(!fence_held.get());
                    fence_held.set(true);
                    Ok(TestFence(&fence_held))
                },
                registered_path: |queried: &str| {
                    assert!(fence_held.get(), "the record lookup is fenced");
                    assert_eq!(queried, id);
                    Ok(recorded.clone())
                },
                native_proof: |queried: &Path| {
                    assert!(fence_held.get(), "the native proof is fenced");
                    assert_eq!(queried, path);
                    Ok(proof.clone())
                },
                shell: |queried: &str| {
                    assert!(fence_held.get(), "the shell evidence is fenced");
                    assert_eq!(queried, id);
                    Ok(shell)
                },
                stored_icon: |queried: &str| {
                    assert!(fence_held.get(), "the stored icon is read under the fence");
                    assert_eq!(queried, id);
                    Ok(icon.clone())
                },
                probe_directory: |queried: &Path| {
                    assert!(fence_held.get(), "the directory probe is fenced");
                    assert_eq!(queried, path);
                    Ok(DirectoryIdentity {
                        volume_serial_number: expected.volume_serial_number,
                        file_id: expected.file_id,
                    })
                },
                bind_directory: |queried: &Path| {
                    assert!(fence_held.get(), "the directory binding is fenced");
                    assert_eq!(queried, path);
                    Ok((
                        DirectoryIdentity {
                            volume_serial_number: expected.volume_serial_number,
                            file_id: expected.file_id,
                        },
                        (),
                    ))
                },
                guard: || Ok::<(), ()>(()),
                prepare: |_: &crate::ffi::syncroot::RegistrationRequest| Ok(()),
                register: |_| {
                    assert!(fence_held.get(), "the registration effect is fenced");
                    assert_eq!(request.id, id, "the effect re-registers this identity");
                    registers.set(registers.get() + 1);
                    Ok(())
                },
            },
        );
        assert!(!fence_held.get(), "the fence is released on return");
        (
            outcome.map_err(|failure| match failure {
                RegisterFailure::Windows(error) => error,
                RegisterFailure::Guard(()) => panic!("the guard must not fire"),
            }),
            registers.get(),
        )
    }

    #[test]
    fn native_owned_root_with_missing_shell_record_is_repaired() {
        let id = "HFDrive!S-1-5-21-1-2-3-1001!repair";
        let path = PathBuf::from(r"F:\Data\Root");
        // Windows still records the path and the live root is exactly this
        // registration's root, while every WinRT surface reports the shell
        // record gone: the identical registration is re-asserted over the
        // live root — nothing is unregistered first.
        let (outcome, registers) = run_registration(
            id,
            &path,
            Some(path.clone()),
            owned_proof(id),
            ShellRecord::Missing,
        );
        assert_eq!(outcome.unwrap(), RegistrationOutcome::Repaired);
        assert_eq!(
            registers, 1,
            "the shell record is repaired by re-registering"
        );
        // The same repair is reachable when the Windows record is missing
        // entirely: reconnect admission accepts the exact native proof and
        // the repair restores the record.
        let (outcome, registers) =
            run_registration(id, &path, None, owned_proof(id), ShellRecord::Missing);
        assert_eq!(outcome.unwrap(), RegistrationOutcome::Repaired);
        assert_eq!(registers, 1);
    }

    #[test]
    fn transient_shell_lookup_absence_adopts_without_re_registering() {
        let id = "HFDrive!S-1-5-21-1-2-3-1001!transient";
        let path = PathBuf::from(r"F:\Data\Root");
        assert_eq!(
            ShellRecord::from_surfaces(false, false),
            ShellRecord::Missing
        );
        // The documented transient: one WinRT surface reports the record
        // absent right after a successful registration. That proves nothing,
        // so the same root is adopted — a restart never blindly re-registers.
        for (listed, information_lookup) in [(true, false), (false, true)] {
            let shell = ShellRecord::from_surfaces(listed, information_lookup);
            assert_eq!(shell, ShellRecord::Present);
            let (outcome, registers) =
                run_registration(id, &path, Some(path.clone()), owned_proof(id), shell);
            assert_eq!(outcome.unwrap(), RegistrationOutcome::AlreadyRegistered);
            assert_eq!(
                registers, 0,
                "a transient lookup absence never re-registers"
            );
        }
    }
    #[test]
    fn missing_custom_state_definition_repairs_the_owned_root_once() {
        let id = "HFDrive!S-1-5-21-1-2-3-1001!custom-state";
        let path = PathBuf::from(r"F:\Data\Root");
        let (outcome, registers) = run_registration(
            id,
            &path,
            Some(path.clone()),
            owned_proof(id),
            ShellRecord::PresentWithoutCustomState,
        );
        assert_eq!(outcome.unwrap(), RegistrationOutcome::Repaired);
        assert_eq!(
            registers, 1,
            "the definition gap is repaired by re-registering"
        );
    }

    #[test]
    fn same_root_adoption_keeps_the_registration() {
        let id = "HFDrive!S-1-5-21-1-2-3-1001!adopt";
        // The registry records the ordinary DOS path while the validated root
        // is the canonical extended one; adoption compares them equivalent.
        let recorded = PathBuf::from(r"F:\Data\Root");
        let candidate = PathBuf::from(r"\\?\F:\Data\Root");
        let (outcome, registers) = run_registration(
            id,
            &candidate,
            Some(recorded),
            owned_proof(id),
            ShellRecord::Present,
        );
        assert_eq!(outcome.unwrap(), RegistrationOutcome::AlreadyRegistered);
        assert_eq!(registers, 0, "the same root is never re-registered");
    }

    #[test]
    fn mismatched_or_foreign_roots_are_refused_without_effects() {
        let id = "HFDrive!S-1-5-21-1-2-3-1001!a";
        let other = "HFDrive!S-1-5-21-1-2-3-1001!b";
        let path = PathBuf::from(r"F:\Data\SameRoot");
        // A replacement's live identity at the recorded path is refused even
        // with the shell record missing: never registered over.
        let (outcome, registers) = run_registration(
            id,
            &path,
            Some(path.clone()),
            owned_proof(other),
            ShellRecord::Missing,
        );
        assert!(matches!(outcome, Err(CfError::Precondition(_))));
        assert_eq!(registers, 0);
        // A foreign live root carrying no identity at all is refused too.
        let (outcome, registers) = run_registration(
            id,
            &path,
            None,
            NativeRootProof::RootedAt {
                identity: Vec::new(),
            },
            ShellRecord::Missing,
        );
        assert!(matches!(outcome, Err(CfError::Precondition(_))));
        assert_eq!(registers, 0);
        // This ID recorded at a different root is refused exactly as before.
        let elsewhere = PathBuf::from(r"F:\Data\Elsewhere");
        let (outcome, registers) = run_registration(
            id,
            &path,
            Some(elsewhere),
            owned_proof(id),
            ShellRecord::Missing,
        );
        assert!(matches!(outcome, Err(CfError::Precondition(_))));
        assert_eq!(registers, 0);
        // A directory merely inside someone's sync root is never registered
        // over: the CFAPI query reports the containing root for descendants.
        let (outcome, registers) = run_registration(
            id,
            &path,
            None,
            NativeRootProof::ContainedElsewhere,
            ShellRecord::Missing,
        );
        match outcome {
            Err(CfError::Precondition(message)) => {
                assert_eq!(message, "the root is contained in another sync root");
            }
            other => panic!("expected the containment refusal, got {other:?}"),
        }
        assert_eq!(registers, 0);
    }

    #[test]
    fn stale_record_with_retired_root_re_registers() {
        let id = "HFDrive!S-1-5-21-1-2-3-1001!stale";
        let path = PathBuf::from(r"F:\Data\Root");
        // The native teardown preserves the WinRT record: a recorded root
        // whose sync root has retired is re-registered like an interrupted
        // bootstrap, never mistaken for a live registration to adopt.
        let (outcome, registers) = run_registration(
            id,
            &path,
            Some(path.clone()),
            NativeRootProof::Absent,
            ShellRecord::Present,
        );
        assert_eq!(outcome.unwrap(), RegistrationOutcome::Registered);
        assert_eq!(registers, 1);
    }

    #[test]
    fn fresh_bootstrap_registers() {
        let id = "HFDrive!S-1-5-21-1-2-3-1001!fresh";
        let path = PathBuf::from(r"F:\Data\Root");
        let (outcome, registers) = run_registration(
            id,
            &path,
            None,
            NativeRootProof::Absent,
            ShellRecord::Missing,
        );
        assert_eq!(outcome.unwrap(), RegistrationOutcome::Registered);
        assert_eq!(registers, 1);
    }

    #[test]
    fn a_replaced_candidate_directory_is_refused_before_registration() {
        let id = "HFDrive!S-1-5-21-1-2-3-1001!race";
        let path = PathBuf::from(r"F:\Data\Root");
        let expected = test_identity();
        let request = test_request(id, &path);
        let no_fence = std::cell::Cell::new(false);
        let registers = std::cell::Cell::new(0);
        let binds = std::cell::Cell::new(0);
        let replacement = DirectoryIdentity {
            volume_serial_number: expected.volume_serial_number,
            file_id: [8; 16],
        };
        let admission_identity = DirectoryIdentity {
            volume_serial_number: expected.volume_serial_number,
            file_id: expected.file_id,
        };
        // After admission the root can retire and a different ordinary
        // directory take the same path before the fence: the shared identity
        // probe proves the directory is not the file admission validated and
        // nothing — not even the binding — is acquired over it.
        let outcome = register_with_fence(
            &path,
            &request,
            &expected,
            RegistrationHooks {
                acquire_fence: || Ok(TestFence(&no_fence)),
                registered_path: |_: &str| Ok(None),
                native_proof: |_: &Path| Ok(NativeRootProof::Absent),
                shell: |_: &str| Ok(ShellRecord::Missing),
                stored_icon: |_: &str| Ok(Some(ICON_RESOURCE.to_owned())),
                probe_directory: |_: &Path| Ok(replacement),
                bind_directory: |_: &Path| {
                    binds.set(binds.get() + 1);
                    Ok((replacement, ()))
                },
                guard: || Ok::<(), ()>(()),
                prepare: |_: &crate::ffi::syncroot::RegistrationRequest| Ok(()),
                register: |_| {
                    registers.set(registers.get() + 1);
                    Ok(())
                },
            },
        );
        match outcome {
            Err(RegisterFailure::Windows(CfError::Precondition(message))) => {
                assert_eq!(message, "the validated root directory was replaced");
            }
            other => panic!("expected the replacement refusal, got {other:?}"),
        }
        assert_eq!(
            registers.get(),
            0,
            "the replacement is never registered over"
        );
        assert_eq!(binds.get(), 0, "a refused candidate is never bound");
        // A replacement that appears between the shared probe and the effect
        // is caught by the revalidation under the binding.
        let outcome = register_with_fence(
            &path,
            &request,
            &expected,
            RegistrationHooks {
                acquire_fence: || Ok(TestFence(&no_fence)),
                registered_path: |_: &str| Ok(None),
                native_proof: |_: &Path| Ok(NativeRootProof::Absent),
                shell: |_: &str| Ok(ShellRecord::Missing),
                stored_icon: |_: &str| Ok(Some(ICON_RESOURCE.to_owned())),
                probe_directory: |_: &Path| Ok(admission_identity),
                bind_directory: |_: &Path| {
                    binds.set(binds.get() + 1);
                    Ok((replacement, ()))
                },
                guard: || Ok::<(), ()>(()),
                prepare: |_: &crate::ffi::syncroot::RegistrationRequest| Ok(()),
                register: |_| {
                    registers.set(registers.get() + 1);
                    Ok(())
                },
            },
        );
        assert!(matches!(
            outcome,
            Err(RegisterFailure::Windows(CfError::Precondition(_)))
        ));
        assert_eq!(registers.get(), 0);
        assert_eq!(binds.get(), 1, "the effect path binds and revalidates");
    }

    #[test]
    fn a_bound_directory_cannot_be_renamed_away_through_the_registration() {
        // Real competing rename: while the registration holds its binding
        // (delete sharing denied) no other process can rename the validated
        // directory away and leave a replacement at the path the WinRT
        // effect resolves. Released, the rename proceeds normally.
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let (_identity, bound) = bind_directory(&root).expect("the directory binds");
        std::fs::create_dir(directory.path().join("replacement")).unwrap();
        let raced = std::fs::rename(&root, directory.path().join("moved"));
        assert!(raced.is_err(), "the bound directory cannot be renamed away");
        drop(bound);
        std::fs::rename(&root, directory.path().join("moved"))
            .expect("released, the rename proceeds");
    }

    #[test]
    fn the_candidate_directory_stays_bound_through_the_registration_effect() {
        struct Bound<'a>(&'a std::cell::Cell<bool>);
        impl Drop for Bound<'_> {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }
        let id = "HFDrive!S-1-5-21-1-2-3-1001!bound";
        let path = PathBuf::from(r"F:\Data\Root");
        let expected = test_identity();
        let request = test_request(id, &path);
        let no_fence = std::cell::Cell::new(false);
        let dropped = std::cell::Cell::new(false);
        let registers = std::cell::Cell::new(0);
        let outcome = register_with_fence(
            &path,
            &request,
            &expected,
            RegistrationHooks {
                acquire_fence: || Ok(TestFence(&no_fence)),
                registered_path: |_: &str| Ok(None),
                native_proof: |_: &Path| Ok(NativeRootProof::Absent),
                shell: |_: &str| Ok(ShellRecord::Missing),
                stored_icon: |_: &str| Ok(Some(ICON_RESOURCE.to_owned())),
                probe_directory: |_: &Path| {
                    Ok(DirectoryIdentity {
                        volume_serial_number: expected.volume_serial_number,
                        file_id: expected.file_id,
                    })
                },
                bind_directory: |_: &Path| {
                    Ok((
                        DirectoryIdentity {
                            volume_serial_number: expected.volume_serial_number,
                            file_id: expected.file_id,
                        },
                        Bound(&dropped),
                    ))
                },
                guard: || Ok::<(), ()>(()),
                prepare: |_: &crate::ffi::syncroot::RegistrationRequest| Ok(()),
                register: |_| {
                    assert!(!dropped.get(), "the binding is held through the effect");
                    registers.set(registers.get() + 1);
                    Ok(())
                },
            },
        );
        assert_eq!(outcome.unwrap(), RegistrationOutcome::Registered);
        assert_eq!(registers.get(), 1);
        assert!(dropped.get(), "the binding releases only after the effect");
    }

    #[test]
    fn a_legacy_stored_icon_is_rewritten_once_and_the_stable_icon_stays_a_no_op() {
        let id = "HFDrive!S-1-5-21-1-2-3-1001!icon";
        let path = PathBuf::from(r"F:\Data\Root");
        // On an otherwise adoptable root the stored record must already carry
        // the asserted icon: the legacy broken reference (and any other icon)
        // is re-registered once so the stable icon reaches Windows, while the
        // stable icon stays a no-op.
        for (stored, expected, expected_registers) in [
            (
                Some(
                    "@{C:\\Program Files\\WindowsApps\\HFDrive_0.1.0.45_x64__7s07za6aq60fr\\provider\\hfdrive-provider.exe},-101"
                        .to_owned(),
                ),
                RegistrationOutcome::Repaired,
                1,
            ),
            (
                Some("%SystemRoot%\\system32\\imageres.dll,-102".to_owned()),
                RegistrationOutcome::Repaired,
                1,
            ),
            (None, RegistrationOutcome::Repaired, 1),
            (
                Some(ICON_RESOURCE.to_owned()),
                RegistrationOutcome::AlreadyRegistered,
                0,
            ),
        ] {
            let (outcome, registers) = run_registration_with_icon(
                id,
                &path,
                Some(path.clone()),
                owned_proof(id),
                ShellRecord::Present,
                stored,
            );
            assert_eq!(outcome.unwrap(), expected);
            assert_eq!(registers, expected_registers);
        }
    }

    #[test]
    fn a_healthy_adoption_never_binds_the_directory() {
        let id = "HFDrive!S-1-5-21-1-2-3-1001!nobind";
        let path = PathBuf::from(r"F:\Data\Root");
        let expected = test_identity();
        let request = test_request(id, &path);
        let no_fence = std::cell::Cell::new(false);
        let binds = std::cell::Cell::new(0);
        let registers = std::cell::Cell::new(0);
        // A healthy no-op adoption must not acquire the delete-denying
        // binding: a second delete-denying handle held by any other component
        // would otherwise turn the adoption into a sharing violation.
        let outcome = register_with_fence(
            &path,
            &request,
            &expected,
            RegistrationHooks {
                acquire_fence: || Ok(TestFence(&no_fence)),
                registered_path: |_: &str| Ok(Some(path.clone())),
                native_proof: |_: &Path| Ok(owned_proof(id)),
                shell: |_: &str| Ok(ShellRecord::Present),
                stored_icon: |_: &str| Ok(Some(ICON_RESOURCE.to_owned())),
                probe_directory: |_: &Path| {
                    Ok(DirectoryIdentity {
                        volume_serial_number: expected.volume_serial_number,
                        file_id: expected.file_id,
                    })
                },
                bind_directory: |_: &Path| {
                    binds.set(binds.get() + 1);
                    Err::<(DirectoryIdentity, ()), _>(CfError::Win32 {
                        operation: "the binding must not be acquired",
                        code: 32,
                    })
                },
                guard: || Ok::<(), ()>(()),
                prepare: |_: &crate::ffi::syncroot::RegistrationRequest| Ok(()),
                register: |_| {
                    registers.set(registers.get() + 1);
                    Ok(())
                },
            },
        );
        assert_eq!(outcome.unwrap(), RegistrationOutcome::AlreadyRegistered);
        assert_eq!(registers.get(), 0);
        assert_eq!(
            binds.get(),
            0,
            "an adoption never contends for delete sharing"
        );
    }

    #[test]
    fn the_guard_is_rechecked_after_preparation_immediately_before_the_mutation() {
        let id = "HFDrive!S-1-5-21-1-2-3-1001!late-guard";
        let path = PathBuf::from(r"F:\Data\Root");
        let expected = test_identity();
        let request = test_request(id, &path);
        let no_fence = std::cell::Cell::new(false);
        let registers = std::cell::Cell::new(0);
        let prepared = std::cell::Cell::new(false);
        // The registration preparation resolves the WinRT folder object and
        // can wait while an account switch lands. The guard runs after that
        // preparation and immediately before the mutation: an admission that
        // went stale during the wait registers nothing.
        let outcome = register_with_fence(
            &path,
            &request,
            &expected,
            RegistrationHooks {
                acquire_fence: || Ok(TestFence(&no_fence)),
                registered_path: |_: &str| Ok(None),
                native_proof: |_: &Path| Ok(NativeRootProof::Absent),
                shell: |_: &str| Ok(ShellRecord::Missing),
                stored_icon: |_: &str| Ok(Some(ICON_RESOURCE.to_owned())),
                probe_directory: |_: &Path| {
                    Ok(DirectoryIdentity {
                        volume_serial_number: expected.volume_serial_number,
                        file_id: expected.file_id,
                    })
                },
                bind_directory: |_: &Path| {
                    Ok((
                        DirectoryIdentity {
                            volume_serial_number: expected.volume_serial_number,
                            file_id: expected.file_id,
                        },
                        (),
                    ))
                },
                guard: || {
                    if prepared.get() {
                        Err("the admission went stale while preparation waited")
                    } else {
                        Ok(())
                    }
                },
                prepare: |_: &crate::ffi::syncroot::RegistrationRequest| {
                    prepared.set(true);
                    Ok(())
                },
                register: |_| {
                    registers.set(registers.get() + 1);
                    Ok(())
                },
            },
        );
        match outcome {
            Err(RegisterFailure::Guard(reason)) => {
                assert_eq!(reason, "the admission went stale while preparation waited");
            }
            other => panic!("expected the post-preparation refusal, got {other:?}"),
        }
        assert!(prepared.get(), "the guard runs after the preparation");
        assert_eq!(
            registers.get(),
            0,
            "a stale admission never reaches the mutation"
        );
    }

    #[test]
    fn the_effect_guard_runs_inside_the_fence_and_refusal_mutates_nothing() {
        let id = "HFDrive!S-1-5-21-1-2-3-1001!guarded";
        let path = PathBuf::from(r"F:\Data\Root");
        let expected = test_identity();
        let request = test_request(id, &path);
        let no_fence = std::cell::Cell::new(false);
        let registers = std::cell::Cell::new(0);
        // The fence wait is unbounded: the caller's guard runs inside the
        // fence immediately before the WinRT mutation, and its refusal
        // mutates nothing.
        let outcome = register_with_fence(
            &path,
            &request,
            &expected,
            RegistrationHooks {
                acquire_fence: || Ok(TestFence(&no_fence)),
                registered_path: |_: &str| Ok(None),
                native_proof: |_: &Path| Ok(NativeRootProof::Absent),
                shell: |_: &str| Ok(ShellRecord::Missing),
                stored_icon: |_: &str| Ok(Some(ICON_RESOURCE.to_owned())),
                probe_directory: |_: &Path| {
                    Ok(DirectoryIdentity {
                        volume_serial_number: expected.volume_serial_number,
                        file_id: expected.file_id,
                    })
                },
                bind_directory: |_: &Path| {
                    Ok((
                        DirectoryIdentity {
                            volume_serial_number: expected.volume_serial_number,
                            file_id: expected.file_id,
                        },
                        (),
                    ))
                },
                guard: || Err("the account changed while the registration waited"),
                prepare: |_: &crate::ffi::syncroot::RegistrationRequest| Ok(()),
                register: |_| {
                    registers.set(registers.get() + 1);
                    Ok(())
                },
            },
        );
        match outcome {
            Err(RegisterFailure::Guard(reason)) => {
                assert_eq!(reason, "the account changed while the registration waited");
            }
            other => panic!("expected the guard refusal, got {other:?}"),
        }
        assert_eq!(
            registers.get(),
            0,
            "a refused guard never reaches the effect"
        );
    }

    #[test]
    fn a_real_repair_rewrites_a_legacy_icon_record_to_the_stable_reference() {
        // Seed a disposable registration with the legacy broken icon form,
        // then run the real unforced registration asserting the stable
        // reference: the outcome is Repaired whatever the transient shell
        // surfaces say (a present shell record still repairs a stale icon),
        // and the stored record must carry the stable icon afterwards — an
        // assertion independent of the shell results.
        let mut directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let context = crate::filesystem::validate::RootContext {
            state_dir: directory.path().join("state"),
            configured_roots: Vec::new(),
            existing_sync_root_id: None,
        };
        let validated = crate::filesystem::validate::validate_sync_root(&root, &context).unwrap();
        let user_sid = crate::ffi::token::current_process_user_sid()
            .expect("current user sid")
            .to_string()
            .expect("sid text");
        let connection = ConnectionId::new();
        let legacy = RegistrationInfo {
            connection,
            display_name: "HF Drive repair test".to_owned(),
            icon_resource:
                "@{C:\\Program Files\\WindowsApps\\HFDrive_0.1.0.45_x64__7s07za6aq60fr\\provider\\hfdrive-provider.exe},-101"
                    .to_owned(),
            version: "0.1.0".to_owned(),
        };
        let stable = RegistrationInfo {
            connection,
            display_name: "HF Drive repair test".to_owned(),
            icon_resource: ICON_RESOURCE.to_owned(),
            version: "0.1.0".to_owned(),
        };
        let id = sync_root_id(&user_sid, connection).unwrap();
        directory.disable_cleanup(true);
        let seeded = register_sync_root(&validated, &user_sid, &legacy);
        let seeded_icon = stored_icon(&id);
        let (repaired, _recorded, _shell, _icon) =
            register_capturing_evidence(&validated, &user_sid, &stable);
        let stored_after = stored_icon(&id);
        retire_disposable_root(directory, &user_sid, connection, &validated.final_path);

        assert_eq!(seeded.unwrap(), RegistrationOutcome::Registered);
        assert_eq!(
            seeded_icon.unwrap().as_deref(),
            Some(legacy.icon_resource.as_str()),
            "the seed really stores the legacy icon"
        );
        assert_eq!(
            repaired.unwrap(),
            RegistrationOutcome::Repaired,
            "a stale stored icon repairs whatever the shell surfaces say"
        );
        assert_eq!(
            stored_after.unwrap().as_deref(),
            Some(ICON_RESOURCE),
            "the repair rewrites the stored icon to the stable reference"
        );
    }

    #[test]
    fn proven_states_never_consult_the_shell_surfaces() {
        let id = "HFDrive!S-1-5-21-1-2-3-1001!proven";
        let other = "HFDrive!S-1-5-21-1-2-3-1001!other";
        let path = PathBuf::from(r"F:\Data\Root");
        let elsewhere = PathBuf::from(r"F:\Data\Elsewhere");
        // States decided from the recorded path and the native proof alone:
        // recovery of a proven mismatch, a recorded-but-retired root or an
        // exact native owner whose record lost its path must never be aborted
        // by a shell-surface failure, so the shell probe is never consulted —
        // here it would fail outright.
        let states: [(Option<PathBuf>, NativeRootProof, RegistrationAction); 5] = [
            (
                Some(path.clone()),
                NativeRootProof::Absent,
                RegistrationAction::Register,
            ),
            (
                Some(path.clone()),
                owned_proof(other),
                RegistrationAction::Refuse(
                    "the Windows registration does not match the validated root",
                ),
            ),
            (
                Some(elsewhere),
                owned_proof(id),
                RegistrationAction::Refuse(
                    "the Windows registration does not match the validated root",
                ),
            ),
            (
                None,
                NativeRootProof::ContainedElsewhere,
                RegistrationAction::Refuse("the root is contained in another sync root"),
            ),
            // The exact native owner with no `UserSyncRoots` path is repaired
            // before any shell consultation: a WinRT surface listing the ID
            // does not make a path-less record adoptable.
            (None, owned_proof(id), RegistrationAction::Repair),
        ];
        let no_fence = std::cell::Cell::new(false);
        for (recorded, proof, expected) in states {
            let request = test_request(id, &path);
            let expected_identity = test_identity();
            let shell_calls = std::cell::Cell::new(0);
            let registers = std::cell::Cell::new(0);
            let outcome = register_with_fence(
                &path,
                &request,
                &expected_identity,
                RegistrationHooks {
                    acquire_fence: || Ok(TestFence(&no_fence)),
                    registered_path: |_: &str| Ok(recorded.clone()),
                    native_proof: |_: &Path| Ok(proof.clone()),
                    shell: |_: &str| {
                        shell_calls.set(shell_calls.get() + 1);
                        Err(CfError::Win32 {
                            operation: "the shell probe must not run",
                            code: 5,
                        })
                    },
                    stored_icon: |_: &str| Ok(Some(ICON_RESOURCE.to_owned())),
                    probe_directory: |_: &Path| {
                        Ok(DirectoryIdentity {
                            volume_serial_number: expected_identity.volume_serial_number,
                            file_id: expected_identity.file_id,
                        })
                    },
                    bind_directory: |_: &Path| {
                        Ok((
                            DirectoryIdentity {
                                volume_serial_number: expected_identity.volume_serial_number,
                                file_id: expected_identity.file_id,
                            },
                            (),
                        ))
                    },
                    guard: || Ok::<(), ()>(()),
                    prepare: |_: &crate::ffi::syncroot::RegistrationRequest| Ok(()),
                    register: |_| {
                        registers.set(registers.get() + 1);
                        Ok(())
                    },
                },
            );
            assert_eq!(shell_calls.get(), 0, "the shell surfaces were consulted");
            match expected {
                RegistrationAction::Register | RegistrationAction::Repair => {
                    assert_eq!(
                        outcome.unwrap(),
                        if expected == RegistrationAction::Repair {
                            RegistrationOutcome::Repaired
                        } else {
                            RegistrationOutcome::Registered
                        }
                    );
                    assert_eq!(registers.get(), 1);
                }
                RegistrationAction::Refuse(message) => match outcome {
                    Err(RegisterFailure::Windows(CfError::Precondition(actual))) => {
                        assert_eq!(actual, message)
                    }
                    other => panic!("expected the refusal {message:?}, got {other:?}"),
                },
                action => panic!("unexpected expected action {action:?}"),
            }
        }
    }

    #[test]
    fn shell_record_without_registry_path_is_refused_unless_the_root_is_proven() {
        let id = "HFDrive!S-1-5-21-1-2-3-1001!unpathed";
        let path = PathBuf::from(r"F:\Data\Root");
        // Adoption is never inferred from the id alone: a shell-known ID with
        // no registry path and no proven live root is refused exactly as
        // before — and a directory inside someone's root is refused with the
        // containment proof.
        let (outcome, registers) = run_registration(
            id,
            &path,
            None,
            NativeRootProof::Absent,
            ShellRecord::Present,
        );
        match outcome {
            Err(CfError::Precondition(message)) => {
                assert_eq!(message, "the registered root path is unavailable");
            }
            other => panic!("expected the recorded-root refusal, got {other:?}"),
        }
        assert_eq!(registers, 0);
        // A live root proved to be exactly this registration's (identity and
        // root file ID) is never that unproven case — but with the registry
        // path gone the record is re-asserted before any shell consultation:
        // presence is unprovable and teardown could never retire the native
        // root by path without it, so a shell surface listing the ID does not
        // make a path-less record adoptable.
        let (outcome, registers) =
            run_registration(id, &path, None, owned_proof(id), ShellRecord::Present);
        assert_eq!(outcome.unwrap(), RegistrationOutcome::Repaired);
        assert_eq!(registers, 1);
    }

    /// Removes the disposable registration record a test just created,
    /// producing the genuine broken state: the native root stays live while
    /// the WinRT record — and with it the `UserSyncRoots` path — is gone.
    /// Only the test's own disposable ID is ever named. The answer is
    /// asserted after teardown; a panic here must not abort a test between
    /// registration and teardown.
    fn delete_disposable_registration_record(id: &str) -> Result<(), u32> {
        use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RegDeleteTreeW};
        let key = windows::core::HSTRING::from(format!(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager\{id}"
        ));
        // SAFETY: the terminated key name addresses only this test's own
        // disposable record inside the sync-root registration store.
        let result = unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, &key) };
        if result.0 == 0 { Ok(()) } else { Err(result.0) }
    }

    /// Settles a disposable root's teardown before any assertion can panic:
    /// unregister runs twice (teardown is idempotent) and the tree is retained
    /// unless the **native** root is confirmed gone at the known fixture path.
    /// The ID-scoped presence proof reports absence even while a native root
    /// is live (a missing record hides it), so it is never the settlement
    /// proof — and any uncertainty retains the tree rather than deleting a
    /// live root's directory.
    fn retire_disposable_root(
        mut directory: tempfile::TempDir,
        user_sid: &str,
        connection: ConnectionId,
        fixture_path: &Path,
    ) {
        let unregistered = unregister_sync_root(user_sid, connection, fixture_path);
        let unregister_again = unregister_sync_root(user_sid, connection, fixture_path);
        // The fenced unregistration returns the native retirement proof
        // itself — gathered while the registration fence is held, so nothing
        // registered in between can be misread as this root's state.
        let native_retired =
            matches!(unregistered, Ok(true)) && matches!(unregister_again, Ok(true));
        let settled = unregistered.is_ok() && unregister_again.is_ok() && native_retired;
        if !settled {
            let retained = directory.keep();
            panic!(
                "failed to retire the disposable registration \
                 ({unregistered:?}, {unregister_again:?}, native retired {native_retired}): {}",
                retained.display()
            );
        }
        // Teardown is settled: the tree holds no live root and may go.
        directory.disable_cleanup(false);
    }

    #[test]
    fn re_registering_over_a_live_same_identity_root_never_disturbs_it() {
        // Real WinRT on a disposable root. The repair's effect is exactly
        // `StorageProviderSyncRootManager::Register` with the identical
        // request over the still-live root; it must succeed and leave the
        // root owned by the same ID, the shell surfaces resolving it, and the
        // next unforced registration adopting it.
        let mut directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let context = crate::filesystem::validate::RootContext {
            state_dir: directory.path().join("state"),
            configured_roots: Vec::new(),
            existing_sync_root_id: None,
        };
        let validated = crate::filesystem::validate::validate_sync_root(&root, &context).unwrap();
        let user_sid = crate::ffi::token::current_process_user_sid()
            .expect("current user sid")
            .to_string()
            .expect("sid text");
        let connection = ConnectionId::new();
        let info = RegistrationInfo {
            connection,
            display_name: "HF Drive repair test".to_owned(),
            icon_resource: ICON_RESOURCE.to_owned(),
            version: "0.1.0".to_owned(),
        };
        let request = registration_request(&validated, &user_sid, &info).unwrap();
        let id = request.id.clone();

        // The fixture may hold a live sync root from here on: automatic
        // deletion is disabled before the first registration effect so any
        // panic leaves the tree behind instead of deleting a live root's
        // directory. Guarded teardown re-enables deletion only once native
        // retirement is proven at the fixture path (or retains the tree).
        directory.disable_cleanup(true);
        let first = register_sync_root(&validated, &user_sid, &info);
        // The broken state is forced on the one evidence source a test cannot
        // corrupt (the shell record); the recorded path, the native identity
        // proof, the fence and the registration effect are all real.
        let repaired = register_with_fence(
            &validated.final_path,
            &request,
            &validated.identity,
            RegistrationHooks {
                acquire_fence: acquire_registration_fence,
                registered_path: registered_root_path,
                native_proof: native_root_proof,
                shell: |_: &str| Ok(ShellRecord::Missing),
                stored_icon,
                probe_directory,
                bind_directory,
                guard: || Ok::<(), std::convert::Infallible>(()),
                prepare: crate::ffi::syncroot::prepare,
                register: crate::ffi::syncroot::register_prepared,
            },
        );
        let repaired = repaired.map_err(|failure| match failure {
            RegisterFailure::Windows(error) => error,
            RegisterFailure::Guard(never) => match never {},
        });
        let owned_after_repair = sync_root_ownership(&id, &validated.final_path);
        // The lookup result is saved, not asserted, here: a registry read
        // error after the registration must never skip the teardown below.
        let record_restored = registered_root_path(&id);
        // The unforced registration's outcome mirrors the evidence its own
        // decision consumed: the record path (missing → repair before any
        // shell consultation) and the real shell probe. A repair that makes
        // the record resolvable again ("missing" before, "present" after) is
        // success, so the restored path and native ownership are asserted
        // separately.
        let (adopted, _, _, _) = register_capturing_evidence(&validated, &user_sid, &info);
        retire_disposable_root(directory, &user_sid, connection, &validated.final_path);

        assert_eq!(first.unwrap(), RegistrationOutcome::Registered);
        assert_eq!(repaired.unwrap(), RegistrationOutcome::Repaired);
        assert!(
            matches!(
                owned_after_repair.unwrap(),
                RegistrationOwnership::Owned { .. }
            ),
            "the live root survives the repair as this ID's root"
        );
        assert_eq!(
            record_restored
                .expect("the record lookup succeeds after the teardown")
                .as_deref(),
            Some(registration_path(&validated.final_path).as_ref()),
            "the repair restores the Windows record for this root"
        );
        // A completed repair must converge: the next unforced registration
        // adopts the restored record and stable icon without another write.
        assert_eq!(
            adopted.unwrap(),
            RegistrationOutcome::AlreadyRegistered,
            "a repaired root must not re-register on every reconnect"
        );
    }

    #[test]
    fn reconnect_repairs_a_live_owned_root_whose_shell_record_is_gone() {
        // The genuine broken state on a disposable root: the native root is
        // live and exactly this registration's, while the WinRT record — with
        // its `UserSyncRoots` path — is gone. Reconnect admission must accept
        // the exact native proof (it refused this state before), the repair
        // must restore the record, a real WinRT surface must then resolve the
        // ID, and the next unforced registration must adopt.
        let mut directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let inner = root.join("inner");
        std::fs::create_dir(&inner).unwrap();
        let state_dir = directory.path().join("state");
        let context = crate::filesystem::validate::RootContext {
            state_dir: state_dir.clone(),
            configured_roots: Vec::new(),
            existing_sync_root_id: None,
        };
        let validated = crate::filesystem::validate::validate_sync_root(&root, &context).unwrap();
        let user_sid = crate::ffi::token::current_process_user_sid()
            .expect("current user sid")
            .to_string()
            .expect("sid text");
        let connection = ConnectionId::new();
        let info = RegistrationInfo {
            connection,
            display_name: "HF Drive repair test".to_owned(),
            icon_resource: ICON_RESOURCE.to_owned(),
            version: "0.1.0".to_owned(),
        };
        let request = registration_request(&validated, &user_sid, &info).unwrap();
        let id = request.id.clone();

        // The fixture may hold a live sync root from here on: automatic
        // deletion is disabled before the first registration effect so any
        // panic leaves the tree behind instead of deleting a live root's
        // directory. Guarded teardown re-enables deletion only once native
        // retirement is proven at the fixture path (or retains the tree).
        directory.disable_cleanup(true);
        let first = register_sync_root(&validated, &user_sid, &info);
        let record_deleted = delete_disposable_registration_record(&id);

        // Reconnect admission over the broken state: the exact native proof —
        // this identity, rooted exactly here — owns the root with no record;
        // a foreign ID still refuses it.
        let reconnect_context = crate::filesystem::validate::RootContext {
            state_dir: state_dir.clone(),
            configured_roots: Vec::new(),
            existing_sync_root_id: Some(id.clone()),
        };
        let reconnect = crate::filesystem::validate::validate_sync_root(&root, &reconnect_context);
        let foreign_context = crate::filesystem::validate::RootContext {
            state_dir,
            configured_roots: Vec::new(),
            existing_sync_root_id: Some(
                sync_root_id("S-1-5-21-fixture", ConnectionId::new()).unwrap(),
            ),
        };
        let foreign = crate::filesystem::validate::validate_sync_root(&root, &foreign_context);
        // The containing-root hazard: a subdirectory of the owned root is
        // never proven its root (the CFAPI query reports the containing root
        // for descendants) and never admitted as one.
        let inner_proof = native_root_proof(&inner);
        let inner_ownership = sync_root_ownership(&id, &inner);
        let inner_admission = crate::filesystem::validate::validate_sync_root(
            &inner,
            &crate::filesystem::validate::RootContext {
                state_dir: directory.path().join("state"),
                configured_roots: Vec::new(),
                existing_sync_root_id: Some(id.clone()),
            },
        );

        // The repair is the unforced registration itself: the real shell
        // surfaces report the record gone.
        let repaired = register_sync_root(&validated, &user_sid, &info);
        let record_restored = registered_root_path(&id);
        // The unforced registration's outcome mirrors the evidence its own
        // decision consumed, captured inside its fence. A repair that makes
        // the record resolvable again ("missing" before, "present" after) is
        // success, so the restored path and native ownership are asserted
        // separately.
        let (adopted, _, _, _) = register_capturing_evidence(&validated, &user_sid, &info);
        let owned_after = sync_root_ownership(&id, &validated.final_path);
        let presence_after_repair = sync_root_registered(&user_sid, connection);
        // The retirement proof is about the exact directory: a descendant of
        // the live root is not a root at its own directory and must never
        // block a removal forever, while the root itself does block.
        let descendant_retired = native_root_retired_at(&inner);
        let root_retired = native_root_retired_at(&validated.final_path);
        retire_disposable_root(directory, &user_sid, connection, &validated.final_path);

        assert_eq!(first.unwrap(), RegistrationOutcome::Registered);
        record_deleted.expect("the disposable record is deleted to form the broken state");
        assert_eq!(
            reconnect.unwrap().identity.file_id,
            validated.identity.file_id,
            "reconnect admits the repair state through the exact native proof"
        );
        assert!(
            matches!(
                foreign,
                Err(crate::filesystem::FsError::OverlapsSyncRoot { .. })
            ),
            "a foreign ID never adopts the root"
        );
        assert_eq!(
            inner_proof.unwrap(),
            NativeRootProof::ContainedElsewhere,
            "the CFAPI query reports the containing root; the file-ID proof refuses it"
        );
        assert_eq!(inner_ownership.unwrap(), RegistrationOwnership::Absent);
        assert!(inner_admission.is_err(), "a subdirectory is never its root");
        assert!(
            descendant_retired.unwrap(),
            "a descendant of the live root is retired as a root at its own directory"
        );
        assert!(
            !root_retired.unwrap(),
            "the live root itself is not retired"
        );
        assert_eq!(repaired.unwrap(), RegistrationOutcome::Repaired);
        assert_eq!(
            record_restored
                .expect("the record lookup succeeds after the teardown")
                .as_deref(),
            Some(registration_path(&validated.final_path).as_ref()),
            "the repair restores the Windows record for this root"
        );
        // A completed repair must converge: the next unforced registration
        // adopts the restored record and stable icon without another write.
        assert_eq!(
            adopted.unwrap(),
            RegistrationOutcome::AlreadyRegistered,
            "a repaired root must not re-register on every reconnect"
        );
        assert!(matches!(
            owned_after.unwrap(),
            RegistrationOwnership::Owned { .. }
        ));
        assert!(presence_after_repair.unwrap());
    }
}
