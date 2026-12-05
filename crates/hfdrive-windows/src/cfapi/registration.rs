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

use super::{CfError, CfResult};

/// The one provider GUID for HF Drive (never changes between builds).
pub const HFDRIVE_PROVIDER_GUID: Uuid = Uuid::from_u128(0xf727_443d_0db5_4746_a08f_16af_b2d2_f289);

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
    /// Icon resource string as shown in Explorer, e.g. `@{HFDrive...,-101}`.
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
    /// Windows records this ID at exactly this path and the native standard
    /// query confirms that the live sync root carries this same context ID.
    /// The recorded path is returned so the caller can verify handle identity.
    Owned { recorded: PathBuf },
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
/// ID plus the live root's own native `SyncRootIdentity` — never a WinRT
/// folder or information lookup (an information lookup can report a fresh
/// root absent, and resolving a deleted folder crashes) and never an
/// enumeration of other registrations. A different live identity at the same
/// path is a replacement, never this ID's root; a record whose native root
/// has retired is absent and may be re-registered.
pub(crate) fn sync_root_ownership(
    id: &str,
    path: &std::path::Path,
) -> CfResult<RegistrationOwnership> {
    let recorded = registered_root_path(id)?;
    let live_identity = if recorded
        .as_ref()
        .is_some_and(|recorded| same_path(recorded, path))
    {
        crate::ffi::cfapi::sync_root_identity(path).map_err(|code| CfError::Win32 {
            operation: "CfGetSyncRootInfoByPath(CF_SYNC_ROOT_INFO_STANDARD)",
            code,
        })?
    } else {
        None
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
/// WinRT record remains. Only the live root's own context identity proves A.
fn classify_sync_root_ownership(
    id: &str,
    path: &std::path::Path,
    recorded: Option<PathBuf>,
    live_identity: Option<&[u8]>,
) -> RegistrationOwnership {
    let Some(recorded) = recorded else {
        return RegistrationOwnership::Absent;
    };
    if !same_path(&recorded, path) {
        return RegistrationOwnership::Mismatched;
    }
    match live_identity {
        Some(identity) if identity == id.as_bytes() => RegistrationOwnership::Owned { recorded },
        Some(_) => RegistrationOwnership::Mismatched,
        None => RegistrationOwnership::Absent,
    }
}

/// Register (or idempotently re-register) a validated root.
///
/// Registration goes through `StorageProviderSyncRootManager` only;
/// `CfRegisterSyncRoot` is never called. An existing registration with the
/// same id and the same Windows-recorded root path is kept as-is
/// ([`RegistrationOutcome::AlreadyRegistered`]) — this is the provider
/// restart adoption: the durable record and the registration survive, and
/// the same root is never re-registered. A recorded root for this id at this
/// path whose sync root has retired is a removed registration (the native
/// teardown preserves the WinRT registration record): it is re-registered
/// here, exactly like an interrupted bootstrap, never mistaken for a live
/// registration to adopt. A registration under this id at a *different* root
/// is an error (the overlap check in [`crate::filesystem::validate`] should
/// have refused it), and so is an existing registration whose recorded root
/// cannot be read — adoption is never inferred from the id alone.
pub fn register_sync_root(
    root: &ValidatedRoot,
    user_sid: &str,
    info: &RegistrationInfo,
) -> CfResult<RegistrationOutcome> {
    let id = sync_root_id(user_sid, info.connection)?;
    // Hold the same root-and-ID fence used by teardown before proving
    // ownership. A replacement cannot register between this proof and the
    // WinRT registration effect.
    let _fence = acquire_registration_fence()?;
    // Prove the exact ID's path with Windows' record and the native CFAPI
    // query. WinRT information lookups can report an existing root absent.
    match sync_root_ownership(&id, &root.final_path)? {
        RegistrationOwnership::Owned { .. } => {
            return Ok(RegistrationOutcome::AlreadyRegistered);
        }
        RegistrationOwnership::Mismatched => {
            return Err(CfError::Precondition(
                "the Windows registration does not match the validated root",
            ));
        }
        RegistrationOwnership::Absent => {}
    }
    // The WinRT information lookup would answer this exactly, but it hands
    // out a `StorageProviderSyncRootInfo` that outlives the call's COM
    // apartment guard: the per-call `CoUninitialize` runs before the caller
    // drops the object, releasing a WinRT object on an uninitialized
    // apartment — a lifetime violation whose damage accumulates on the
    // calling thread across repeated register/unregister cycles. The
    // enumeration keeps every WinRT object inside its apartment guard; an ID
    // found here without a registry path is refused exactly as before:
    // adoption is never inferred from the id alone. An ID whose registry path
    // records exactly this root is not that case — a record whose sync root
    // retired (the native teardown preserves it) re-registers below.
    if registered_root_path(&id)?.is_none()
        && registered_sync_roots()?.iter().any(|root| root.id == id)
    {
        tracing::warn!("sync root information exists without a registry path");
        return Err(CfError::Precondition(
            "the registered root path is unavailable",
        ));
    }
    let registration = crate::ffi::syncroot::register(&crate::ffi::syncroot::RegistrationRequest {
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
    });
    registration.map_err(|code| CfError::Win32 {
        operation: "StorageProviderSyncRootManager.Register",
        code,
    })?;
    Ok(RegistrationOutcome::Registered)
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
/// answer is the settle proof, so nothing is queried after it — a lookup at
/// a just-removed root is exactly the crash surface this replaces.
///
/// The exact codes that prove the owned path holds no sync root keep the
/// idempotent not-found handling ([`absent_sync_root`]); every other failure
/// is a real error and is surfaced. Before any path removal, the live root's
/// native identity must equal this registration ID. The per-user native fence
/// is acquired before that proof and held through both retirement steps;
/// registration takes the same fence, so a same-path replacement cannot slip
/// between proof and removal. Once native retirement settles — or when only a
/// stale/replaced record remains — the WinRT record is retired strictly by ID,
/// never by the replacement's path.
pub fn unregister_sync_root(user_sid: &str, connection: ConnectionId) -> CfResult<()> {
    let id = sync_root_id(user_sid, connection)?;
    unregister_with_fence(
        &id,
        acquire_registration_fence,
        registered_root_path,
        sync_root_ownership,
        crate::ffi::syncroot::unregister,
        retire_registration,
    )
}

/// Runs the complete retirement under one fence. The ownership proof is
/// deliberately taken only after acquisition: a proof carried over from
/// before the fence could name an A that has already been replaced by B.
/// The guard remains live through both native path retirement and ID-scoped
/// WinRT record retirement, including the stale-record-only branch.
fn unregister_with_fence<F>(
    id: &str,
    acquire_fence: impl FnOnce() -> CfResult<F>,
    registered_path: impl Fn(&str) -> CfResult<Option<PathBuf>>,
    ownership: impl Fn(&str, &Path) -> CfResult<RegistrationOwnership>,
    unregister_path: impl FnOnce(&Path) -> Result<(), u32>,
    retire_id: impl FnOnce(&str) -> CfResult<()>,
) -> CfResult<()> {
    let _fence = acquire_fence()?;
    let Some(path) = registered_path(id)? else {
        // A stale WinRT-only record is retired strictly by ID. There is no
        // recorded path whose native teardown could be authorized.
        return retire_id(id);
    };
    let ownership = ownership(id, &path)?;
    unregister_proven_root(id, ownership, unregister_path, retire_id)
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
fn unregister_proven_root(
    id: &str,
    ownership: RegistrationOwnership,
    unregister_path: impl FnOnce(&std::path::Path) -> Result<(), u32>,
    retire_id: impl FnOnce(&str) -> CfResult<()>,
) -> CfResult<()> {
    if let RegistrationOwnership::Owned { recorded } = ownership {
        match unregister_path(&recorded) {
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
        return retire_id(id);
    }
    // Mismatched means the live root belongs to another ID; Absent means no
    // live root remains. Neither authorizes a path-based unregister.
    retire_id(id)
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
        Err(2) | Err(1168) | Err(0x8007_0002) | Err(0x8007_0021) | Err(0x8007_00A1) => Ok(None),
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
    let a = a_owned.trim_end_matches(['\\', '/']);
    let b = b_owned.trim_end_matches(['\\', '/']);
    crate::filesystem::names::windows_case_equivalent(a, b)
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
                recorded: path.clone()
            }
        );

        let fence_held = std::cell::Cell::new(false);
        let path_unregisters = std::cell::Cell::new(0);
        let retired_ids = std::cell::RefCell::new(Vec::new());
        unregister_with_fence(
            &a,
            || {
                assert!(!fence_held.get());
                // B wins the registration fence while A is paused after its
                // stale proof, then releases it before A resumes retirement.
                fence_held.set(true);
                live_owner.set(Some(b.as_str()));
                fence_held.set(false);
                fence_held.set(true);
                Ok(TestFence(&fence_held))
            },
            |id| {
                assert!(fence_held.get(), "record lookup is fenced");
                assert_eq!(id, a);
                Ok(Some(path.clone()))
            },
            |id, queried| {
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
            |_| {
                assert!(fence_held.get());
                path_unregisters.set(path_unregisters.get() + 1);
                live_owner.set(None);
                Ok(())
            },
            |id| {
                assert!(fence_held.get(), "ID record retirement is fenced");
                retired_ids.borrow_mut().push(id.to_owned());
                Ok(())
            },
        )
        .unwrap();

        assert_eq!(path_unregisters.get(), 0, "A never unregisters B by path");
        assert_eq!(live_owner.get(), Some(b.as_str()), "B remains registered");
        assert_eq!(retired_ids.into_inner(), vec![a], "only A's record retires");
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

        unregister_with_fence(
            id,
            || {
                assert!(!fence_held.get());
                fence_held.set(true);
                Ok(TestFence(&fence_held))
            },
            |_| {
                assert!(fence_held.get());
                Ok(Some(path.clone()))
            },
            |expected, queried| {
                assert!(fence_held.get());
                Ok(classify_sync_root_ownership(
                    expected,
                    queried,
                    Some(path.clone()),
                    live.get().then_some(expected.as_bytes()),
                ))
            },
            |recorded| {
                assert!(fence_held.get(), "native path retirement is fenced");
                assert_eq!(recorded, path);
                path_unregisters.set(path_unregisters.get() + 1);
                live.set(false);
                Ok(())
            },
            |retired| {
                assert!(fence_held.get(), "ID record retirement is fenced");
                retired_ids.borrow_mut().push(retired.to_owned());
                Ok(())
            },
        )
        .unwrap();

        assert_eq!(path_unregisters.get(), 1);
        assert!(!live.get());
        assert_eq!(retired_ids.into_inner(), vec![id]);
        assert!(!fence_held.get(), "both steps finish before fence release");
    }
}
