//! `StorageProviderSyncRootManager` adapters (WinRT) and the native sync
//! root teardown.
//!
//! Registration goes **only** through `StorageProviderSyncRootManager`;
//! `CfRegisterSyncRoot` is never called by HF Drive. Teardown is the one
//! native call: [`CfUnregisterSyncRoot`] on the root path Windows recorded
//! at registration (see [`unregister`]). WinRT `Unregister` drops that
//! registry record first and lets the cloud-files filter retire the root
//! later, so a presence check or a root deletion issued after it races a
//! dying sync root — an access violation waiting inside that window. The
//! native unregister answers only after the filter has retired the root and
//! needs no COM apartment at all. The registry record Windows keeps under
//! the sync-root ID is WinRT's own bookkeeping and is not the native call's
//! subject: presence is still proved from that record plus the native CFAPI
//! query at its path.
//!
//! Registration is WinRT/COM, so the apartment is initialized per calling
//! thread around each call (`CoInitializeEx` in MTA mode). One additional
//! `CoIncrementMTAUsage` reference is retained for the process lifetime before
//! the first projected call, keeping process-cached activation factories valid
//! after any individual thread's final `CoUninitialize`. The per-thread
//! apartment accounting remains exact (K18):
//!
//! * `CoInitializeEx` is reference-counted: both `S_OK` and `S_FALSE` are
//!   successful calls that increment the thread's COM reference count, so
//!   **each** of them requires exactly one matching `CoUninitialize` when the
//!   guard drops. Failed HRESULTs initialize nothing and never schedule
//!   teardown.
//! * Initialization errors (`RPC_E_CHANGED_MODE` and every other failure)
//!   are **returned** and the call that needed COM does not proceed. WinRT
//!   calls never run on an uninitialized or incompatible apartment here.
//! * The result mapping is modeled as pure data ([`ComInit`]) so the
//!   `S_OK`/`S_FALSE`/`RPC_E_CHANGED_MODE` contract is unit-testable
//!   without touching COM.

use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use uuid::Uuid;
use windows::Storage::Provider::{
    StorageProviderHardlinkPolicy, StorageProviderHydrationPolicy,
    StorageProviderHydrationPolicyModifier, StorageProviderInSyncPolicy,
    StorageProviderItemPropertyDefinition, StorageProviderPopulationPolicy,
    StorageProviderSyncRootInfo, StorageProviderSyncRootManager,
};
use windows::Storage::StorageFolder;
use windows::Win32::Foundation::{WAIT_ABANDONED, WAIT_OBJECT_0};
use windows::Win32::Storage::CloudFilters::CfUnregisterSyncRoot;
use windows::Win32::System::Com::{
    COINIT_MULTITHREADED, CoIncrementMTAUsage, CoInitializeEx, CoUninitialize,
};
use windows::Win32::System::Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject};
use windows::core::{GUID, HSTRING};
use windows_future::AsyncStatus;

/// The one custom-state property HF Drive publishes for every placeholder.
pub(crate) const SYNC_STATUS_PROPERTY_ID: i32 = 1;
/// Explorer's label for the custom-state column.
pub(crate) const SYNC_STATUS_PROPERTY_NAME: &str = "Sync status";

/// can produce. Pure data: the mapping from the raw HRESULT lives in
/// [`ComInit::from_hresult`] and the guard's teardown scheduling in
/// [`MtaGuard::from_state`], so both can be tested deterministically without
/// COM.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ComInit {
    /// `S_OK`: this call initialized the apartment and incremented the
    /// thread's COM reference count. One matching `CoUninitialize` runs when
    /// the guard drops.
    Owned,
    /// `S_FALSE`: the thread's apartment was already initialized in this
    /// mode. Still a successful `CoInitializeEx` call — COM is
    /// reference-counted, so this call also incremented the thread's
    /// reference count and one matching `CoUninitialize` runs when the guard
    /// drops. It is never treated as "not ours to undo".
    AlreadyInitialized,
    /// `RPC_E_CHANGED_MODE`: the thread is in a different apartment type.
    /// Every other failure HRESULT maps here too. The COM-using call must
    /// not proceed and the error is returned to its caller.
    Failed { hresult: u32 },
}

impl ComInit {
    /// Map one raw `CoInitializeEx` HRESULT (as `u32`) to the apartment
    /// state. `S_OK` (0) and `S_FALSE` (1) are the successful results, each
    /// of which schedules the matching `CoUninitialize`; every other HRESULT
    /// is a failure that schedules nothing.
    pub(crate) fn from_hresult(hresult: u32) -> Self {
        match hresult {
            0x0000_0000 => ComInit::Owned,              // S_OK
            0x0000_0001 => ComInit::AlreadyInitialized, // S_FALSE
            code => ComInit::Failed { hresult: code },  // incl. RPC_E_CHANGED_MODE
        }
    }

    /// True exactly for the successful results (`S_OK` and `S_FALSE`): both
    /// increment the thread's COM reference count and each requires exactly
    /// one `CoUninitialize` when the guard drops.
    pub(crate) fn owns_uninitialize(self) -> bool {
        matches!(self, ComInit::Owned | ComInit::AlreadyInitialized)
    }

    /// The error HRESULT to return, if any. `S_OK`/`S_FALSE` are successes.
    pub(crate) fn error(self) -> Option<u32> {
        match self {
            ComInit::Failed { hresult } => Some(hresult),
            _ => None,
        }
    }
}

/// Keep one MTA usage reference for the rest of the process. WinRT activation
/// factories are process-cached; without this reference, dropping the last
/// per-thread MTA initialization can unload a factory's DLL while the cache
/// still points into it. The cookie is deliberately never decremented.
fn retain_process_mta() -> Result<(), u32> {
    static PROCESS_MTA: std::sync::LazyLock<Result<(), u32>> = std::sync::LazyLock::new(|| {
        // SAFETY: no thread or apartment precondition is required here. The
        // successful cookie is intentionally leaked as a process-lifetime
        // usage reference, so CoDecrementMTAUsage must never be called for it.
        unsafe { CoIncrementMTAUsage() }
            .map(|_cookie| ())
            .map_err(|error| super::error_code(&error))
    });
    *PROCESS_MTA
}

/// Per-call apartment guard: when the call's `CoInitializeEx` returned
/// `S_OK` **or** `S_FALSE`, the matching `CoUninitialize` runs on drop — both
/// results increment the thread's COM reference count. A failed result never
/// constructs a guard, so no teardown runs for a call that initialized
/// nothing.
#[derive(Debug)]
pub(crate) struct MtaGuard {
    /// Always `true` for a guard created from a successful (`S_OK` or
    /// `S_FALSE`) `CoInitializeEx` call: exactly one `CoUninitialize` is
    /// pending until the guard drops.
    teardown: bool,
}

impl MtaGuard {
    /// Initialize MTA mode on this thread and map the result. Errors are
    /// returned instead of being swallowed: a call that needs COM must not
    /// proceed on an uninitialized/incompatible apartment (`RPC_E_CHANGED_MODE`
    /// included).
    pub(crate) fn enter() -> Result<Self, u32> {
        let guard = Self::from_state(map_init_result(unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED)
        }))?;
        // The per-thread guard already balances every successful init. Retain
        // the process MTA before any projected factory is touched; on failure,
        // dropping `guard` still performs this thread's matching teardown.
        retain_process_mta()?;
        Ok(guard)
    }

    /// Pure half of [`MtaGuard::enter`], testable without COM: a failed
    /// HRESULT is returned unchanged, no guard exists and no teardown is ever
    /// scheduled; both `S_OK` and `S_FALSE` build a guard that schedules
    /// exactly one `CoUninitialize`.
    fn from_state(state: ComInit) -> Result<Self, u32> {
        match state.error() {
            Some(code) => Err(code),
            None => Ok(Self {
                teardown: state.owns_uninitialize(),
            }),
        }
    }

    /// Consume this guard's pending teardown. Returns `true` exactly once for
    /// a guard built from `S_OK`/`S_FALSE`; `Drop` uses this one-shot so tests
    /// can drive the exact drop predicate without issuing a real COM call.
    fn take_teardown(&mut self) -> bool {
        std::mem::replace(&mut self.teardown, false)
    }
}

impl Drop for MtaGuard {
    fn drop(&mut self) {
        if self.take_teardown() {
            // SAFETY: exactly one successful (`S_OK` or `S_FALSE`)
            // `CoInitializeEx` is undone here — each of those calls added one
            // reference to the thread's COM count and this removes exactly
            // that one. Failed results never construct a guard and so never
            // reach this branch.
            unsafe { CoUninitialize() };
        }
    }
}

/// Map the raw COM initialization result into the modeled [`ComInit`]. The
/// three documented outcomes are distinguished explicitly; every other
/// failure stays an error and is returned, never interpreted as success.
pub(crate) fn map_init_result(result: windows::core::HRESULT) -> ComInit {
    ComInit::from_hresult(result.0 as u32)
}

/// A per-user, cross-process fence for every sync-root registration change.
/// Registration and teardown share this one namespace across all roots and
/// IDs, so a same-path replacement under another ID cannot interleave.
pub(crate) struct RegistrationFence {
    mutex: super::handle::OwnedHandle,
}

/// Acquire the registration fence. Infinite waiting is intentional: timing
/// out must never authorize an unfenced native path removal.
pub(crate) fn acquire_registration_fence() -> Result<RegistrationFence, u32> {
    let user =
        super::token::current_process_user_sid().map_err(|error| super::error_code(&error))?;
    let sid = user.to_string().ok_or(1337u32)?; // ERROR_INVALID_SID
    RegistrationFence::acquire_named(
        &format!(r"Global\HFDrive.SyncRootRegistration.{sid}"),
        &user,
    )
}

impl RegistrationFence {
    fn acquire_named(name: &str, user: &super::sid::OwnedSid) -> Result<Self, u32> {
        let user_copy = super::sid::OwnedSid::copy_from(user.as_psid())
            .map_err(|error| super::error_code(&error))?;
        let mut dacl = super::acl::SecuredDacl::user_and_system(user_copy, false)
            .map_err(|error| super::error_code(&error))?;
        let attrs = dacl.attributes();
        let wide: Vec<u16> = std::ffi::OsStr::new(name)
            .encode_wide()
            .chain(Some(0))
            .collect();
        // SAFETY: the security attributes and terminated name outlive the
        // call. A successful handle has exactly one owner, transferred below.
        let handle = unsafe {
            CreateMutexW(
                Some(&attrs as *const windows::Win32::Security::SECURITY_ATTRIBUTES),
                false,
                windows::core::PCWSTR(wide.as_ptr()),
            )
        }
        .map_err(|_| super::last_error_code())?;
        // SAFETY: `handle` is a new owned kernel handle returned above.
        let mutex = unsafe { super::handle::OwnedHandle::from_raw(handle) }.ok_or(6u32)?;
        // SAFETY: the handle remains live while waiting. WAIT_ABANDONED still
        // transfers ownership when the previous process exited unexpectedly.
        let wait = unsafe { WaitForSingleObject(mutex.as_win(), u32::MAX) };
        match wait {
            WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(Self { mutex }),
            _ => Err(super::last_error_code()),
        }
    }
}

impl Drop for RegistrationFence {
    fn drop(&mut self) {
        // SAFETY: this guard acquired the mutex on the current thread and is
        // dropped without crossing an await, releasing exactly that ownership
        // before the owned handle closes.
        unsafe {
            let _ = ReleaseMutex(self.mutex.as_win());
        }
    }
}

/// Explorer display/icon resources for HF Drive sync roots.
pub(crate) struct RootDisplay {
    pub display_name: String,
    pub icon_resource: String,
    pub version: String,
    pub allow_pinning: bool,
}

/// A registered (or to-be-registered) root, expressed in WinRT terms.
pub(crate) struct RegistrationRequest {
    pub id: String,
    pub path: PathBuf,
    /// Fixed provider GUID (RFC-4122 identity).
    pub provider_guid: Uuid,
    pub display: RootDisplay,
    /// The frozen safe policy; mapped to WinRT values below.
    pub policy: crate::cfapi::registration::SyncPolicy,
}

fn map_policies(
    policy: &crate::cfapi::registration::SyncPolicy,
) -> (
    StorageProviderHydrationPolicy,
    StorageProviderHydrationPolicyModifier,
    StorageProviderPopulationPolicy,
    StorageProviderInSyncPolicy,
    StorageProviderHardlinkPolicy,
) {
    use crate::cfapi::registration::{
        HardlinkPolicy, HydrationModifiers, HydrationPolicy, PopulationPolicy,
    };
    use windows::Storage::Provider::{
        StorageProviderHydrationPolicyModifier as Mod, StorageProviderInSyncPolicy as InSync,
        StorageProviderPopulationPolicy as Pop,
    };
    let hydration = match policy.hydration {
        HydrationPolicy::Partial => StorageProviderHydrationPolicy::Partial,
    };
    let modifier = match policy.hydration_modifiers {
        HydrationModifiers::None => Mod::None,
    };
    let population = match policy.population {
        PopulationPolicy::Full => Pop::Full,
    };
    let hardlink = match policy.hardlinks {
        HardlinkPolicy::None => StorageProviderHardlinkPolicy::None,
    };
    // In-sync tracking of file content + attributes + timestamps (all named
    // tracking bits); `PreserveInsyncForSyncEngine` is deliberately unset.
    let in_sync = InSync::FileCreationTime
        | InSync::FileReadOnlyAttribute
        | InSync::FileHiddenAttribute
        | InSync::FileSystemAttribute
        | InSync::FileLastWriteTime
        | InSync::DirectoryCreationTime
        | InSync::DirectoryReadOnlyAttribute
        | InSync::DirectoryHiddenAttribute
        | InSync::DirectorySystemAttribute
        | InSync::DirectoryLastWriteTime;
    (hydration, modifier, population, in_sync, hardlink)
}

/// Build the native registration context through the same projected
/// `DataWriter` activation used by registration. The caller holds `MtaGuard`.
fn registration_context(id: &str) -> Result<windows::Storage::Streams::IBuffer, u32> {
    let context =
        windows::Storage::Streams::DataWriter::new().map_err(|e| super::error_code(&e))?;
    context
        .WriteBytes(id.as_bytes())
        .map_err(|e| super::error_code(&e))?;
    context.DetachBuffer().map_err(|e| super::error_code(&e))
}

/// One prepared registration: the WinRT payload is fully built and its
/// folder resolved before the caller's final admission check, so the
/// mutation in [`register_prepared`] follows that check with no further
/// waiting in between. Field order is load-bearing: `info` is declared first
/// so its COM interface is released while the `_mta` apartment marker is
/// still alive — including on refusal and error paths.
pub(crate) struct PreparedRegistration {
    info: StorageProviderSyncRootInfo,
    _mta: MtaGuard,
}

/// Builds the registration payload for one sync root. Folder resolution is
/// the slow part - it can wait for the shell to resolve the local folder -
/// so it happens here and the caller revalidates its admission afterwards,
/// immediately before [`register_prepared`] mutates anything.
pub(crate) fn prepare(request: &RegistrationRequest) -> Result<PreparedRegistration, u32> {
    // COM initialization failure is returned before any WinRT call runs.
    let mta = MtaGuard::enter().inspect_err(|&code| {
        tracing::warn!(code, "sync root COM initialization failed");
    })?;
    let (hydration, modifier, population, in_sync, hardlink) = map_policies(&request.policy);
    let info = StorageProviderSyncRootInfo::new().map_err(|e| {
        tracing::warn!(error = %e, "sync root info construction failed");
        super::error_code(&e)
    })?;
    info.SetId(&HSTRING::from(request.id.as_str()))
        .map_err(|e| {
            tracing::warn!(error = %e, "sync root SetId failed");
            super::error_code(&e)
        })?;
    let folder = resolve_folder(&request.path).inspect_err(|&code| {
        tracing::warn!(code, "sync root folder resolution failed");
    })?;
    info.SetPath(&folder).map_err(|e| super::error_code(&e))?;
    // CF_SYNC_ROOT_INFO_STANDARD exposes this context as SyncRootIdentity.
    // Persist the stable ID there so a stale registration can never authorize
    // path-based teardown of a different connection's replacement root.
    let context = registration_context(&request.id)?;
    info.SetContext(&context)
        .map_err(|e| super::error_code(&e))?;
    info.SetDisplayNameResource(&HSTRING::from(request.display.display_name.as_str()))
        .map_err(|e| super::error_code(&e))?;
    info.SetIconResource(&HSTRING::from(request.display.icon_resource.as_str()))
        .map_err(|e| {
            tracing::warn!(error = %e, "sync root icon resource failed");
            super::error_code(&e)
        })?;
    info.SetHydrationPolicy(hydration)
        .map_err(|e| super::error_code(&e))?;
    info.SetHydrationPolicyModifier(modifier)
        .map_err(|e| super::error_code(&e))?;
    info.SetPopulationPolicy(population)
        .map_err(|e| super::error_code(&e))?;
    info.SetInSyncPolicy(in_sync)
        .map_err(|e| super::error_code(&e))?;
    info.SetHardlinkPolicy(hardlink)
        .map_err(|e| super::error_code(&e))?;
    info.SetShowSiblingsAsGroup(false)
        .map_err(|e| super::error_code(&e))?;
    info.SetVersion(&HSTRING::from(request.display.version.as_str()))
        .map_err(|e| super::error_code(&e))?;
    info.SetAllowPinning(request.display.allow_pinning)
        .map_err(|e| super::error_code(&e))?;
    info.SetProviderId(GUID::from_u128(request.provider_guid.as_u128()))
        .map_err(|e| super::error_code(&e))?;
    let definitions = info
        .StorageProviderItemPropertyDefinitions()
        .map_err(|e| super::error_code(&e))?;
    let status = StorageProviderItemPropertyDefinition::new().map_err(|e| super::error_code(&e))?;
    status
        .SetId(SYNC_STATUS_PROPERTY_ID)
        .map_err(|e| super::error_code(&e))?;
    status
        .SetDisplayNameResource(&HSTRING::from(SYNC_STATUS_PROPERTY_NAME))
        .map_err(|e| super::error_code(&e))?;
    definitions
        .Append(&status)
        .map_err(|e| super::error_code(&e))?;
    Ok(PreparedRegistration { _mta: mta, info })
}

/// Registers one prepared sync root. Nothing waits here: this is the WinRT
/// mutation itself, immediately after the caller's last admission check.
pub(crate) fn register_prepared(prepared: PreparedRegistration) -> Result<(), u32> {
    StorageProviderSyncRootManager::Register(&prepared.info).map_err(|e| super::error_code(&e))
}

/// Unregister the sync root registered at `path` with the native
/// `CfUnregisterSyncRoot`. Callers treat "not found" as an
/// already-unregistered success.
///
/// The call is synchronous: it answers only after the cloud-files filter has
/// retired the root (tree traversal included), so nothing a caller does
/// afterwards — a presence check or the deletion of the root tree — can race
/// a dying sync root. WinRT's `StorageProviderSyncRootManager::Unregister`
/// offers no such boundary: it drops the registry record first while the
/// filter retires the root later. No COM apartment is involved.
pub(crate) fn unregister(path: &Path) -> Result<(), u32> {
    let path = HSTRING::from(path.to_string_lossy().as_ref());
    // SAFETY: `path` is a NUL-terminated wide string, borrowed only for the
    // duration of the synchronous call. Recorded root paths reject interior
    // NULs where they are read.
    unsafe { CfUnregisterSyncRoot(&path) }.map_err(|e| super::error_code(&e))
}

/// Retire only the WinRT registration record under `id`. This never names a
/// filesystem path and therefore cannot tear down a replacement root. The
/// COM apartment outlives the call and every projected object it uses.
pub(crate) fn unregister_id(id: &str) -> Result<bool, u32> {
    let _mta = MtaGuard::enter()?;
    match StorageProviderSyncRootManager::Unregister(&HSTRING::from(id)) {
        Ok(()) => Ok(true),
        Err(error) => {
            let code = super::error_code(&error);
            if matches!(
                code,
                2 | 33 | 161 | 1168 | 0x8007_0002 | 0x8007_0021 | 0x8007_00A1
            ) {
                Ok(false)
            } else {
                Err(code)
            }
        }
    }
}

/// One currently registered sync root on this machine/user (any provider).
pub(crate) struct RegisteredRoot {
    pub id: String,
}

/// All sync roots registered with Windows (any provider).
pub(crate) fn current_roots() -> Result<Vec<RegisteredRoot>, u32> {
    let _mta = MtaGuard::enter()?;
    let roots =
        StorageProviderSyncRootManager::GetCurrentSyncRoots().map_err(|e| super::error_code(&e))?;
    let size = roots.Size().map_err(|e| super::error_code(&e))?;
    let mut out = Vec::new();
    for index in 0..size {
        let info = roots.GetAt(index).map_err(|e| super::error_code(&e))?;
        let id = info.Id().map_err(|e| super::error_code(&e))?.to_string();
        // A deleted root's IStorageFolder can fail natively. Only its stable
        // ID is needed for identity/overlap checks; never resolve the folder
        // object during enumeration.
        out.push(RegisteredRoot { id });
    }
    Ok(out)
}

/// Queries one registration by stable ID without touching its folder object.
pub(crate) fn sync_root_info_for_id(id: &str) -> Result<StorageProviderSyncRootInfo, u32> {
    let _mta = MtaGuard::enter()?;
    StorageProviderSyncRootManager::GetSyncRootInformationForId(&HSTRING::from(id))
        .map_err(|e| super::error_code(&e))
}

/// The exact codes that prove a WinRT registration record is absent rather
/// than unreadable: `ERROR_FILE_NOT_FOUND`, `ERROR_ELEMENT_NOT_FOUND` (the
/// documented transient answer right after a successful registration) and
/// the raw `HRESULT_FROM_WIN32`/pathname forms of the same not-found answers.
/// Every other code is a real failure and is surfaced, never guessed away.
pub(crate) fn record_absent(code: u32) -> bool {
    matches!(
        code,
        2 | 33 | 161 | 1168 | 0x8007_0002 | 0x8007_0021 | 0x8007_00A1
    )
}

/// Whether the WinRT information lookup resolves this ID's registration
/// record. The answer is presence only: the projected
/// `StorageProviderSyncRootInfo` is dropped inside the apartment guard rather
/// than handed to a caller whose own guard has already retired (the lifetime
/// violation that keeps the full lookup out of the registration path). The
/// lookup is documented transient — it answers `ERROR_ELEMENT_NOT_FOUND`
/// right after a successful registration — so a `false` here is only ever
/// half of a two-surface absence proof, never by itself a re-registration
/// trigger.
pub(crate) fn sync_root_record_present(id: &str) -> Result<bool, u32> {
    let _mta = MtaGuard::enter()?;
    match StorageProviderSyncRootManager::GetSyncRootInformationForId(&HSTRING::from(id)) {
        Ok(info) => {
            drop(info);
            Ok(true)
        }
        Err(error) => {
            let code = super::error_code(&error);
            if record_absent(code) {
                Ok(false)
            } else {
                Err(code)
            }
        }
    }
}

/// Read one current-user root path from Windows' registration store without
/// resolving a WinRT folder object. `IStorageFolder` resolution can crash
/// when a registered folder was deleted.
pub(crate) fn recorded_root_path(id: &str, sid: &str) -> Result<Option<PathBuf>, u32> {
    use windows::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_INVALID_DATA, ERROR_INVALID_NAME,
    };
    use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};

    if id.is_empty() || id.contains(['\\', '/', '\0']) {
        return Err(ERROR_INVALID_NAME.0);
    }
    let key = HSTRING::from(format!(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager\{id}\UserSyncRoots"
    ));
    let sid = HSTRING::from(sid);
    let mut bytes = 0;
    // SAFETY: both strings are terminated; the first call queries the size.
    let result = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &key,
            &sid,
            RRF_RT_REG_SZ,
            None,
            None,
            Some(&mut bytes),
        )
    };
    if result == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if result.0 != 0 {
        return Err(result.0);
    }
    if !(2..=65_536).contains(&bytes) || bytes % 2 != 0 {
        return Err(ERROR_INVALID_DATA.0);
    }
    let mut data = vec![0u16; bytes as usize / 2];
    // SAFETY: `bytes` is the exact capacity of the initialized buffer.
    let result = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &key,
            &sid,
            RRF_RT_REG_SZ,
            None,
            Some(data.as_mut_ptr().cast()),
            Some(&mut bytes),
        )
    };
    if result == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if result.0 != 0 {
        return Err(result.0);
    }
    let units = data
        .get(..(bytes as usize / 2))
        .ok_or(ERROR_INVALID_DATA.0)?;
    let path = units.strip_suffix(&[0]).ok_or(ERROR_INVALID_DATA.0)?;
    if bytes % 2 != 0 || path.contains(&0) {
        return Err(ERROR_INVALID_DATA.0);
    }
    let path = PathBuf::from(String::from_utf16(path).map_err(|_| ERROR_INVALID_DATA.0)?);
    if !path.is_absolute() {
        return Err(ERROR_INVALID_DATA.0);
    }
    Ok(Some(path))
}

/// Read the icon reference one current-user record stores, without expanding
/// it (the raw REG_EXPAND_SZ text is what registration compares and writes).
/// Absent record, absent value and unreadable value all surface as errors or
/// `None` — never as a guessed icon.
pub(crate) fn recorded_icon_resource(id: &str) -> Result<Option<String>, u32> {
    use windows::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_INVALID_DATA, ERROR_INVALID_NAME,
    };
    use windows::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, RRF_NOEXPAND, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ, RegGetValueW,
    };

    if id.is_empty() || id.contains(['\\', '/', '\0']) {
        return Err(ERROR_INVALID_NAME.0);
    }
    let key = HSTRING::from(format!(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager\{id}"
    ));
    let value = HSTRING::from("IconResource");
    let mut bytes = 0;
    // SAFETY: both strings are terminated; the first call queries the size.
    let result = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &key,
            &value,
            RRF_NOEXPAND | RRF_RT_REG_EXPAND_SZ | RRF_RT_REG_SZ,
            None,
            None,
            Some(&mut bytes),
        )
    };
    if result == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if result.0 != 0 {
        return Err(result.0);
    }
    if !(2..=65_536).contains(&bytes) || bytes % 2 != 0 {
        return Err(ERROR_INVALID_DATA.0);
    }
    let mut data = vec![0u16; bytes as usize / 2];
    // SAFETY: `bytes` is the exact capacity of the initialized buffer.
    let result = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &key,
            &value,
            RRF_NOEXPAND | RRF_RT_REG_EXPAND_SZ | RRF_RT_REG_SZ,
            None,
            Some(data.as_mut_ptr().cast()),
            Some(&mut bytes),
        )
    };
    if result == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if result.0 != 0 {
        return Err(result.0);
    }
    let units = data
        .get(..(bytes as usize / 2))
        .ok_or(ERROR_INVALID_DATA.0)?;
    let text = units.strip_suffix(&[0]).ok_or(ERROR_INVALID_DATA.0)?;
    if bytes % 2 != 0 || text.contains(&0) {
        return Err(ERROR_INVALID_DATA.0);
    }
    String::from_utf16(text)
        .map(Some)
        .map_err(|_| ERROR_INVALID_DATA.0)
}
/// Read the display name Windows recorded for one custom-state property.
/// `StorageProviderSyncRootManager::Register` writes it under the root's
/// `CustomStates\<id>` key; absence means the definition is not registered.
pub(crate) fn recorded_custom_state_name(
    id: &str,
    property_id: i32,
) -> Result<Option<String>, u32> {
    use windows::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_INVALID_DATA, ERROR_INVALID_NAME,
    };
    use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};

    if id.is_empty() || id.contains(['\\', '/', '\0']) || property_id < 0 {
        return Err(ERROR_INVALID_NAME.0);
    }
    let key = HSTRING::from(format!(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager\{id}\CustomStates\{property_id}"
    ));
    let value = HSTRING::from("DisplayName");
    let mut bytes = 0;
    // SAFETY: both strings are terminated; the first call queries the size.
    let result = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &key,
            &value,
            RRF_RT_REG_SZ,
            None,
            None,
            Some(&mut bytes),
        )
    };
    if result == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if result.0 != 0 {
        return Err(result.0);
    }
    if !(2..=65_536).contains(&bytes) || bytes % 2 != 0 {
        return Err(ERROR_INVALID_DATA.0);
    }
    let mut data = vec![0u16; bytes as usize / 2];
    // SAFETY: `bytes` is the exact capacity of the initialized buffer.
    let result = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &key,
            &value,
            RRF_RT_REG_SZ,
            None,
            Some(data.as_mut_ptr().cast()),
            Some(&mut bytes),
        )
    };
    if result == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if result.0 != 0 {
        return Err(result.0);
    }
    let units = data
        .get(..(bytes as usize / 2))
        .ok_or(ERROR_INVALID_DATA.0)?;
    let text = units.strip_suffix(&[0]).ok_or(ERROR_INVALID_DATA.0)?;
    if bytes % 2 != 0 || text.contains(&0) {
        return Err(ERROR_INVALID_DATA.0);
    }
    String::from_utf16(text)
        .map(Some)
        .map_err(|_| ERROR_INVALID_DATA.0)
}

/// Resolve a filesystem path to its WinRT folder object, waiting for the
/// async operation on the calling (MTA) thread. Resolving a local folder
/// completes promptly; the wait is bounded and cancellable only by timeout.
pub(crate) fn resolve_folder(path: &Path) -> Result<StorageFolder, u32> {
    let hpath = HSTRING::from(path.to_string_lossy().as_ref());
    let operation =
        StorageFolder::GetFolderFromPathAsync(&hpath).map_err(|e| super::error_code(&e))?;
    // `AsyncStatus` discriminants: Started = 0, Completed = 1, Canceled = 2,
    // Error = 3 (windows-future generated enums). Comparing `.0` keeps the
    // code independent of the enum's derive set.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let status = operation.Status().map_err(|e| super::error_code(&e))?;
        if status.0 == AsyncStatus::Completed.0 {
            return operation.GetResults().map_err(|e| super::error_code(&e));
        }
        if status.0 != AsyncStatus::Started.0 {
            // Canceled or Error: surface the async error code when present.
            return Err(operation
                .ErrorCode()
                .map(|hr| hr.0 as u32)
                .unwrap_or(0x8000_4005));
        }
        if std::time::Instant::now() >= deadline {
            // HRESULT_FROM_WIN32(ERROR_TIMEOUT).
            return Err(0x8007_05B4);
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `S_OK` maps to the first successful initialization: the call
    /// incremented the thread's COM reference count, so one matching
    /// `CoUninitialize` is scheduled for exactly this guard.
    #[test]
    fn s_ok_schedules_the_matching_uninitialize() {
        let state = ComInit::from_hresult(0x0000_0000);
        assert_eq!(state, ComInit::Owned);
        assert!(
            state.owns_uninitialize(),
            "S_OK increments the COM refcount and schedules CoUninitialize"
        );
        assert_eq!(state.error(), None, "S_OK is not an error to return");
    }

    /// `S_FALSE` is still a successful, reference-counted `CoInitializeEx`
    /// call (the apartment was already initialized in this mode): it also
    /// incremented the thread's COM reference count and therefore schedules
    /// the matching `CoUninitialize` — it is **not** "someone else's"
    /// initialization to leave alone.
    #[test]
    fn s_false_schedules_the_matching_uninitialize() {
        let state = ComInit::from_hresult(0x0000_0001);
        assert_eq!(state, ComInit::AlreadyInitialized);
        assert!(
            state.owns_uninitialize(),
            "S_FALSE is a successful refcounted CoInitializeEx and requires the matching CoUninitialize"
        );
        assert_eq!(state.error(), None, "S_FALSE is not an error to return");
    }

    /// `RPC_E_CHANGED_MODE` and every other failure HRESULT are returned as
    /// errors and the COM-using call never proceeds on them.
    #[test]
    fn rpc_e_changed_mode_is_an_error_never_a_success() {
        let rpc_e_changed_mode = 0x8001_0106;
        let state = ComInit::from_hresult(rpc_e_changed_mode);
        assert_eq!(
            state,
            ComInit::Failed {
                hresult: rpc_e_changed_mode
            }
        );
        assert!(!state.owns_uninitialize());
        assert_eq!(state.error(), Some(rpc_e_changed_mode));

        // Any other failure (e.g. E_OUTOFMEMORY) is likewise an error and
        // never schedules teardown of an apartment the failed call never
        // initialized.
        let other = 0x8007_000E;
        let state = ComInit::from_hresult(other);
        assert_eq!(
            state,
            ComInit::Failed { hresult: other },
            "no failure is ever interpreted as S_OK/S_FALSE"
        );
        assert!(!state.owns_uninitialize());
        assert_eq!(state.error(), Some(other));
    }

    /// Exactly the two successful HRESULTs schedule `CoUninitialize` (`S_OK`
    /// and `S_FALSE`); the success codes are distinct from the error codes in
    /// the mapping, exhaustively over the three documented outcomes.
    #[test]
    fn only_success_codes_schedule_teardown() {
        for hresult in [
            0x0000_0000u32,
            0x0000_0001,
            0x8001_0106,
            0x8000_4005,
            0x8007_000E,
        ] {
            let state = ComInit::from_hresult(hresult);
            let should_uninit = hresult == 0x0000_0000 || hresult == 0x0000_0001;
            assert_eq!(
                state.owns_uninitialize(),
                should_uninit,
                "both S_OK (0) and S_FALSE (1) schedule one CoUninitialize (hresult={hresult:#010x})"
            );
            let should_error = !should_uninit;
            assert_eq!(
                state.error().is_some(),
                should_error,
                "only S_OK/S_FALSE are successes (hresult={hresult:#010x})"
            );
        }
    }

    /// `map_init_result` preserves the HRESULT bits for errors (so callers
    /// return the exact code, e.g. `RPC_E_CHANGED_MODE`), and models the two
    /// success codes by value.
    #[test]
    fn mapping_preserves_exact_hresult_bits() {
        let raw = windows::core::HRESULT(0x8001_0106u32 as i32);
        assert_eq!(
            map_init_result(raw),
            ComInit::Failed {
                hresult: 0x8001_0106
            }
        );
        assert_eq!(map_init_result(windows::core::HRESULT(0)), ComInit::Owned);
        assert_eq!(
            map_init_result(windows::core::HRESULT(1)),
            ComInit::AlreadyInitialized
        );
    }

    /// Every teardown path of the guard for successful results, driven
    /// through the pure `from_state`/`take_teardown` seam without issuing a
    /// COM call: `S_OK` and `S_FALSE` each build a guard whose scheduled
    /// `CoUninitialize` fires exactly once — never twice, never zero times.
    #[test]
    fn guard_teardown_paths_success_is_one_shot_per_call() {
        for hresult in [0x0000_0000u32, 0x0000_0001] {
            let state = ComInit::from_hresult(hresult);
            let mut guard = MtaGuard::from_state(state).unwrap_or_else(|code| {
                panic!("success {hresult:#010x} must build a guard, got error {code:#010x}")
            });
            assert!(
                guard.take_teardown(),
                "successful {hresult:#010x} schedules exactly one teardown"
            );
            assert!(
                !guard.take_teardown(),
                "the scheduled teardown is one-shot for {hresult:#010x}"
            );
            // Dropping after the one-shot was consumed performs no second
            // teardown: Drop's only COM call is gated by `take_teardown`.
            drop(guard);
        }
    }

    /// The failed-HRESULT teardown path: `RPC_E_CHANGED_MODE` and every other
    /// failure return the exact HRESULT and build no guard at all, so no
    /// teardown can ever be scheduled or run.
    #[test]
    fn guard_teardown_paths_failures_schedule_nothing() {
        for hresult in [0x8001_0106u32, 0x8000_4005, 0x8007_000E] {
            let state = ComInit::from_hresult(hresult);
            match MtaGuard::from_state(state) {
                Ok(_) => panic!(
                    "failed HRESULT {hresult:#010x} must not build a guard (no teardown may be scheduled)"
                ),
                Err(code) => assert_eq!(code, hresult, "the exact HRESULT is returned unchanged"),
            }
        }
    }

    /// The full raw-HRESULT-to-guard pipeline preserves the exact HRESULT
    /// bits end-to-end (`map_init_result` -> `MtaGuard::from_state`), and
    /// `RPC_E_CHANGED_MODE` stops before any COM-using call.
    #[test]
    fn enter_pipeline_preserves_exact_hresult_bits() {
        let raw = windows::core::HRESULT(0x8001_0106u32 as i32);
        let err = MtaGuard::from_state(map_init_result(raw))
            .expect_err("RPC_E_CHANGED_MODE must stop before any COM call");
        assert_eq!(
            err, 0x8001_0106,
            "the raw HRESULT bits are preserved exactly"
        );

        let raw = windows::core::HRESULT(0x8007_000Eu32 as i32);
        let err = MtaGuard::from_state(map_init_result(raw))
            .expect_err("a failed HRESULT must stop before any COM call");
        assert_eq!(
            err, 0x8007_000E,
            "the raw HRESULT bits are preserved exactly"
        );
    }

    /// The DataWriter factory remains usable after the first thread's MTA
    /// lifetime ends and COM is explicitly asked to unload unused libraries.
    /// Each iteration constructs the real projected registration context on a
    /// fresh thread, then drops both the projected objects and its MTA guard.
    #[test]
    fn projected_context_construction_survives_separate_mta_lifetimes() {
        const ID: &str = "HFDrive!S-1-5-21-1-2-3-1001!context-lifetime";
        for lifetime in 0..2 {
            std::thread::spawn(move || {
                let mta = MtaGuard::enter().unwrap_or_else(|code| {
                    panic!("MTA lifetime {lifetime} init failed: {code:#x}")
                });
                let context = registration_context(ID).unwrap_or_else(|code| {
                    panic!("MTA lifetime {lifetime} context construction failed: {code:#x}")
                });
                assert_eq!(
                    context.Length().expect("detached context buffer length"),
                    ID.len() as u32,
                    "the projected context contains the complete registration ID"
                );
                drop(context);
                drop(mta);
                // SAFETY: this thread has released its projected objects and
                // balanced CoInitializeEx. The process-lifetime MTA usage
                // reference must keep the cached factory's DLL loaded.
                unsafe { windows::Win32::System::Com::CoFreeUnusedLibraries() };
            })
            .join()
            .unwrap_or_else(|_| panic!("MTA lifetime {lifetime} panicked"));
        }
    }
    #[test]
    fn prepared_registration_advertises_the_sync_status_property() {
        let directory = tempfile::tempdir().unwrap();
        let request = RegistrationRequest {
            id: "HFDrive!S-1-5-21-1-2-3-1001!custom-state".to_owned(),
            path: directory.path().to_path_buf(),
            provider_guid: Uuid::new_v4(),
            display: RootDisplay {
                display_name: "HF Drive custom state test".to_owned(),
                icon_resource: crate::cfapi::registration::ICON_RESOURCE.to_owned(),
                version: "0.1.0".to_owned(),
                allow_pinning: true,
            },
            policy: crate::cfapi::registration::SYNC_POLICY,
        };
        let prepared = prepare(&request).unwrap();
        let definitions = prepared
            .info
            .StorageProviderItemPropertyDefinitions()
            .unwrap();
        assert_eq!(definitions.Size().unwrap(), 1);
        let definition = definitions.GetAt(0).unwrap();
        assert_eq!(definition.Id().unwrap(), SYNC_STATUS_PROPERTY_ID);
        assert_eq!(
            definition.DisplayNameResource().unwrap().to_string_lossy(),
            SYNC_STATUS_PROPERTY_NAME
        );
    }
    #[test]
    fn absent_record_codes_cover_normalized_hresults() {
        for code in [2, 33, 161, 1168] {
            assert!(record_absent(code), "normalized absence code {code}");
        }
        for raw in [0x8007_0002u32, 0x8007_0021, 0x8007_00A1] {
            let error = windows::core::Error::from_hresult(windows::core::HRESULT(raw as _));
            assert!(
                record_absent(crate::ffi::error_code(&error)),
                "raw absence HRESULT {raw:#x}"
            );
        }
    }
}
