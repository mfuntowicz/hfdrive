//! Authorized live acceptance: native HF content hydrated through real
//! Windows CFAPI, read-only, independent of the known S3 native-object
//! visibility failure.
//!
//! # Gates
//!
//! Ignored by default. Requires `HFDRIVE_LIVE_ACCEPTANCE=1`, the fixed
//! production public client, and a completed setup wizard sign-in +
//! supplemental S3 record for `mfuntowicz/drive-dev`. Real
//! network operations run only against that development fixture; the CFAPI
//! root is the explicitly authorized disposable directory
//! `F:\Workspace\hfdrive\artifacts\acceptance\live-hf-root`, which must be
//! empty before the run.
//!
//! # Flow
//!
//! 1. Restore the provider `AuthManager` (real OAuth state) and read the
//!    current account profile.
//! 2. `NativeApi::new_with_budget` + `NativeControl` against
//!    `https://huggingface.co` with a temp Xet cache; verify the fixture's
//!    stable owner/bucket identities.
//! 3. Load the persisted `SetupRecord` for `mfuntowicz/drive-dev` and its
//!    `credential_ref` supplemental record through the exact connection-bound
//!    DPAPI context/entropy production storage uses
//!    (`hfdrive_provider::{setup, storage}`).
//! 4. Publish a valid managed workspace under a fresh owned
//!    `.hfdrive/probes/<uuid>/` prefix with one small text file: real native Xet
//!    payload upload, `initialize`, `CatalogWriter`, `CommitV1`, `HeadV1`,
//!    `VersionV1`, `PublicationCandidate`, guarded `initialize_if_absent`.
//!    Payload bytes never travel over S3.
//! 5. Read the actual native HEAD/catalog/commit/version records and ranged
//!    payload back through `NativeControl`/`NativeBucketStore`, asserting
//!    exact bytes and metadata. No read-back path consults S3.
//! 6. Start a real read-only `SyncEngine`/`LiveRemote` runtime on the
//!    authorized root with a temporary engine state directory, connect CFAPI,
//!    wait bounded for the placeholder, open it to force hydration, and assert
//!    the exact bytes. `engine.drain`, unregister and probe-prefix cleanup run
//!    best-effort even when the run fails.
//!
//! # Security
//!
//! Real OAuth credentials and the DPAPI supplemental record are used exactly
//! as production loads them. No secret, token, credential or raw ciphertext is
//! printed or formatted anywhere; the decrypted record lives in the zeroizing
//! buffer returned by `CredentialStore::load_record` and is only handed to
//! `SupplementalCredentialRecord::decode`. There is no fake auth, bucket, or
//! remote response in this file. Cleanup deletes exactly the keys recorded
//! before this run's first external effect, all under this run's unique
//! `.hfdrive/probes/<run-id>/` prefix — never user data.
//!
//! # Why a probe store sits under `PublicationCoordinator`
//!
//! The persisted supplemental record is bound (workspace + prefix) to the
//! wizard's managed prefix, and `PublicationBinding::matches_record` requires
//! exact workspace/prefix agreement, so `S3Transport` cannot act as the
//! coordinator's `PublicationStore` for a fresh probe workspace. The public
//! `PublicationStore` seam is implemented below over `S3Transport::probe()`
//! (`.hfdrive/probes/<run-id>/…`, exactly the namespace `CapabilityProbe` uses),
//! keeping both required guarantees: the production DPAPI-bound
//! `S3Transport::bind` and a new unique probe prefix per run. S3 is used only
//! for the conditional HEAD create; every read-back assertion is native.

use std::ffi::{OsStr, c_void};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use hfdrive_auth::{AuthConfig, AuthManager};
use hfdrive_core::catalog::{CatalogWriter, InMemoryPageStore, PageSink};
use hfdrive_core::format::{
    self, ChangeKind, CommitV1, DisplayMetadata, HeadV1, IndexValue, ItemChange, ItemKind,
    ItemRecord, VersionV1,
};
use hfdrive_core::ids::{
    CommitId, ConnectionId, DeviceId, GenerationId, ItemId, OperationId, SnapshotId, UploadId,
    VersionId, WorkspaceId,
};
use hfdrive_core::storage::{
    BucketBinding, BucketId, BucketName, ByteRange, DriveBinding, ImmutableKey, Namespace,
    ObjectRef, OwnerId, OwnerKind, RemotePrefix, Sha256Digest, StableSnapshot,
};
use hfdrive_hf::wire_budget::WireBudget;
use hfdrive_hf::{
    HeadFormat, HeadRead, NativeApi, NativeBucketStore, NativeConfig, NativeControl, NativeError,
    OwnerLocator,
};
use hfdrive_provider::scheduler::Scheduler;
use hfdrive_provider::sync::remote::LiveRemote;
use hfdrive_provider::sync::{
    ConnectionConfig, ConnectionServices, EngineConfig, SyncEngine, registry,
};
use hfdrive_publication::coordinator::{
    HeadVersion, InitOutcome, PublicationCandidate, PublicationCoordinator, PublicationStore,
};
use hfdrive_publication::transport::{MetadataRecord, ProbeNamespace};
use hfdrive_publication::{
    AccountIdentity, BoundedRecord, OpaqueEtag, ProbeKey, ProbeRecord, PublicationBinding,
    PublicationError, PublishOutcome, S3Transport, SupplementalCredentialRecord,
};
use hfdrive_state::{ConnectionMode, SetupDraft, StatePaths, StateStore};
use hfdrive_windows::credentials::{CredentialStore, RecordName};
use tokio_util::sync::CancellationToken;

// ---------------------------------------------------------------------------
// Authorized development fixture (only this bucket is ever touched)
// ---------------------------------------------------------------------------

const FIXTURE_OWNER: &str = "mfuntowicz";
const FIXTURE_BUCKET: &str = "drive-dev";
const FIXTURE_OWNER_ID: &str = "5e67c47c100906368940747e";
const FIXTURE_BUCKET_ID: &str = "6af82718bf8a687cc9db3396";
const HF_ENDPOINT: &str = "https://huggingface.co";
const LIVE_ROOT: &str = r"F:\Workspace\hfdrive\artifacts\acceptance\live-hf-root";
const FILE_NAME: &str = "hello-xet.txt";
const FILE_BYTES: &[u8] = b"Hello from the HF Drive live native acceptance harness.\n";
const FILE_MODIFIED_AT: &str = "2026-11-14T00:00:00Z";
const PLACEHOLDER_WAIT: Duration = Duration::from_secs(120);

type LiveResult<T> = Result<T, String>;
type ProbeRemote = LiveRemote<AuthManager, S3Transport>;

fn err(context: &str, detail: impl std::fmt::Display) -> String {
    format!("{context}: {detail}")
}

/// Every check is an assertion expressed as `Err`; the test fails on the
/// returned error only after best-effort cleanup has run.
fn ensure(condition: bool, message: &str) -> LiveResult<()> {
    if condition {
        Ok(())
    } else {
        Err(message.to_owned())
    }
}

/// Accumulates teardown failures instead of overwriting the previous reason,
/// so the final diagnostic names every stage that failed.
fn push_teardown(slot: &mut Option<String>, text: String) {
    *slot = Some(match slot.take() {
        Some(previous) => format!("{previous}; {text}"),
        None => text,
    });
}

// ---------------------------------------------------------------------------
// Entry point: gates first, cleanup always
// ---------------------------------------------------------------------------

#[ignore = "authorized live HF and CFAPI acceptance only; requires HFDRIVE_LIVE_ACCEPTANCE=1 and the fixed production client"]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_xet_file_hydrates_through_cfapi() {
    if std::env::var_os("HFDRIVE_LIVE_ACCEPTANCE").is_none() {
        eprintln!(
            "skipped: set HFDRIVE_LIVE_ACCEPTANCE=1 to authorize live network and CFAPI effects"
        );
        return;
    }
    let run_id = uuid::Uuid::new_v4();
    let mut cleanup = Cleanup::new(run_id);
    let outcome = live_run(run_id, &mut cleanup).await;
    let teardown = cleanup.run().await;
    // When both the run and the teardown fail, both failures — and the
    // collected deletion errors and affected paths — are reported together:
    // neither is lost behind the other's panic.
    match (outcome, teardown) {
        (Ok(()), None) => {}
        (Err(failure), None) => panic!("live native acceptance failed: {failure}"),
        (Ok(()), Some(teardown)) => panic!("live native acceptance teardown failed: {teardown}"),
        (Err(failure), Some(teardown)) => {
            panic!("live native acceptance failed: {failure}; teardown also failed: {teardown}")
        }
    }
}

// ---------------------------------------------------------------------------
// Best-effort teardown (always runs: engine drain, unregister, prefix cleanup)
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DirectoryIdentity {
    volume_serial_number: u64,
    file_id: [u8; 16],
}

/// The original handle comes from the same atomic operation that exclusively
/// creates the directory. Cleanup separately binds the pathname with delete
/// sharing denied and accepts it only when its volume/file ID matches.
struct CreatedDirectoryGuard {
    path: PathBuf,
    identity_handle: std::fs::File,
    identity: DirectoryIdentity,
}

impl CreatedDirectoryGuard {
    fn create(path: &Path) -> Result<Self, String> {
        let identity_handle = create_directory_exclusive(path)?;
        let identity = directory_identity(&identity_handle)
            .map_err(|failure| format!("{}: {failure}", path.display()))?;
        Ok(Self {
            path: path.to_owned(),
            identity_handle,
            identity,
        })
    }

    /// Deny replacement during admission, registration, and fixture effects
    /// without requesting DELETE access; production registration remains
    /// sharing-compatible with this verified read handle.
    fn bind_verified_path(&self) -> Result<std::fs::File, String> {
        self.bind_path(false)
    }

    fn bind_for_cleanup(&self) -> Result<std::fs::File, String> {
        self.bind_path(true)
    }

    fn bind_path(&self, for_cleanup: bool) -> Result<std::fs::File, String> {
        const DELETE: u32 = 0x0001_0000;
        const GENERIC_READ: u32 = 0x8000_0000;
        const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
        const FILE_SHARE_READ: u32 = 0x0000_0001;
        const FILE_SHARE_WRITE: u32 = 0x0000_0002;
        const OPEN_EXISTING: u32 = 3;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

        let wide = wide_path(&self.path);
        let access = GENERIC_READ | FILE_READ_ATTRIBUTES | if for_cleanup { DELETE } else { 0 };
        let share = if for_cleanup {
            FILE_SHARE_READ
        } else {
            FILE_SHARE_READ | FILE_SHARE_WRITE
        };
        // SAFETY: `wide` is NUL-terminated and lives through the call.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                access,
                share,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if raw.is_null() || raw == (-1isize as *mut c_void) {
            return Err(format!(
                "opening {} for cleanup failed: {}",
                self.path.display(),
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: CreateFileW returned a new, valid handle with one owner.
        let bound = unsafe { std::fs::File::from_raw_handle(raw) };
        if directory_identity(&self.identity_handle)? != self.identity {
            return Err("the original directory identity changed".to_owned());
        }
        if directory_identity(&bound)? != self.identity {
            return Err(format!(
                "the child directory at {} no longer has the created volume/file identity",
                self.path.display()
            ));
        }
        let attributes = attribute_tag(&bound)?;
        if attributes.file_attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
            return Err(format!("{} is no longer a directory", self.path.display()));
        }
        if attributes.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(format!(
                "the child directory at {} became a reparse point; its target is retained",
                self.path.display()
            ));
        }
        Ok(bound)
    }

    fn delete_tree_if_still_ours(self, remove_children: bool) -> Result<(), String> {
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        let cleanup = self.bind_for_cleanup()?;
        if remove_children {
            delete_directory_contents(&cleanup)?;
        }
        if directory_identity(&cleanup)? != self.identity {
            return Err("the cleanup directory identity changed".to_owned());
        }
        if attribute_tag(&cleanup)?.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err("the cleanup root became a reparse point".to_owned());
        }
        mark_deleted(&cleanup)
    }
}

type NativeHandle = *mut c_void;

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: NativeHandle,
    object_name: *mut UnicodeString,
    attributes: u32,
    security_descriptor: *const c_void,
    security_quality_of_service: *const c_void,
}

#[repr(C)]
struct IoStatusBlock {
    status: i32,
    information: usize,
}

#[repr(C)]
struct FileDispositionInfo {
    delete_file: bool,
}

#[repr(C)]
struct FileAttributeTagInfo {
    file_attributes: u32,
    reparse_tag: u32,
}

#[repr(C)]
struct FileNamesInformation {
    next_entry_offset: u32,
    file_index: u32,
    file_name_length: u32,
    file_name: [u16; 1],
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtCreateFile(
        file_handle: *mut NativeHandle,
        desired_access: u32,
        object_attributes: *const ObjectAttributes,
        io_status_block: *mut IoStatusBlock,
        allocation_size: *const i64,
        file_attributes: u32,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
        ea_buffer: *const c_void,
        ea_length: u32,
    ) -> i32;
    fn NtQueryDirectoryFile(
        file_handle: NativeHandle,
        event: NativeHandle,
        apc_routine: *const c_void,
        apc_context: *const c_void,
        io_status_block: *mut IoStatusBlock,
        file_information: *mut c_void,
        length: u32,
        file_information_class: u32,
        return_single_entry: bool,
        file_name: *const UnicodeString,
        restart_scan: bool,
    ) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateFileW(
        name: *const u16,
        desired_access: u32,
        share_mode: u32,
        security_attributes: *const c_void,
        creation_disposition: u32,
        flags_and_attributes: u32,
        template_file: NativeHandle,
    ) -> NativeHandle;
    fn GetFileInformationByHandleEx(
        handle: NativeHandle,
        information_class: i32,
        information: *mut c_void,
        buffer_size: u32,
    ) -> i32;
    fn SetFileInformationByHandle(
        handle: NativeHandle,
        information_class: i32,
        information: *const c_void,
        buffer_size: u32,
    ) -> i32;
    fn DeviceIoControl(
        handle: NativeHandle,
        control_code: u32,
        input: *const c_void,
        input_size: u32,
        output: *mut c_void,
        output_size: u32,
        bytes_returned: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
}

/// Exclusive directory creation and original-handle return are one native
/// operation; no pathname reopen can adopt a replacement's baseline identity.
fn create_directory_exclusive(path: &Path) -> Result<std::fs::File, String> {
    const GENERIC_READ: u32 = 0x8000_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const FILE_SHARE_DELETE: u32 = 0x0000_0004;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
    const FILE_CREATE: u32 = 2;
    const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
    const FILE_OPEN_FOR_BACKUP_INTENT: u32 = 0x0000_4000;
    const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;

    let mut wide = native_path(path)?;
    let mut name = UnicodeString {
        length: ((wide.len() - 1) * size_of::<u16>()) as u16,
        maximum_length: (wide.len() * size_of::<u16>()) as u16,
        buffer: wide.as_mut_ptr(),
    };
    let attributes = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: std::ptr::null_mut(),
        object_name: &mut name,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: std::ptr::null(),
        security_quality_of_service: std::ptr::null(),
    };
    let mut raw = std::ptr::null_mut();
    // SAFETY: IoStatusBlock is a plain native output structure.
    let mut io_status: IoStatusBlock = unsafe { zeroed() };
    // SAFETY: all pointers remain valid for the synchronous call and `wide`
    // stays NUL-terminated for its entire duration.
    let status = unsafe {
        NtCreateFile(
            &mut raw,
            GENERIC_READ | FILE_READ_ATTRIBUTES,
            &attributes,
            &mut io_status,
            std::ptr::null(),
            FILE_ATTRIBUTE_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_CREATE,
            FILE_DIRECTORY_FILE | FILE_OPEN_FOR_BACKUP_INTENT | FILE_OPEN_REPARSE_POINT,
            std::ptr::null(),
            0,
        )
    };
    if status < 0 {
        return Err(format!(
            "NtCreateFile(FILE_CREATE, FILE_DIRECTORY_FILE) failed with NTSTATUS 0x{:08x}",
            status as u32
        ));
    }
    // SAFETY: successful NtCreateFile returned a new handle with one owner.
    Ok(unsafe { std::fs::File::from_raw_handle(raw) })
}

fn native_path(path: &Path) -> Result<Vec<u16>, String> {
    let absolute = std::path::absolute(path)
        .map_err(|failure| format!("resolving {} failed: {failure}", path.display()))?;
    let wide: Vec<u16> = OsStr::new(absolute.as_os_str()).encode_wide().collect();
    let extended: Vec<u16> = OsStr::new(r"\\?\").encode_wide().collect();
    let extended_unc: Vec<u16> = OsStr::new(r"\\?\UNC\").encode_wide().collect();
    let unc: Vec<u16> = OsStr::new(r"\\").encode_wide().collect();
    let nt_dos: Vec<u16> = OsStr::new(r"\??\").encode_wide().collect();
    let nt_unc: Vec<u16> = OsStr::new(r"\??\UNC\").encode_wide().collect();
    let mut native = if wide.starts_with(&extended_unc) {
        [nt_unc, wide[extended_unc.len()..].to_vec()].concat()
    } else if wide.starts_with(&extended) {
        [nt_dos, wide[extended.len()..].to_vec()].concat()
    } else if wide.starts_with(&unc) {
        [nt_unc, wide[unc.len()..].to_vec()].concat()
    } else {
        [nt_dos, wide].concat()
    };
    native.push(0);
    Ok(native)
}

fn wide_path(path: &Path) -> Vec<u16> {
    OsStr::new(path.as_os_str())
        .encode_wide()
        .chain(Some(0))
        .collect()
}

fn directory_identity(handle: &std::fs::File) -> Result<DirectoryIdentity, String> {
    const FILE_ID_INFO: i32 = 18;
    // SAFETY: DirectoryIdentity has the exact FILE_ID_INFO C layout.
    let mut info: DirectoryIdentity = unsafe { zeroed() };
    // SAFETY: `info` is a valid, correctly sized output buffer.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle.as_raw_handle(),
            FILE_ID_INFO,
            &mut info as *mut DirectoryIdentity as *mut c_void,
            size_of::<DirectoryIdentity>() as u32,
        )
    };
    if ok == 0 {
        return Err(format!(
            "GetFileInformationByHandleEx(FileIdInfo) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(info)
}

fn attribute_tag(handle: &std::fs::File) -> Result<FileAttributeTagInfo, String> {
    const FILE_ATTRIBUTE_TAG_INFO: i32 = 9;
    // SAFETY: FileAttributeTagInfo has the exact native C layout.
    let mut info: FileAttributeTagInfo = unsafe { zeroed() };
    // SAFETY: `info` is a valid, correctly sized output buffer.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle.as_raw_handle(),
            FILE_ATTRIBUTE_TAG_INFO,
            &mut info as *mut FileAttributeTagInfo as *mut c_void,
            size_of::<FileAttributeTagInfo>() as u32,
        )
    };
    if ok == 0 {
        return Err(format!(
            "GetFileInformationByHandleEx(FileAttributeTagInfo) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(info)
}

fn directory_names(directory: &std::fs::File) -> Result<Vec<Vec<u16>>, String> {
    const FILE_NAMES_INFORMATION: u32 = 12;
    const STATUS_NO_MORE_FILES: u32 = 0x8000_0006;

    let mut names = Vec::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut restart = true;
    loop {
        // SAFETY: IoStatusBlock is a plain native output structure.
        let mut io_status: IoStatusBlock = unsafe { zeroed() };
        // SAFETY: the output buffer is writable and lives through the call;
        // the directory handle remains open and no APC/context is supplied.
        let status = unsafe {
            NtQueryDirectoryFile(
                directory.as_raw_handle(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                &mut io_status,
                buffer.as_mut_ptr() as *mut c_void,
                buffer.len() as u32,
                FILE_NAMES_INFORMATION,
                false,
                std::ptr::null(),
                restart,
            )
        };
        restart = false;
        if status as u32 == STATUS_NO_MORE_FILES {
            break;
        }
        if status < 0 {
            return Err(format!(
                "NtQueryDirectoryFile failed with NTSTATUS 0x{:08x}",
                status as u32
            ));
        }
        if io_status.information == 0 {
            break;
        }
        let mut offset = 0usize;
        loop {
            // SAFETY: each entry begins within the returned buffer and the
            // native variable-length name is bounded by FileNameLength.
            let entry = unsafe { &*(buffer.as_ptr().add(offset) as *const FileNamesInformation) };
            let name_len = entry.file_name_length as usize / size_of::<u16>();
            // SAFETY: FileName immediately follows the fixed native header.
            let name = unsafe { std::slice::from_raw_parts(entry.file_name.as_ptr(), name_len) };
            if name != [46u16] && name != [46u16, 46u16] {
                names.push(name.to_vec());
            }
            if entry.next_entry_offset == 0 {
                break;
            }
            offset += entry.next_entry_offset as usize;
        }
    }
    Ok(names)
}

fn open_relative(directory: &std::fs::File, name: &[u16]) -> Result<std::fs::File, String> {
    const DELETE: u32 = 0x0001_0000;
    const GENERIC_READ: u32 = 0x8000_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const FILE_OPEN: u32 = 1;
    const FILE_OPEN_FOR_BACKUP_INTENT: u32 = 0x0000_4000;
    const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;

    let mut wide = name.to_vec();
    wide.push(0);
    let mut name = UnicodeString {
        length: std::mem::size_of_val(name) as u16,
        maximum_length: (wide.len() * size_of::<u16>()) as u16,
        buffer: wide.as_mut_ptr(),
    };
    let attributes = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: directory.as_raw_handle(),
        object_name: &mut name,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: std::ptr::null(),
        security_quality_of_service: std::ptr::null(),
    };
    let mut raw = std::ptr::null_mut();
    // SAFETY: IoStatusBlock is a plain native output structure.
    let mut io_status: IoStatusBlock = unsafe { zeroed() };
    // SAFETY: the relative name and object attributes remain live for the
    // synchronous call. FILE_OPEN_REPARSE_POINT opens the link itself.
    let status = unsafe {
        NtCreateFile(
            &mut raw,
            DELETE | GENERIC_READ | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            &attributes,
            &mut io_status,
            std::ptr::null(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_OPEN,
            FILE_OPEN_FOR_BACKUP_INTENT | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            std::ptr::null(),
            0,
        )
    };
    if status < 0 {
        return Err(format!(
            "relative NtCreateFile failed with NTSTATUS 0x{:08x}",
            status as u32
        ));
    }
    // SAFETY: successful NtCreateFile returned a new handle with one owner.
    Ok(unsafe { std::fs::File::from_raw_handle(raw) })
}

fn delete_directory_contents(directory: &std::fs::File) -> Result<(), String> {
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    for name in directory_names(directory)? {
        let display_name = String::from_utf16_lossy(&name);
        let child = open_relative(directory, &name)
            .map_err(|failure| format!("opening child {display_name:?}: {failure}"))?;
        let attributes = attribute_tag(&child)?;
        if attributes.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
            && attributes.file_attributes & FILE_ATTRIBUTE_DIRECTORY != 0
        {
            delete_directory_contents(&child)
                .map_err(|failure| format!("deleting child {display_name:?}: {failure}"))?;
        }
        // Files, empty directories, and reparse points themselves are marked
        // on their exact relative handles. No link target is enumerated.
        mark_deleted(&child).map_err(|failure| format!("deleting {display_name:?}: {failure}"))?;
    }
    Ok(())
}

fn mark_deleted(handle: &std::fs::File) -> Result<(), String> {
    const FILE_DISPOSITION_INFO: i32 = 4;
    let disposition = FileDispositionInfo { delete_file: true };
    // SAFETY: this operates on the exact identity-verified cleanup handle.
    let ok = unsafe {
        SetFileInformationByHandle(
            handle.as_raw_handle(),
            FILE_DISPOSITION_INFO,
            &disposition as *const FileDispositionInfo as *const c_void,
            size_of::<FileDispositionInfo>() as u32,
        )
    };
    if ok == 0 {
        return Err(format!(
            "SetFileInformationByHandle(FileDispositionInfo) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn make_junction(path: &Path, target: &Path) -> Result<(), String> {
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const FILE_SHARE_DELETE: u32 = 0x0000_0004;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00a4;
    const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xa000_0003;

    let mut substitute = native_path(target)?;
    let split = substitute.len() - 1;
    if substitute.get(split.wrapping_sub(1)) != Some(&92) {
        substitute.insert(split, 92);
    }
    let absolute = std::path::absolute(target)
        .map_err(|failure| format!("resolving junction target failed: {failure}"))?;
    let mut print: Vec<u16> = OsStr::new(absolute.as_os_str()).encode_wide().collect();
    if print.last() != Some(&92) {
        print.push(92);
    }
    print.push(0);
    let substitute_bytes = (substitute.len() - 1) * size_of::<u16>();
    let print_bytes = (print.len() - 1) * size_of::<u16>();
    let data_length = 8 + substitute_bytes + 2 + print_bytes + 2;
    let mut buffer = vec![0u8; 8 + data_length];
    buffer[0..4].copy_from_slice(&IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
    buffer[4..6].copy_from_slice(&(data_length as u16).to_le_bytes());
    buffer[10..12].copy_from_slice(&(substitute_bytes as u16).to_le_bytes());
    buffer[12..14].copy_from_slice(&((substitute_bytes + 2) as u16).to_le_bytes());
    buffer[14..16].copy_from_slice(&(print_bytes as u16).to_le_bytes());
    // SAFETY: native UTF-16 data is copied into the correctly sized reparse
    // buffer, including each name's terminating NUL.
    unsafe {
        std::ptr::copy_nonoverlapping(
            substitute.as_ptr(),
            buffer.as_mut_ptr().add(16) as *mut u16,
            substitute.len(),
        );
        std::ptr::copy_nonoverlapping(
            print.as_ptr(),
            buffer.as_mut_ptr().add(16 + substitute_bytes + 2) as *mut u16,
            print.len(),
        );
    }
    let wide = wide_path(path);
    // SAFETY: `wide` is NUL-terminated and lives through the call.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if raw.is_null() || raw == (-1isize as *mut c_void) {
        return Err(format!(
            "opening junction fixture failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: CreateFileW returned a new handle with one owner.
    let handle = unsafe { std::fs::File::from_raw_handle(raw) };
    // SAFETY: the input is a correctly sized mount-point reparse buffer and
    // no output buffer or overlapped context is supplied.
    let ok = unsafe {
        DeviceIoControl(
            handle.as_raw_handle(),
            FSCTL_SET_REPARSE_POINT,
            buffer.as_ptr() as *const c_void,
            buffer.len() as u32,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(format!(
            "FSCTL_SET_REPARSE_POINT failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[test]
fn live_directory_guard_rejects_reparse_root_without_touching_target() {
    let base = tempfile::tempdir().expect("temporary live fixture base");
    let root = base.path().join("junction-root");
    let target = base.path().join("outside-target");
    std::fs::create_dir(&target).expect("create outside target");
    std::fs::write(target.join("user-data"), b"outside the authorized root")
        .expect("write outside target data");
    let guard = CreatedDirectoryGuard::create(&root).expect("create original root");
    if let Err(failure) = make_junction(&root, &target) {
        eprintln!(
            "skipping junction regression: this OS cannot create the fixture junction: {failure}"
        );
        return;
    }
    assert_eq!(
        directory_identity(&guard.identity_handle).expect("original identity remains queryable"),
        guard.identity,
        "the junction fixture must preserve the root file identity"
    );

    let reason = guard
        .delete_tree_if_still_ours(true)
        .expect_err("a redirected root must be retained");
    assert!(reason.contains("reparse point"), "{reason}");
    assert_eq!(
        std::fs::read(target.join("user-data")).expect("junction target survives"),
        b"outside the authorized root"
    );
}

#[test]
fn live_directory_guard_deletes_child_junction_without_touching_target() {
    let base = tempfile::tempdir().expect("temporary live fixture base");
    let root = base.path().join("owned-root");
    let target = base.path().join("outside-target");
    std::fs::create_dir(&target).expect("create outside target");
    std::fs::write(target.join("user-data"), b"outside the authorized root")
        .expect("write outside target data");
    let guard = CreatedDirectoryGuard::create(&root).expect("create original root");
    let link = root.join("child-junction");
    std::fs::create_dir(&link).expect("create child junction directory");
    if let Err(failure) = make_junction(&link, &target) {
        eprintln!(
            "skipping child junction regression: this OS cannot create the fixture junction: {failure}"
        );
        return;
    }

    guard
        .delete_tree_if_still_ours(true)
        .expect("delete the child link itself without following it");
    assert!(!root.exists());
    assert_eq!(
        std::fs::read(target.join("user-data")).expect("junction target survives"),
        b"outside the authorized root"
    );
}

#[test]
fn live_directory_guard_retains_replacement_and_deletes_original() {
    let base = tempfile::tempdir().expect("temporary live fixture base");
    let replaced = base.path().join("replaced");
    let guard = CreatedDirectoryGuard::create(&replaced).expect("create original root");
    std::fs::remove_dir(&replaced).expect("remove original empty pathname");
    std::fs::create_dir(&replaced).expect("create replacement root");
    std::fs::write(replaced.join("user-data"), b"do not delete").expect("write user data");

    let reason = guard
        .delete_tree_if_still_ours(true)
        .expect_err("replacement identity must be retained");
    assert!(reason.contains("volume/file identity"), "{reason}");
    assert_eq!(
        std::fs::read(replaced.join("user-data")).expect("replacement survives"),
        b"do not delete"
    );

    let owned = base.path().join("owned");
    let guard = CreatedDirectoryGuard::create(&owned).expect("create owned root");
    std::fs::write(owned.join("payload"), b"fixture").expect("write owned payload");
    guard
        .delete_tree_if_still_ours(true)
        .expect("delete exact original root");
    assert!(!owned.exists());
}

struct Cleanup {
    probe_prefix: RemotePrefix,
    engine: Option<Arc<SyncEngine<ProbeRemote>>>,
    state: Option<Arc<hfdrive_state::StateStore>>,
    connection: Option<ConnectionId>,
    user_sid: String,
    native: Option<NativeBucketStore<AuthManager>>,
    /// Full bucket-relative keys created by this run, recorded before dispatch.
    created: Vec<hfdrive_core::storage::RelativeKey>,
    root: PathBuf,
    root_guard: Option<CreatedDirectoryGuard>,
    /// Set only when this run attempts the engine connect: before it the run
    /// owns no local content and the local sweep must not run.
    connect_attempted: bool,
    temp_dirs: Vec<PathBuf>,
}

impl Cleanup {
    fn new(run_id: uuid::Uuid) -> Self {
        Self {
            probe_prefix: RemotePrefix::probe(run_id).expect("run-scoped probe prefix is valid"),
            engine: None,
            state: None,
            connection: None,
            user_sid: String::new(),
            native: None,
            created: Vec::new(),
            root: PathBuf::from(LIVE_ROOT),
            root_guard: None,
            connect_attempted: false,
            temp_dirs: Vec::new(),
        }
    }

    async fn run(&mut self) -> Option<String> {
        // The fixture is released before any local deletion: the engine and
        // its StateStore/SQLite handles must be drained, closed and joined
        // first — a live SQLite handle through `remove_dir_all` fails or
        // corrupts the deletion.
        let mut teardown_unproven = None;
        if let Some(engine) = self.engine.take() {
            if let Err(failure) = engine.drain().await {
                // A pump or drive task that did not drain is a teardown
                // failure: the recovery state is retained and the run
                // reports it, even if the later close and unregister succeed.
                eprintln!("best-effort engine drain failed: {failure}");
                push_teardown(
                    &mut teardown_unproven,
                    format!("the engine pump/drive tasks did not drain: {failure}"),
                );
            }
            drop(engine);
        }
        if let Some(state) = self.state.take() {
            match Arc::try_unwrap(state) {
                Ok(state) => {
                    if let Err(failure) = state.close().await {
                        // A worker that could not be closed and joined is a
                        // teardown failure: the recovery state is retained
                        // and the run reports it.
                        eprintln!("state worker close failed: {failure}");
                        push_teardown(
                            &mut teardown_unproven,
                            format!("the state worker could not be closed and joined: {failure}"),
                        );
                    }
                }
                Err(_) => {
                    eprintln!("the state store still has an owner; its worker is not joined");
                    push_teardown(
                        &mut teardown_unproven,
                        "the state store still has an owner; its worker is not joined".to_owned(),
                    );
                }
            }
        }
        if let (Some(connection), false) = (self.connection.take(), self.user_sid.is_empty()) {
            match registry::unregister_connection(&self.user_sid, connection, &self.root) {
                Ok(retirement) if retirement.native_root_retired => {}
                unproven => {
                    // The fenced retirement proof is the only permission to
                    // touch this run's local state: an unproven teardown
                    // fails the run and retains the root and recovery state.
                    eprintln!("sync-root retirement unproven ({unproven:?})");
                    push_teardown(
                        &mut teardown_unproven,
                        format!("sync-root retirement unproven ({unproven:?})"),
                    );
                }
            }
        }
        self.delete_created_keys().await;
        if teardown_unproven.is_some() {
            // The retained state is named exactly: this run's per-run root,
            // the temporary engine directory and its recovery directory —
            // the fixture keeps engine state under
            // %TEMP%\hfdrive-live-engine-<run-id>, never under the root.
            let engine_dir = self.temp_dirs.iter().find(|path| {
                path.file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with("hfdrive-live-engine-"))
            });
            let retained = format!(
                "retaining this run's root ({}), engine directory ({}) and recovery directory ({}) for inspection",
                self.root.display(),
                engine_dir
                    .map(|path| path.display().to_string())
                    .unwrap_or_else(|| "<unknown>".to_owned()),
                engine_dir
                    .map(|path| path.join("recovery").display().to_string())
                    .unwrap_or_else(|| "<unknown>".to_owned()),
            );
            eprintln!("{retained}");
            push_teardown(&mut teardown_unproven, retained);
            return teardown_unproven;
        }
        // The acceptance root is deleted only through a cleanup handle whose
        // volume/file identity matches the original atomic creation handle.
        // That cleanup handle denies replacement before any child is touched.
        // Without a connect attempt the root must be empty: unexpected content
        // makes the exact-handle delete fail rather than sweeping user data.
        let mut failures = Vec::new();
        if let Some(guard) = self.root_guard.take()
            && let Err(failure) = guard.delete_tree_if_still_ours(self.connect_attempted)
        {
            failures.push(format!(
                "{} ({failure}); the root tree is retained",
                self.root.display()
            ));
        }
        for dir in &self.temp_dirs {
            if let Err(failure) = std::fs::remove_dir_all(dir) {
                failures.push(format!("{} ({failure})", dir.display()));
            }
        }
        if failures.is_empty() {
            None
        } else {
            Some(format!("local deletion failed: {}", failures.join("; ")))
        }
    }

    /// Deletes exactly the recorded keys of this run. Each key is re-validated
    /// to live under this run's unique probe prefix first; anything else is
    /// kept untouched.
    async fn delete_created_keys(&mut self) {
        let Some(native) = self.native.take() else {
            return;
        };
        let owned_prefix = format!("{}/", self.probe_prefix.as_str());
        let ops: Vec<_> = self
            .created
            .drain(..)
            .filter(|key| key.as_str().starts_with(&owned_prefix))
            .map(hfdrive_hf::BatchOp::Delete)
            .collect();
        if ops.is_empty() {
            return;
        }
        let cancel = CancellationToken::new();
        match native.capture_lease() {
            Ok(lease) => {
                if let Err(failure) = native.apply_batch(&lease, ops, &cancel).await {
                    eprintln!("best-effort probe-prefix cleanup incomplete: {failure}");
                }
            }
            Err(failure) => {
                eprintln!("best-effort probe-prefix cleanup skipped (no live lease): {failure}");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Probe-scoped publication store over the real S3 transport
// ---------------------------------------------------------------------------

/// `PublicationStore` for one run's `.hfdrive/probes/<run-id>/` namespace, served
/// by the production-bound `S3Transport` exactly like `CapabilityProbe`'s
/// probe namespace. The managed HEAD therefore lives at
/// `.hfdrive/probes/<run-id>/HEAD`, and every immutable record at the standard
/// `objects|versions|catalog|commits/…` names beneath it.
pub struct ProbeStore {
    transport: Arc<S3Transport>,
    run_id: uuid::Uuid,
    binding: PublicationBinding,
}

impl ProbeStore {
    fn key(&self, name: &str) -> Result<ProbeKey, PublicationError> {
        ProbeKey::new(self.run_id, name)
    }

    fn record_name(record: &MetadataRecord) -> String {
        match record {
            MetadataRecord::Version(id) => format!("versions/{id}.json"),
            MetadataRecord::Catalog(digest) => format!("catalog/{digest}.json"),
            MetadataRecord::Commit(id) => format!("commits/{id}.json"),
        }
    }

    fn record_max_bytes(record: &MetadataRecord) -> usize {
        match record {
            MetadataRecord::Version(_) => format::MAX_VERSION_BYTES,
            MetadataRecord::Catalog(_) => format::MAX_PAGE_BYTES,
            MetadataRecord::Commit(_) => format::MAX_COMMIT_BYTES,
        }
    }

    fn namespace(&self) -> ProbeNamespace<'_> {
        self.transport.probe(self.run_id)
    }
}

impl PublicationStore for ProbeStore {
    fn binding(&self) -> &PublicationBinding {
        &self.binding
    }

    fn read_head(
        &self,
        lease: &hfdrive_hf::NativeLease,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<HeadVersion, PublicationError>> + Send {
        let namespace = self.namespace();
        let key = self.key("HEAD");
        async move {
            let key = key?;
            let record = namespace
                .read(lease, &key, format::MAX_HEAD_BYTES, cancel)
                .await?;
            let head = format::from_head_bytes(record.body())
                .map_err(|_| PublicationError::UnsupportedFormat)?;
            Ok(HeadVersion {
                head,
                etag: record.etag().clone(),
            })
        }
    }

    fn create_head(
        &self,
        lease: &hfdrive_hf::NativeLease,
        head: &HeadV1,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<PublishOutcome, PublicationError>> + Send {
        let namespace = self.namespace();
        let key = self.key("HEAD");
        let bytes = format::to_head_bytes(head);
        async move {
            let key = key?;
            let bytes = bytes.map_err(|_| PublicationError::UnsupportedFormat)?;
            namespace
                .create(lease, &key, ProbeRecord::new(bytes)?, cancel)
                .await
        }
    }

    fn replace_head(
        &self,
        lease: &hfdrive_hf::NativeLease,
        expected: &OpaqueEtag,
        head: &HeadV1,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<PublishOutcome, PublicationError>> + Send {
        let namespace = self.namespace();
        let key = self.key("HEAD");
        let bytes = format::to_head_bytes(head);
        async move {
            let key = key?;
            let bytes = bytes.map_err(|_| PublicationError::UnsupportedFormat)?;
            namespace
                .replace(lease, &key, expected, ProbeRecord::new(bytes)?, cancel)
                .await
        }
    }

    fn read_metadata(
        &self,
        lease: &hfdrive_hf::NativeLease,
        record: MetadataRecord,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<BoundedRecord, PublicationError>> + Send {
        let namespace = self.namespace();
        let name = Self::record_name(&record);
        let max_bytes = Self::record_max_bytes(&record);
        async move {
            let key = ProbeKey::new(self.run_id, &name)?;
            namespace.read(lease, &key, max_bytes, cancel).await
        }
    }
}

// ---------------------------------------------------------------------------
// The run
// ---------------------------------------------------------------------------

async fn live_run(run_id: uuid::Uuid, cleanup: &mut Cleanup) -> LiveResult<()> {
    let cancel = CancellationToken::new();

    // ---- 1. real OAuth identity restored by the provider AuthManager ----

    let state_root = hfdrive_windows::ownership::default_state_root()
        .map_err(|failure| err("provider state root unavailable", failure))?;
    let control_state = Arc::new(
        StateStore::open(StatePaths::new(state_root.clone()))
            .await
            .map_err(|failure| err("provider control state failed to open", failure))?,
    );
    let account = control_state
        .selected_account()
        .await
        .map_err(|failure| err("selected account lookup failed", failure))?
        .ok_or_else(|| {
            "no selected account in the provider control state; complete the setup wizard first"
                .to_owned()
        })?;
    let auth = AuthManager::new(AuthConfig::production(), state_root.clone(), Some(account));
    let profile = auth
        .active_profile()
        .ok_or_else(|| "the restored account has no live profile; sign in first".to_owned())?;
    ensure(
        profile.account_key == account,
        "the restored profile is not the selected account",
    )?;

    // ---- 2. native control over the authorized development fixture ----

    let budget = WireBudget::new(Default::default());
    let xet_cache = std::env::temp_dir().join(format!("hfdrive-live-xet-{run_id}"));
    std::fs::create_dir_all(&xet_cache)
        .map_err(|failure| err("temp Xet cache creation failed", failure))?;
    cleanup.temp_dirs.push(xet_cache.clone());

    let native_config = NativeConfig {
        endpoint: HF_ENDPOINT.to_owned(),
        xet_cache_dir: xet_cache,
        ..Default::default()
    };
    let api = NativeApi::new_with_budget(
        Arc::new(auth.clone()),
        account,
        HF_ENDPOINT.to_owned(),
        budget.clone(),
    )
    .map_err(|failure| err("native API construction failed", failure))?;
    let control = NativeControl::new(api, native_config);
    let lease = control
        .capture_lease()
        .map_err(|failure| err("native lease capture failed", failure))?;

    // Stable identities, never display names, select the fixture.
    let owner_id = OwnerId::new(FIXTURE_OWNER_ID.to_owned())
        .map_err(|failure| err("fixture owner id invalid", failure))?;
    let bucket_id = BucketId::new(FIXTURE_BUCKET_ID.to_owned())
        .map_err(|failure| err("fixture bucket id invalid", failure))?;
    let namespace = Namespace::new(FIXTURE_OWNER.to_owned())
        .map_err(|failure| err("fixture namespace invalid", failure))?;
    let bucket_name = BucketName::new(FIXTURE_BUCKET.to_owned())
        .map_err(|failure| err("fixture bucket name invalid", failure))?;
    let owner = control
        .verify_owner(
            &lease,
            &OwnerLocator {
                owner_id: owner_id.clone(),
                owner_kind: OwnerKind::Personal,
                claimed_namespace: Some(namespace.clone()),
            },
            &cancel,
        )
        .await
        .map_err(|failure| err("native owner verification failed", failure))?;
    ensure(
        owner.owner_id().as_str() == FIXTURE_OWNER_ID
            && owner.owner_namespace().as_str() == FIXTURE_OWNER,
        "verified owner does not match the fixture identities",
    )?;
    let summary = control
        .resolve_bucket(
            &lease,
            &owner.owner_ref(),
            &bucket_name,
            Some(&bucket_id),
            &cancel,
        )
        .await
        .map_err(|failure| err("native bucket resolution failed", failure))?
        .ok_or_else(|| "the dev fixture bucket does not exist for this account".to_owned())?;
    let live_bucket: &BucketBinding = &summary.binding;
    ensure(
        live_bucket.bucket_id.as_str() == FIXTURE_BUCKET_ID
            && live_bucket.bucket_name.as_str() == FIXTURE_BUCKET
            && live_bucket.owner_id.as_str() == FIXTURE_OWNER_ID
            && live_bucket.owner_namespace.as_str() == FIXTURE_OWNER,
        "live bucket identity does not match the development fixture",
    )?;

    // ---- 3. SetupRecord + supplemental record, exact production DPAPI load ----

    let setups = control_state
        .list_setups(Some(account))
        .await
        .map_err(|failure| err("setup reservation lookup failed", failure))?;
    let setup = setups
        .into_iter()
        .rfind(|record| {
            record.account_key == account
                && record.binding.bucket.bucket_id.as_str() == FIXTURE_BUCKET_ID
                && record.binding.bucket.bucket_name.as_str() == FIXTURE_BUCKET
                && record.credential_ref.is_some()
        })
        .ok_or_else(|| {
            "no SetupRecord with supplemental credentials for mfuntowicz/drive-dev; \
             run the setup wizard first"
                .to_owned()
        })?;
    let credential_ref = setup
        .credential_ref
        .clone()
        .ok_or_else(|| "the SetupRecord has no credential_ref".to_owned())?;

    // Exact connection-bound DPAPI context/entropy used by production storage
    // (`hfdrive_provider::storage::native_parts` / `setup::set_publication_credentials`):
    // record name `s3-<connection-id>`, entropy over the binding's protection
    // context keyed by the connection id.
    let identity = AccountIdentity {
        issuer: &profile.issuer,
        subject: &profile.subject,
    };
    let setup_publication = PublicationBinding::new(&setup.binding, &identity)
        .map_err(|_| "the SetupRecord binding does not match the signed-in identity".to_owned())?;
    let protection_context = setup_publication.protection_context(*setup.connection_id.as_uuid());
    let entropy = protection_context
        .entropy(*setup.connection_id.as_uuid())
        .map_err(|failure| err("protection entropy derivation failed", failure))?;
    let credential_name = RecordName::new(&credential_ref.0)
        .map_err(|failure| err("credential name invalid", failure))?;
    let credential_store =
        CredentialStore::open(StatePaths::new(state_root).account(account).credentials())
            .map_err(|failure| err("credential store unavailable", failure))?;
    let plaintext = credential_store
        .load_record(&credential_name, Some(&entropy))
        .map_err(|_| {
            "the DPAPI supplemental record did not decrypt with the production \
             connection-bound entropy"
                .to_owned()
        })?;
    let supplemental = SupplementalCredentialRecord::decode(plaintext.expose())
        .map_err(|_| "the decrypted supplemental record is malformed".to_owned())?;
    supplemental
        .validate_context(&protection_context)
        .map_err(|_| {
            "the supplemental record context does not match the production binding".to_owned()
        })?;
    drop(plaintext);

    // ---- probe workspace: fresh owned prefix, one small text file ----

    let workspace = WorkspaceId::new();
    let probe_prefix = cleanup.probe_prefix.clone();
    let binding = DriveBinding {
        account_key: account,
        bucket: live_bucket.clone(),
        prefix: probe_prefix.clone(),
        workspace_id: workspace,
    };
    // `S3Transport::bind` runs the production binding + credential validation
    // against the wizard binding; its probe namespace then serves this run's
    // probe prefix keys (the namespace `CapabilityProbe` uses).
    let transport = S3Transport::bind(&setup.binding, &identity, &supplemental, budget)
        .map_err(|failure| err("supplemental S3 transport binding failed", failure))?;
    let transport = Arc::new(transport);
    let native = control
        .open_store(binding.clone())
        .map_err(|failure| err("native bucket store open failed", failure))?;
    cleanup.native = Some(native.clone());

    let publication_binding = PublicationBinding::new(&binding, &identity).map_err(|_| {
        "the probe workspace binding does not match the signed-in identity".to_owned()
    })?;
    let store = ProbeStore {
        transport,
        run_id,
        binding: publication_binding.clone(),
    };
    let coordinator = PublicationCoordinator::new(publication_binding, native.clone(), store)
        .map_err(|failure| err("publication coordinator construction failed", failure))?;

    // ---- 4. publish the workspace through real native Xet + guarded HEAD ----

    let staging = std::env::temp_dir().join(format!("hfdrive-live-stage-{run_id}"));
    std::fs::create_dir_all(&staging)
        .map_err(|failure| err("staging directory creation failed", failure))?;
    cleanup.temp_dirs.push(staging.clone());
    let capture = staging.join(FILE_NAME);
    tokio::fs::write(&capture, FILE_BYTES)
        .await
        .map_err(|failure| err("payload capture write failed", failure))?;

    let size = FILE_BYTES.len() as u64;
    let sha256 = Sha256Digest::of(FILE_BYTES);
    let snapshot = StableSnapshot {
        snapshot_id: SnapshotId::new(),
        upload_id: UploadId::new(),
        path: capture,
        size,
        sha256,
    };
    // Real native Xet upload: ingestion -> CAS commit -> binding. Payload
    // bytes never use S3.
    let placement = coordinator
        .upload_payload(snapshot, &cancel)
        .await
        .map_err(|failure| err("native Xet payload upload failed", failure))?;
    ensure(
        placement.object.size == size && placement.object.sha256 == sha256,
        "the bound native payload disagrees with the flushed capture",
    )?;

    let root_item = ItemId::new();
    let file_item = ItemId::new();
    let version_id = VersionId::new();
    let init_op = OperationId::new();
    let file_op = OperationId::new();
    let commit_id = CommitId::new();
    let generation = GenerationId::new();
    let device_id = DeviceId::new();

    // `initialize` + `CatalogWriter`: initial empty catalog (live root
    // directory) with the one file added through the copy-on-write B+tree.
    let (empty_root, initial) = hfdrive_core::catalog::initialize(root_item, init_op)
        .map_err(|failure| err("initial catalog construction failed", failure))?;
    let mut pages = InMemoryPageStore::new();
    for (hash, page) in &initial.pages {
        PageSink::store(&mut pages, *hash, page)
            .await
            .map_err(|failure| err("catalog page seeding failed", failure))?;
    }
    let mut writer = CatalogWriter::new(&mut pages, empty_root);
    let file_record = ItemRecord {
        item_id: file_item,
        parent_id: Some(root_item),
        name: FILE_NAME.to_owned(),
        kind: ItemKind::File,
        item_revision: file_op,
        content_version_id: Some(version_id),
        deleted: false,
        content_operation: file_op,
        location_operation: file_op,
        deletion_operation: None,
    };
    writer
        .insert_item(&file_record)
        .await
        .map_err(|failure| err("catalog file insertion failed", failure))?;
    let publish_set = writer
        .commit()
        .map_err(|failure| err("catalog commit failed", failure))?;
    let catalog_root = publish_set.root.digest();

    let version = VersionV1 {
        format: format::FORMAT_NAME.to_owned(),
        schema_version: format::SCHEMA_VERSION,
        workspace_id: workspace,
        version_id,
        object_key: placement.object.key,
        size,
        sha256,
        xet_file_id: Some(placement.object.xet_file_id.clone()),
        display: DisplayMetadata {
            name: FILE_NAME.to_owned(),
            modified_at: FILE_MODIFIED_AT.to_owned(),
        },
    };
    let mut operation_ids = vec![init_op, file_op];
    operation_ids.sort();
    let mut changes = vec![
        ItemChange {
            item_id: root_item,
            change: ChangeKind::Create,
            old_revision: None,
            new_revision: init_op,
        },
        ItemChange {
            item_id: file_item,
            change: ChangeKind::Create,
            old_revision: None,
            new_revision: file_op,
        },
    ];
    changes.sort_by_key(|change| change.item_id);
    let commit = CommitV1 {
        format: format::FORMAT_NAME.to_owned(),
        schema_version: format::SCHEMA_VERSION,
        workspace_id: workspace,
        commit_id,
        parent_commit_id: None,
        catalog_root,
        operation_ids,
        changes,
        device_id,
        created_at: FILE_MODIFIED_AT.to_owned(),
    };
    let head = HeadV1 {
        format: format::FORMAT_NAME.to_owned(),
        schema_version: format::SCHEMA_VERSION,
        workspace_id: workspace,
        root_item_id: root_item,
        commit_id,
        generation,
        required_features: format::required_features(),
    };
    let head_bytes = format::to_head_bytes(&head)
        .map_err(|failure| err("HEAD record encoding failed", failure))?;

    // Record every key this run will create before the first record effect, so
    // cleanup deletes exactly what this run created.
    let payload_key = binding
        .prefix
        .immutable_key(placement.object.key.immutable_key());
    let version_key = binding
        .prefix
        .immutable_key(ImmutableKey::Version(version_id));
    let commit_key = binding
        .prefix
        .immutable_key(ImmutableKey::Commit(commit_id));
    let head_key = binding.prefix.head_key();
    cleanup.created.push(payload_key.clone());
    cleanup.created.push(version_key.clone());
    cleanup.created.push(commit_key.clone());
    for (digest, _) in &publish_set.pages {
        cleanup
            .created
            .push(binding.prefix.immutable_key(ImmutableKey::Catalog(*digest)));
    }
    cleanup.created.push(head_key.clone());

    let candidate = PublicationCandidate {
        head,
        commit,
        versions: vec![version.clone()],
        catalog: publish_set,
        payloads: vec![placement.object.clone()],
    };
    // Immutable payload + metadata through the native Xet path, then exactly
    // one conditional HEAD create (`If-None-Match: *`).
    match coordinator
        .initialize_if_absent(candidate, &cancel)
        .await
        .map_err(|failure| err("guarded workspace initialization failed", failure))?
    {
        InitOutcome::Committed(evidence) => {
            ensure(
                evidence.head_bytes_sha256 == Sha256Digest::of(&head_bytes),
                "published HEAD bytes do not match the constructed HEAD",
            )?;
        }
        InitOutcome::AlreadyInitialized { .. } => {
            return Err(format!(
                "a HEAD already exists under the fresh probe prefix {}; the prefix must be new per run",
                probe_prefix.as_str()
            ));
        }
        InitOutcome::Ambiguous(_) => {
            return Err(
                "the conditional HEAD create was dispatched but its outcome is unknown; \
                 ancestry recovery is required before re-running"
                    .to_owned(),
            );
        }
    }

    // ---- 5. native read-back: HEAD, catalog, commit, version, payload ----

    // Native HEAD: exact bytes first, then decoded identity. Never S3.
    let head_back = read_native_head(&control, &lease, &binding, &cancel).await?;
    ensure(
        head_back.bytes == head_bytes,
        "the native HEAD record bytes differ from the published HEAD record",
    )?;
    let HeadFormat::V1 {
        workspace_id: head_workspace,
    } = head_back.format
    else {
        return Err("the native HEAD record carries an unsupported format".to_owned());
    };
    ensure(
        head_workspace == workspace,
        "the native HEAD workspace differs",
    )?;
    let head_record = format::from_head_bytes(&head_back.bytes)
        .map_err(|failure| err("native HEAD record does not decode", failure))?;
    ensure(
        head_record.workspace_id == workspace
            && head_record.root_item_id == root_item
            && head_record.commit_id == commit_id
            && head_record.generation == generation,
        "the native HEAD identity differs from the published HEAD",
    )?;

    // Native commit record.
    let commit_bytes = read_native_record(
        &native,
        &lease,
        &commit_key,
        format::MAX_COMMIT_BYTES,
        &cancel,
    )
    .await?;
    let commit_back = format::from_commit_bytes(&commit_bytes)
        .map_err(|failure| err("native commit record does not decode", failure))?;
    ensure(
        commit_back.workspace_id == workspace
            && commit_back.commit_id == commit_id
            && commit_back.parent_commit_id.is_none()
            && commit_back.catalog_root == catalog_root
            && commit_back.device_id == device_id,
        "the native commit record differs from the published commit",
    )?;
    ensure(
        commit_back.operation_ids.contains(&init_op)
            && commit_back.operation_ids.contains(&file_op),
        "the native commit record lost the published operations",
    )?;

    // Native catalog page: hash-addressed root page and the exact file item.
    let catalog_key = binding
        .prefix
        .immutable_key(ImmutableKey::Catalog(catalog_root));
    let page_bytes = read_native_record(
        &native,
        &lease,
        &catalog_key,
        format::MAX_PAGE_BYTES,
        &cancel,
    )
    .await?;
    let root_page = format::from_page_bytes(&page_bytes)
        .map_err(|failure| err("native catalog page does not decode", failure))?;
    let (page_hash, _) = hfdrive_core::catalog::encode_and_hash(&root_page)
        .map_err(|failure| err("native catalog page re-hash failed", failure))?;
    ensure(
        page_hash == catalog_root,
        "the native catalog page hash mismatch",
    )?;
    let item = match &root_page {
        format::CatalogPage::Leaf(leaf) => {
            leaf.entries.iter().find_map(|entry| match &entry.value {
                IndexValue::Item(item) if item.item_id == file_item => Some(item.clone()),
                _ => None,
            })
        }
        format::CatalogPage::Branch(_) => None,
    }
    .ok_or_else(|| "the file item is missing from the native catalog page".to_owned())?;
    ensure(
        item.name == FILE_NAME
            && item.kind == ItemKind::File
            && item.parent_id == Some(root_item)
            && item.content_version_id == Some(version_id)
            && item.item_revision == file_op
            && !item.deleted
            && item.content_operation == file_op
            && item.location_operation == file_op
            && item.deletion_operation.is_none(),
        "the native catalog file item metadata differs from the published item",
    )?;

    // Native version record metadata.
    let version_bytes = read_native_record(
        &native,
        &lease,
        &version_key,
        format::MAX_VERSION_BYTES,
        &cancel,
    )
    .await?;
    let version_back = format::from_version_bytes(&version_bytes)
        .map_err(|failure| err("native version record does not decode", failure))?;
    ensure(
        version_back.version_id == version_id
            && version_back.object_key == placement.object.key
            && version_back.size == size
            && version_back.sha256 == sha256
            && version_back.xet_file_id == Some(placement.object.xet_file_id.clone())
            && version_back.display.name == FILE_NAME
            && version_back.display.modified_at == FILE_MODIFIED_AT,
        "the native version record metadata differs from the published version",
    )?;

    // Native ranged payload: full object and a boundary slice, byte-exact.
    let full = read_native_range(
        &native,
        &lease,
        &placement.object,
        ByteRange::new(0, size, size).map_err(|failure| err("full range invalid", failure))?,
        &cancel,
    )
    .await?;
    ensure(
        full == FILE_BYTES,
        "the full native range read differs from the source bytes",
    )?;
    let (slice_start, slice_end) = (6u64, size.min(20));
    let slice = read_native_range(
        &native,
        &lease,
        &placement.object,
        ByteRange::new(slice_start, slice_end, size)
            .map_err(|failure| err("slice range invalid", failure))?,
        &cancel,
    )
    .await?;
    ensure(
        slice == FILE_BYTES[slice_start as usize..slice_end as usize],
        "the sliced native range read differs from the source bytes",
    )?;

    // Native metadata for every record of the run.
    let report = native
        .paths_info(
            &lease,
            &[
                head_key.clone(),
                payload_key.clone(),
                catalog_key.clone(),
                commit_key.clone(),
                version_key.clone(),
            ],
            &cancel,
        )
        .await
        .map_err(|failure| err("native paths-info failed", failure))?;
    let info_of = |key: &hfdrive_core::storage::RelativeKey| {
        report
            .found
            .iter()
            .find(|info| info.key == *key)
            .ok_or_else(|| format!("native metadata is absent for {}", key.as_str()))
    };
    ensure(
        info_of(&payload_key)?.size == size
            && info_of(&catalog_key)?.size == page_bytes.len() as u64
            && info_of(&commit_key)?.size == commit_bytes.len() as u64
            && info_of(&version_key)?.size == version_bytes.len() as u64,
        "native metadata sizes differ from the published records",
    )?;
    ensure(
        info_of(&payload_key)?.xet_file_id == Some(placement.object.xet_file_id.clone()),
        "the native payload lost its Xet identity (native capability gate)",
    )?;

    // ---- 6. read-only SyncEngine/LiveRemote runtime + real CFAPI hydration ----

    // The authorized base is created on its own — it may not exist yet after
    // the remote fixture published. Atomic NtCreateFile(FILE_CREATE,
    // FILE_DIRECTORY_FILE) exclusively creates the child and returns its
    // original identity handle, so a create/open replacement cannot supply
    // the baseline that later retirement-gated cleanup verifies.
    let base = PathBuf::from(LIVE_ROOT);
    std::fs::create_dir_all(&base)
        .map_err(|failure| err("authorized acceptance base creation failed", failure))?;
    let root = base.join(format!("live-hf-root-{run_id}"));
    let root_guard = CreatedDirectoryGuard::create(&root)
        .map_err(|failure| err("exclusive per-run acceptance root creation failed", failure))?;
    cleanup.root = root.clone();
    cleanup.root_guard = Some(root_guard);

    // SEAM(parent): user SID of the current Windows user. Derivation from the
    // canonical pipe name avoids a second SID API; swap if `hfdrive_windows`
    // exposes one.
    let pipe = hfdrive_windows::ipc::current_pipe_name()
        .map_err(|failure| err("canonical pipe name unavailable", failure))?;
    let user_sid = pipe
        .strip_prefix(r"\\.\pipe\LOCAL\HFDrive.")
        .and_then(|value| value.strip_suffix(".v1"))
        .ok_or_else(|| "cannot derive the user SID from the canonical pipe name".to_owned())?
        .to_owned();
    cleanup.user_sid = user_sid.clone();

    // Temporary engine state directory: the acceptance run never writes into
    // the provider's durable state.
    let engine_dir = std::env::temp_dir().join(format!("hfdrive-live-engine-{run_id}"));
    std::fs::create_dir_all(engine_dir.join("snapshots"))
        .map_err(|failure| err("engine staging creation failed", failure))?;
    std::fs::create_dir_all(engine_dir.join("recovery"))
        .map_err(|failure| err("engine recovery creation failed", failure))?;
    cleanup.temp_dirs.push(engine_dir.clone());
    let engine_state = Arc::new(
        StateStore::open(StatePaths::new(engine_dir.clone()))
            .await
            .map_err(|failure| err("temporary engine state failed to open", failure))?,
    );
    // The state worker is owned the moment it opens: every later fallible
    // setup step gets the same close-and-join result in the cleanup.
    cleanup.state = Some(engine_state.clone());

    let engine = Arc::new(SyncEngine::new(
        EngineConfig {
            state_dir: engine_dir.clone(),
            user_sid: user_sid.clone(),
            device_id,
            version: env!("CARGO_PKG_VERSION").to_owned(),
        },
        engine_state.clone(),
        Arc::new(Scheduler::new(Default::default())),
        cancel.child_token(),
    ));
    // The fresh engine store has no account rows: the selected account lives
    // only in the provider control state. Copy its record across so the setup
    // reservation's account check accepts the disposable connection.
    let selected_record = control_state
        .get_account(account)
        .await
        .map_err(|failure| err("selected account record lookup failed", failure))?
        .ok_or_else(|| "the selected account has no account record".to_owned())?;
    engine_state
        .record_account(selected_record)
        .await
        .map_err(|failure| err("account record copy into engine state failed", failure))?;
    // The disposable connection is finalized in the test store first: the
    // engine's connect rechecks durable membership under its lifecycle lock
    // before any registration effect, so a fresh ID must own its row before
    // the CFAPI registration is attempted.
    let setup = engine_state
        .reserve_setup(SetupDraft {
            operation_id: OperationId::new(),
            account_key: account,
            binding: binding.clone(),
            initialize: false,
        })
        .await
        .map_err(|failure| err("temporary setup reservation failed", failure))?;
    engine_state
        .attach_setup_preview(
            setup.setup_id,
            serde_json::json!({"live": true}),
            root.clone(),
            ConnectionMode::ReadOnly,
        )
        .await
        .map_err(|failure| err("temporary setup preview failed", failure))?;
    engine_state
        .finalize_setup(setup.setup_id)
        .await
        .map_err(|failure| err("temporary setup finalization failed", failure))?;
    let connection = setup.connection_id;
    // Cleanup is armed before the first registration-capable step: even an
    // admission refusal or a failure after the registration effect must still
    // retire the disposable sync root.
    cleanup.engine = Some(engine.clone());
    cleanup.connection = Some(connection);
    let admission = engine
        .admit(connection, &root, &binding)
        .await
        .map_err(|failure| err("root admission refused", failure))?;
    let root_guard = cleanup
        .root_guard
        .as_ref()
        .ok_or_else(|| "the original root identity guard is unavailable".to_owned())?;
    ensure(
        admission.validated.identity.volume_serial_number
            == root_guard.identity.volume_serial_number
            && admission.validated.identity.file_id == root_guard.identity.file_id,
        &format!(
            "admitted root at {} is not the directory returned by exclusive creation",
            root.display()
        ),
    )?;
    // Hold the verified path against replacement through registration and all
    // fixture effects. This read-only handle denies delete sharing but does not
    // request DELETE, so production registration's own binding remains valid.
    let _fixture_binding = root_guard
        .bind_verified_path()
        .map_err(|failure| err("binding the admitted root failed", failure))?;
    let account_store = engine_state
        .open_account(account)
        .await
        .map_err(|failure| err("temporary account store failed to open", failure))?;

    // Read-only runtime: committed state is rendered through the native
    // bounded record/range paths; no publication credentials reach it.
    let remote = LiveRemote::new(native.clone(), control, None);
    // The connect is attempted now: only from here may the local cleanup
    // remove anything from the acceptance root — before it, this run owns no
    // local content and a retained tree from an earlier run must survive.
    cleanup.connect_attempted = true;
    let _runtime = engine
        .connect(
            ConnectionConfig {
                connection_id: connection,
                workspace,
                root_item_id: root_item,
                device_id,
                root: root.clone(),
                staging_dir: engine_dir.join("snapshots"),
                recovery_dir: engine_dir.join("recovery"),
                mode: ConnectionMode::ReadOnly,
                start_paused: false,
            },
            ConnectionServices {
                remote,
                root_item_id: root_item,
            },
            &admission.validated,
            account_store,
            || Ok(()),
            registry::AdmissionGuard::always(),
        )
        .await
        .map_err(|failure| err("engine connect (CFAPI registration) failed", failure))?;

    // Bounded wait for the placeholder, then ordinary file I/O forces real
    // CFAPI hydration through the provider's FETCH_DATA callback.
    let file_path = root.join(FILE_NAME);
    let deadline = tokio::time::Instant::now() + PLACEHOLDER_WAIT;
    let hydrated = loop {
        if let Ok(bytes) = tokio::fs::read(&file_path).await {
            break Some(bytes);
        }
        if tokio::time::Instant::now() >= deadline {
            break None;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    };
    let hydrated = hydrated.ok_or_else(|| {
        format!(
            "{FILE_NAME} did not appear and hydrate under {} within {PLACEHOLDER_WAIT:?}",
            root.display()
        )
    })?;
    ensure(
        hydrated == FILE_BYTES,
        "the CFAPI-hydrated bytes differ from the published bytes",
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Native read helpers
// ---------------------------------------------------------------------------

/// Native HEAD read through `NativeControl`'s bounded managed-record path.
///
async fn read_native_head(
    control: &NativeControl<AuthManager>,
    lease: &hfdrive_hf::NativeLease,
    binding: &DriveBinding,
    cancel: &CancellationToken,
) -> LiveResult<hfdrive_hf::HeadRecord> {
    match control
        .read_head_record(lease, &binding.bucket, &binding.prefix, cancel)
        .await
        .map_err(|failure| err("native HEAD record read failed", failure))?
    {
        HeadRead::Record(record) => Ok(record),
        HeadRead::TooLarge { .. } => {
            Err("the native HEAD record exceeds the format bound".to_owned())
        }
        HeadRead::Missing => Err("the native HEAD record is absent after publication".to_owned()),
    }
}

/// Native bounded immutable-record read (`NativeBucketStore`).
async fn read_native_record(
    native: &NativeBucketStore<AuthManager>,
    lease: &hfdrive_hf::NativeLease,
    key: &hfdrive_core::storage::RelativeKey,
    max_bytes: usize,
    cancel: &CancellationToken,
) -> LiveResult<Vec<u8>> {
    let bytes = native
        .read_record(lease, key, max_bytes, cancel)
        .await
        .map_err(|failure| err("native record read failed", failure))?
        .ok_or_else(|| format!("native record is absent for {}", key.as_str()))?;
    Ok(bytes.to_vec())
}

/// Native bounded ordered Xet range read. No whole-file fallback exists.
async fn read_native_range(
    native: &NativeBucketStore<AuthManager>,
    lease: &hfdrive_hf::NativeLease,
    object: &ObjectRef,
    range: ByteRange,
    cancel: &CancellationToken,
) -> LiveResult<Vec<u8>> {
    let mut reader = native
        .open_range(lease, object, range, cancel)
        .await
        .map_err(|failure| err("native range open failed", failure))?;
    reader.start();
    let mut out = Vec::with_capacity(range.len() as usize);
    loop {
        match reader.next_chunk(cancel).await {
            Ok(Some(chunk)) => out.extend_from_slice(&chunk),
            Ok(None) => break,
            Err(NativeError::InvalidRange) if out.len() as u64 == range.len() => break,
            Err(failure) => return Err(err("native range read failed", failure)),
        }
    }
    ensure(
        out.len() as u64 == range.len(),
        "native range read returned a different byte count than requested",
    )?;
    Ok(out)
}
