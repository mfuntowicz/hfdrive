//! Real Windows CFAPI acceptance on an explicitly authorized disposable root.
//! Ignored by default so ordinary suites never register a sync root.

use std::ffi::{OsStr, c_void};
use std::fs;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};

use windows::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, HANDLE, NTSTATUS, UNICODE_STRING};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_ATTRIBUTE_TAG_INFO, FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAGS_AND_ATTRIBUTES, FILE_ID_INFO, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileAttributeTagInfo,
    FileDispositionInfo, FileIdInfo, GetFileInformationByHandleEx, OPEN_EXISTING,
    SetFileInformationByHandle,
};
use windows::Win32::System::IO::{DeviceIoControl, IO_STATUS_BLOCK};

use hfdrive_core::ids::{ItemId, WorkspaceId};
use hfdrive_windows::cfapi::{
    CfConnection, ConnectConfig, GuardOutcome, MetadataSpec, PlaceholderCreate,
    PlaceholderIdentity, PlaceholderRequestOutcome, RegistrationInfo, create_placeholders,
    register_sync_root, revert_to_normal, unregister_sync_root,
};
use hfdrive_windows::filesystem::{RootContext, query_file_state, validate_sync_root};

#[ignore = "authorized disposable CFAPI sync root only"]
#[test]
fn cfapi_register_create_guard_shutdown_and_unregister() {
    let base = std::env::var("HFDRIVE_SMOKE_ROOT")
        .expect("set HFDRIVE_SMOKE_ROOT to the authorized acceptance directory");
    let connection = hfdrive_core::ids::ConnectionId::new();
    // A fresh per-run child under the authorized base: a tree retained by an
    // earlier unproven teardown is never swept away by the next run — each
    // run owns exactly its own directory and touches no other.
    // The authorized base is created with `create_dir_all` (it may not exist
    // yet). Atomic NtCreateFile(FILE_CREATE, FILE_DIRECTORY_FILE) exclusively
    // creates the child and returns its original identity handle; an existing
    // child or a create/open replacement window can never supply the baseline.
    let base = std::path::PathBuf::from(base);
    std::fs::create_dir_all(&base).expect("authorized acceptance base creation");
    let root = base.join(format!("cfapi-root-{}", connection.as_uuid()));
    // Ownership belongs to retirement-gated cleanup before registration is
    // attempted. No pre-registration drop cleanup is armed: without a proven
    // fenced retirement the exact child and its contents are retained.
    let child_guard = CreatedDirectoryGuard::create(&root)
        .expect("exclusive per-run acceptance root creation and identity binding");
    let pipe = hfdrive_windows::ipc::current_pipe_name().unwrap();
    let user_sid = pipe
        .strip_prefix(r"\\.\pipe\LOCAL\HFDrive.")
        .and_then(|value| value.strip_suffix(".v1"))
        .expect("current user SID in pipe name")
        .to_owned();
    let validated = validate_sync_root(
        &root,
        &RootContext {
            state_dir: root.join("_state"),
            configured_roots: Vec::new(),
            existing_sync_root_id: None,
        },
    )
    .expect("validated disposable NTFS root");
    assert!(
        validated.identity.volume_serial_number == child_guard.identity.volume_serial_number
            && validated.identity.file_id == child_guard.identity.file_id,
        "validated root at {} is not the directory returned by exclusive creation",
        root.display()
    );
    // This verified handle has no DELETE access but denies delete sharing.
    // Production registration can therefore take its own read-only binding,
    // while the validated pathname cannot be replaced before fixture effects.
    let mut fixture_binding = Some(
        child_guard
            .bind_verified_path()
            .expect("bind validated root for registration and fixture effects"),
    );
    eprintln!(
        "existing sync roots: {:?}",
        hfdrive_windows::cfapi::registered_sync_roots().unwrap()
    );
    let registration = match register_sync_root(
        &validated,
        &user_sid,
        &RegistrationInfo {
            connection,
            display_name: "HF Drive CFAPI acceptance".to_owned(),
            icon_resource: hfdrive_windows::cfapi::registration::ICON_RESOURCE.to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
        },
    ) {
        Ok(registration) => registration,
        Err(failure) => {
            // A failed registration says nothing about whether Windows
            // retired a native root. Only Ok(true) permits touching the tree.
            drop(fixture_binding.take());
            match unregister_sync_root(&user_sid, connection, &root) {
                Ok(true) => match child_guard.delete_tree_if_still_ours() {
                    Ok(()) => panic!(
                        "registration failed ({failure:?}); fenced retirement succeeded and the acceptance root was removed"
                    ),
                    Err(reason) => panic!(
                        "registration failed ({failure:?}); fenced retirement succeeded but cleanup failed: {reason}; the acceptance root is retained at {} (connection {})",
                        root.display(),
                        connection
                    ),
                },
                other => panic!(
                    "registration failed ({failure:?}); fenced retirement is unproven ({other:?}); the acceptance root and connection are retained at {} (connection {})",
                    root.display(),
                    connection
                ),
            }
        }
    };
    eprintln!("registration: {registration:?}");

    let workspace = WorkspaceId::new();
    let mut streams = None;
    let mut connected = None;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (connection_handle, provider_streams) = CfConnection::connect(
            &root,
            ConnectConfig {
                workspace,
                queues: Default::default(),
            },
        )
        .expect("connect CFAPI callbacks");
        connected = Some(connection_handle);
        streams = Some(provider_streams);

        let create = PlaceholderCreate {
            name: "resident-empty.bin".to_owned(),
            metadata: MetadataSpec {
                size: 0,
                creation_time_100ns: 0,
                last_write_time_100ns: 0,
                attributes: 0x20,
            },
            identity: PlaceholderIdentity::directory(workspace, ItemId::new()),
            mark_in_sync: false,
        };
        let created = create_placeholders(&root, &[create]).expect("create empty placeholder");
        assert!(matches!(
            created[0].outcome,
            PlaceholderRequestOutcome::Created { .. }
        ));
        let target = root.join("resident-empty.bin");
        let observed = query_file_state(&target).expect("observe empty placeholder");
        let outcome = revert_to_normal(&target, &observed).expect("revert resident placeholder");
        eprintln!("revert outcome: {outcome:?}");
        assert!(matches!(outcome, GuardOutcome::Applied { .. }));
        assert!(target.exists(), "empty content survives conversion");

        let dirty = PlaceholderCreate {
            name: "dirty.bin".to_owned(),
            metadata: MetadataSpec {
                size: 0,
                creation_time_100ns: 0,
                last_write_time_100ns: 0,
                attributes: 0x20,
            },
            identity: PlaceholderIdentity::directory(workspace, ItemId::new()),
            mark_in_sync: false,
        };
        let created = create_placeholders(&root, &[dirty]).expect("create dirty placeholder");
        assert!(matches!(
            created[0].outcome,
            PlaceholderRequestOutcome::Created { .. }
        ));
        let dirty_path = root.join("dirty.bin");
        let stale = query_file_state(&dirty_path).expect("observe before edit");
        fs::write(&dirty_path, b"local-only bytes").unwrap();
        assert!(matches!(
            revert_to_normal(&dirty_path, &stale).expect("dirty guard result"),
            GuardOutcome::Mismatch(_)
        ));
        assert_eq!(fs::read(&dirty_path).unwrap(), b"local-only bytes");
    }));

    drop(streams.take());
    let mut teardown_failures = Vec::new();
    if let Some(callbacks) = connected.take()
        && let Err(failure) = callbacks.shutdown()
    {
        teardown_failures.push(format!(
                "disconnecting the CFAPI callbacks failed: {failure}; the child root at {} (connection {}) may be retained",
                root.display(),
                connection
            ));
    }
    drop(fixture_binding.take());
    match unregister_sync_root(&user_sid, connection, &root) {
        Ok(true) => {
            // The retirement is proven. Cleanup now acquires a replacement-
            // denying handle, verifies its volume/file identity against the
            // original creation handle, and marks that exact object deleted.
            if let Err(reason) = child_guard.delete_tree_if_still_ours() {
                teardown_failures.push(format!(
                    "the disposable acceptance root could not be deleted: {reason}; its tree is retained at {} (connection {})",
                    root.display(),
                    connection
                ));
            }
        }
        other => teardown_failures.push(format!(
            "the disposable sync root's fenced retirement is unproven ({other:?}); its tree and connection are retained at {} (connection {})",
            root.display(),
            connection
        )),
    }

    let primary = result.err().map(|payload| {
        if let Some(message) = payload.downcast_ref::<String>() {
            message.clone()
        } else if let Some(message) = payload.downcast_ref::<&str>() {
            (*message).to_owned()
        } else {
            "non-string panic payload".to_owned()
        }
    });
    match (primary, teardown_failures) {
        (None, failures) if failures.is_empty() => {}
        (Some(primary), failures) if failures.is_empty() => {
            panic!("CFAPI acceptance failed: {primary}")
        }
        (None, failures) => panic!("CFAPI acceptance teardown failed: {}", failures.join("; ")),
        (Some(primary), failures) => panic!(
            "CFAPI acceptance failed: {primary}; teardown also failed: {}",
            failures.join("; ")
        ),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DirectoryIdentity {
    volume_serial_number: u64,
    file_id: [u8; 16],
}

/// Owns the original handle returned by atomic exclusive directory creation.
/// That identity handle permits delete sharing so production registration can
/// acquire its own replacement-denying binding. A separate cleanup binding is
/// acquired only after retirement, verified against the original file ID, and
/// held with delete sharing denied before any child is touched.
struct CreatedDirectoryGuard {
    path: PathBuf,
    identity_handle: fs::File,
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

    /// Hold the verified pathname against replacement throughout registration
    /// and fixture effects. No DELETE access is requested, so production's
    /// delete-denying read binding remains sharing-compatible.
    fn bind_verified_path(&self) -> Result<fs::File, String> {
        self.bind_path(false)
    }

    /// Cleanup additionally requests DELETE and denies new writers. The root
    /// is opened without following reparse points and must still be a plain
    /// directory with the original volume/file identity.
    fn bind_for_cleanup(&self) -> Result<fs::File, String> {
        self.bind_path(true)
    }

    fn bind_path(&self, for_cleanup: bool) -> Result<fs::File, String> {
        let wide = wide_path(&self.path);
        let access =
            GENERIC_READ.0 | FILE_READ_ATTRIBUTES.0 | if for_cleanup { DELETE.0 } else { 0 };
        let share = if for_cleanup {
            FILE_SHARE_READ
        } else {
            FILE_SHARE_READ | FILE_SHARE_WRITE
        };
        // SAFETY: `wide` is NUL-terminated and lives through the call. The
        // returned handle is uniquely owned by the File wrapper below.
        let raw = unsafe {
            CreateFileW(
                windows::core::PCWSTR(wide.as_ptr()),
                access,
                share,
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(
                    FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0,
                ),
                None,
            )
        }
        .map_err(|failure| {
            format!(
                "opening {} for cleanup failed: {failure}",
                self.path.display()
            )
        })?;
        // SAFETY: CreateFileW returned a new, valid handle with no other owner.
        let bound = unsafe { fs::File::from_raw_handle(raw.0 as _) };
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
        if attributes.FileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 == 0 {
            return Err(format!("{} is no longer a directory", self.path.display()));
        }
        if attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
            return Err(format!(
                "the child directory at {} became a reparse point; its target is retained",
                self.path.display()
            ));
        }
        Ok(bound)
    }

    /// Called only after native retirement is proven. Enumeration and every
    /// child open are relative to the verified handle; reparse children are
    /// deleted as links and never traversed.
    fn delete_tree_if_still_ours(self) -> Result<(), String> {
        let cleanup = self.bind_for_cleanup()?;
        delete_directory_contents(&cleanup)?;
        if directory_identity(&cleanup)? != self.identity {
            return Err("the cleanup directory identity changed".to_owned());
        }
        if attribute_tag(&cleanup)?.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
            return Err("the cleanup root became a reparse point".to_owned());
        }
        mark_deleted(&cleanup)
    }
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: HANDLE,
    object_name: *mut UNICODE_STRING,
    attributes: u32,
    security_descriptor: *const c_void,
    security_quality_of_service: *const c_void,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtCreateFile(
        file_handle: *mut HANDLE,
        desired_access: u32,
        object_attributes: *const ObjectAttributes,
        io_status_block: *mut IO_STATUS_BLOCK,
        allocation_size: *const i64,
        file_attributes: u32,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
        ea_buffer: *const c_void,
        ea_length: u32,
    ) -> NTSTATUS;
    fn NtQueryDirectoryFile(
        file_handle: HANDLE,
        event: HANDLE,
        apc_routine: *const c_void,
        apc_context: *const c_void,
        io_status_block: *mut IO_STATUS_BLOCK,
        file_information: *mut c_void,
        length: u32,
        file_information_class: u32,
        return_single_entry: bool,
        file_name: *const UNICODE_STRING,
        restart_scan: bool,
    ) -> NTSTATUS;
}

/// NtCreateFile(FILE_CREATE, FILE_DIRECTORY_FILE) is the single operation that
/// exclusively creates a directory and returns the original object's handle.
/// CreateDirectoryW followed by CreateFileW would instead let a replacement
/// supply the baseline identity between those two operations.
fn create_directory_exclusive(path: &Path) -> Result<fs::File, String> {
    const FILE_CREATE: u32 = 2;
    const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
    const FILE_OPEN_FOR_BACKUP_INTENT: u32 = 0x0000_4000;
    const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;

    let mut wide = native_path(path)?;
    let mut name = UNICODE_STRING {
        Length: ((wide.len() - 1) * size_of::<u16>()) as u16,
        MaximumLength: (wide.len() * size_of::<u16>()) as u16,
        Buffer: windows::core::PWSTR(wide.as_mut_ptr()),
    };
    let attributes = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: HANDLE::default(),
        object_name: &mut name,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: std::ptr::null(),
        security_quality_of_service: std::ptr::null(),
    };
    let mut raw = HANDLE::default();
    // SAFETY: IO_STATUS_BLOCK is a plain native output structure.
    let mut io_status: IO_STATUS_BLOCK = unsafe { zeroed() };
    // SAFETY: every pointer refers to a live, correctly sized structure for
    // the synchronous call; the name remains NUL-terminated and immutable.
    let status = unsafe {
        NtCreateFile(
            &mut raw,
            GENERIC_READ.0 | FILE_READ_ATTRIBUTES.0,
            &attributes,
            &mut io_status,
            std::ptr::null(),
            FILE_ATTRIBUTE_DIRECTORY.0,
            FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0,
            FILE_CREATE,
            FILE_DIRECTORY_FILE | FILE_OPEN_FOR_BACKUP_INTENT | FILE_OPEN_REPARSE_POINT,
            std::ptr::null(),
            0,
        )
    };
    if status.0 < 0 {
        return Err(format!(
            "NtCreateFile(FILE_CREATE, FILE_DIRECTORY_FILE) failed with NTSTATUS 0x{:08x}",
            status.0 as u32
        ));
    }
    // SAFETY: a successful NtCreateFile returns a new handle with one owner.
    Ok(unsafe { fs::File::from_raw_handle(raw.0 as _) })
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

fn native_handle(handle: &fs::File) -> HANDLE {
    HANDLE(handle.as_raw_handle())
}

fn directory_identity(handle: &fs::File) -> Result<DirectoryIdentity, String> {
    // SAFETY: all-zero is a valid output buffer for FILE_ID_INFO.
    let mut info: FILE_ID_INFO = unsafe { zeroed() };
    // SAFETY: `info` is a valid, correctly sized output buffer and the handle
    // remains alive for the synchronous query.
    unsafe {
        GetFileInformationByHandleEx(
            native_handle(handle),
            FileIdInfo,
            &mut info as *mut FILE_ID_INFO as *mut c_void,
            size_of::<FILE_ID_INFO>() as u32,
        )
    }
    .map_err(|failure| format!("GetFileInformationByHandleEx(FileIdInfo) failed: {failure}"))?;
    Ok(DirectoryIdentity {
        volume_serial_number: info.VolumeSerialNumber,
        file_id: info.FileId.Identifier,
    })
}

fn attribute_tag(handle: &fs::File) -> Result<FILE_ATTRIBUTE_TAG_INFO, String> {
    // SAFETY: all-zero is a valid output buffer for FILE_ATTRIBUTE_TAG_INFO.
    let mut info: FILE_ATTRIBUTE_TAG_INFO = unsafe { zeroed() };
    // SAFETY: `info` is valid for the synchronous query.
    unsafe {
        GetFileInformationByHandleEx(
            native_handle(handle),
            FileAttributeTagInfo,
            &mut info as *mut FILE_ATTRIBUTE_TAG_INFO as *mut c_void,
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    }
    .map_err(|failure| {
        format!("GetFileInformationByHandleEx(FileAttributeTagInfo) failed: {failure}")
    })?;
    Ok(info)
}

#[repr(C)]
struct FileNamesInformation {
    next_entry_offset: u32,
    file_index: u32,
    file_name_length: u32,
    file_name: [u16; 1],
}

fn directory_names(directory: &fs::File) -> Result<Vec<Vec<u16>>, String> {
    const FILE_NAMES_INFORMATION: u32 = 12;
    const STATUS_NO_MORE_FILES: u32 = 0x8000_0006;

    let mut names = Vec::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut restart = true;
    loop {
        // SAFETY: IO_STATUS_BLOCK is a plain native output structure.
        let mut io_status: IO_STATUS_BLOCK = unsafe { zeroed() };
        // SAFETY: the output buffer is writable and lives through the call;
        // the directory handle remains open and no APC/context is supplied.
        let status = unsafe {
            NtQueryDirectoryFile(
                native_handle(directory),
                HANDLE::default(),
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
        if status.0 as u32 == STATUS_NO_MORE_FILES {
            break;
        }
        if status.0 < 0 {
            return Err(format!(
                "NtQueryDirectoryFile failed with NTSTATUS 0x{:08x}",
                status.0 as u32
            ));
        }
        if io_status.Information == 0 {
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

fn open_relative(directory: &fs::File, name: &[u16]) -> Result<fs::File, String> {
    const FILE_OPEN: u32 = 1;
    const FILE_OPEN_FOR_BACKUP_INTENT: u32 = 0x0000_4000;
    const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;

    let mut wide = name.to_vec();
    wide.push(0);
    let mut name = UNICODE_STRING {
        Length: std::mem::size_of_val(name) as u16,
        MaximumLength: (wide.len() * size_of::<u16>()) as u16,
        Buffer: windows::core::PWSTR(wide.as_mut_ptr()),
    };
    let attributes = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: native_handle(directory),
        object_name: &mut name,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: std::ptr::null(),
        security_quality_of_service: std::ptr::null(),
    };
    let mut raw = HANDLE::default();
    // SAFETY: IO_STATUS_BLOCK is a plain native output structure.
    let mut io_status: IO_STATUS_BLOCK = unsafe { zeroed() };
    // SAFETY: the relative name and object attributes remain live for the
    // synchronous call. FILE_OPEN_REPARSE_POINT opens the link itself.
    let status = unsafe {
        NtCreateFile(
            &mut raw,
            DELETE.0 | GENERIC_READ.0 | FILE_READ_ATTRIBUTES.0 | SYNCHRONIZE,
            &attributes,
            &mut io_status,
            std::ptr::null(),
            0,
            FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0,
            FILE_OPEN,
            FILE_OPEN_FOR_BACKUP_INTENT | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            std::ptr::null(),
            0,
        )
    };
    if status.0 < 0 {
        return Err(format!(
            "relative NtCreateFile failed with NTSTATUS 0x{:08x}",
            status.0 as u32
        ));
    }
    // SAFETY: successful NtCreateFile returned a new handle with one owner.
    Ok(unsafe { fs::File::from_raw_handle(raw.0 as _) })
}

fn delete_directory_contents(directory: &fs::File) -> Result<(), String> {
    for name in directory_names(directory)? {
        let display_name = String::from_utf16_lossy(&name);
        let child = open_relative(directory, &name)
            .map_err(|failure| format!("opening child {display_name:?}: {failure}"))?;
        let attributes = attribute_tag(&child)?;
        if attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0
            && attributes.FileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0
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

fn mark_deleted(handle: &fs::File) -> Result<(), String> {
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: the disposition is valid for the synchronous call and this is
    // the exact handle whose identity was proved; no pathname is re-resolved.
    unsafe {
        SetFileInformationByHandle(
            native_handle(handle),
            FileDispositionInfo,
            &disposition as *const FILE_DISPOSITION_INFO as *const c_void,
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    }
    .map_err(|failure| format!("SetFileInformationByHandle(FileDispositionInfo) failed: {failure}"))
}

fn make_junction(path: &Path, target: &Path) -> Result<(), String> {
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
    // SAFETY: the native UTF-16 slices remain valid while copied into the
    // reparse data buffer; offsets above include their terminating NULs.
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
            windows::core::PCWSTR(wide.as_ptr()),
            GENERIC_WRITE.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(
                FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0,
            ),
            None,
        )
    }
    .map_err(|failure| format!("opening junction fixture failed: {failure}"))?;
    // SAFETY: CreateFileW returned a new handle with one owner.
    let handle = unsafe { fs::File::from_raw_handle(raw.0 as _) };
    // SAFETY: the input is a correctly sized mount-point reparse buffer and
    // no output buffer or overlapped context is supplied.
    unsafe {
        DeviceIoControl(
            native_handle(&handle),
            FSCTL_SET_REPARSE_POINT,
            Some(buffer.as_ptr() as *const c_void),
            buffer.len() as u32,
            None,
            0,
            None,
            None,
        )
    }
    .map_err(|failure| format!("FSCTL_SET_REPARSE_POINT failed: {failure}"))
}

#[test]
fn created_directory_guard_prevents_replacement_and_deletes_by_handle() {
    let base = tempfile::tempdir().expect("temporary acceptance base");
    let root = base.path().join("owned-child");
    let guard = CreatedDirectoryGuard::create(&root).expect("create and bind child");
    let cleanup = guard.bind_for_cleanup().expect("bind cleanup identity");

    // Once cleanup is bound, even this process cannot replace the pathname
    // behind its verified volume/file identity.
    fs::remove_dir(&root).expect_err("cleanup binding must resist pathname deletion");
    drop(cleanup);
    fs::write(root.join("payload"), b"owned fixture bytes").expect("write fixture child");

    guard
        .delete_tree_if_still_ours()
        .expect("explicit retirement-gated deletion");
    assert!(!root.exists(), "the exact bound root was deleted");
}

#[test]
fn created_directory_guard_retains_replacement_tree() {
    let base = tempfile::tempdir().expect("temporary acceptance base");
    let root = base.path().join("replaceable-child");
    let guard = CreatedDirectoryGuard::create(&root).expect("create original child");

    // The registration-compatible identity handle permits deletion. Replacing
    // the pathname must therefore be detected by the later cleanup binding.
    fs::remove_dir(&root).expect("remove original empty pathname");
    fs::create_dir(&root).expect("create replacement");
    fs::write(root.join("user-data"), b"do not delete").expect("write replacement data");

    let reason = guard
        .delete_tree_if_still_ours()
        .expect_err("replacement identity must not be accepted");
    assert!(reason.contains("volume/file identity"), "{reason}");
    assert_eq!(
        fs::read(root.join("user-data")).expect("replacement survives"),
        b"do not delete"
    );
}

#[test]
fn created_directory_guard_rejects_reparse_root_without_touching_target() {
    let base = tempfile::tempdir().expect("temporary acceptance base");
    let root = base.path().join("junction-root");
    let target = base.path().join("outside-target");
    fs::create_dir(&target).expect("create outside target");
    fs::write(target.join("user-data"), b"outside the authorized root")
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
        .delete_tree_if_still_ours()
        .expect_err("a redirected root must be retained");
    assert!(reason.contains("reparse point"), "{reason}");
    assert_eq!(
        fs::read(target.join("user-data")).expect("junction target survives"),
        b"outside the authorized root"
    );
}

#[test]
fn created_directory_guard_deletes_child_junction_without_touching_target() {
    let base = tempfile::tempdir().expect("temporary acceptance base");
    let root = base.path().join("owned-root");
    let target = base.path().join("outside-target");
    fs::create_dir(&target).expect("create outside target");
    fs::write(target.join("user-data"), b"outside the authorized root")
        .expect("write outside target data");
    let guard = CreatedDirectoryGuard::create(&root).expect("create original root");
    let link = root.join("child-junction");
    fs::create_dir(&link).expect("create child junction directory");
    if let Err(failure) = make_junction(&link, &target) {
        eprintln!(
            "skipping child junction regression: this OS cannot create the fixture junction: {failure}"
        );
        return;
    }

    guard
        .delete_tree_if_still_ours()
        .expect("delete the child link itself without following it");
    assert!(!root.exists());
    assert_eq!(
        fs::read(target.join("user-data")).expect("junction target survives"),
        b"outside the authorized root"
    );
}

#[test]
fn identity_handle_accepts_production_registration_binding() {
    let base = tempfile::tempdir().expect("temporary acceptance base");
    let root = base.path().join("registration-compatible");
    let guard = CreatedDirectoryGuard::create(&root).expect("create and bind child");
    let _fixture_binding = guard
        .bind_verified_path()
        .expect("bind root for production registration");
    let validated = validate_sync_root(
        &root,
        &RootContext {
            state_dir: root.join("_state"),
            configured_roots: Vec::new(),
            existing_sync_root_id: None,
        },
    )
    .expect("validate registration-compatible root");
    let pipe = hfdrive_windows::ipc::current_pipe_name().expect("current pipe name");
    let user_sid = pipe
        .strip_prefix(r"\\.\pipe\LOCAL\HFDrive.")
        .and_then(|value| value.strip_suffix(".v1"))
        .expect("current user SID");
    let connection = hfdrive_core::ids::ConnectionId::new();
    let outcome = hfdrive_windows::cfapi::registration::register_sync_root_guarded(
        &validated,
        user_sid,
        &RegistrationInfo {
            connection,
            display_name: "HF Drive binding compatibility fixture".to_owned(),
            icon_resource: hfdrive_windows::cfapi::registration::ICON_RESOURCE.to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
        },
        || Err::<(), _>("stop before registration mutation"),
    );

    // Reaching this caller guard proves production bind_directory acquired its
    // delete-denying handle while our original identity handle remained open.
    assert!(
        matches!(
            outcome,
            Err(
                hfdrive_windows::cfapi::registration::RegisterFailure::Guard(
                    "stop before registration mutation"
                )
            )
        ),
        "production registration binding failed: {outcome:?}"
    );
}

#[test]
fn created_directory_guard_drop_retains_unretired_tree() {
    let base = tempfile::tempdir().expect("temporary acceptance base");
    let root = base.path().join("retained-child");
    let guard = CreatedDirectoryGuard::create(&root).expect("create and bind child");
    fs::write(root.join("payload"), b"must survive").expect("write fixture child");
    drop(guard);

    assert_eq!(
        fs::read(root.join("payload")).expect("retained payload"),
        b"must survive"
    );
}
