mod contract;

use contract::{
    MAX_JSON_BYTES, MAX_PATH_CHARS, MAX_SOURCES, build_request_json, child_title, parse_targets,
};
use hfdrive_protocol::ImportTarget;
use std::cell::Cell;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicIsize, Ordering};
use uuid::Uuid;
use windows::Storage::Provider::{
    IStorageProviderItemPropertySource, IStorageProviderItemPropertySource_Impl,
    StorageProviderItemProperty,
};
use windows::Win32::Foundation::{
    CLASS_E_NOAGGREGATION, E_INVALIDARG, E_NOTIMPL, E_POINTER, ERROR_SUCCESS, HMODULE,
};
use windows::Win32::Storage::FileSystem::{
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
};
use windows::Win32::System::Com::{CoTaskMemFree, IBindCtx, IClassFactory, IClassFactory_Impl};
use windows::Win32::System::LibraryLoader::{
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
    GetModuleFileNameW, GetModuleHandleExW,
};
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, CreateProcessW, PROCESS_INFORMATION, STARTUPINFOW,
};
use windows::Win32::UI::Shell::{
    ECF_DEFAULT, ECF_HASSUBCOMMANDS, ECS_ENABLED, ECS_HIDDEN, FOLDERID_LocalAppData,
    IEnumExplorerCommand, IEnumExplorerCommand_Impl, IExplorerCommand, IExplorerCommand_Impl,
    IShellItemArray, KF_FLAG_DEFAULT, SHGetKnownFolderPath, SHStrDupW, SIGDN_FILESYSPATH,
};
use windows::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MB_SETFOREGROUND, MessageBoxW};
use windows::core::{Error, GUID, HSTRING, Interface, PCWSTR, PWSTR, Ref, Result as WinResult, w};
use windows_collections::{IIterable, IIterable_Impl, IIterator, IIterator_Impl};

static OBJECT_COUNT: AtomicIsize = AtomicIsize::new(0);
static SERVER_LOCKS: AtomicIsize = AtomicIsize::new(0);
const PARENT_TITLE: PCWSTR = w!("Hugging Face Drive");
const PARENT_CLSID: GUID = GUID::from_u128(0x3071d4e75a8643568bcecbb4e4c76734);
const CUSTOM_STATE_CLSID: GUID = GUID::from_u128(0xa3f2c1b45d6e4f709a1b2c3d4e5f6a7b);
const SYNC_STATUS_PROPERTY_ID: i32 = 1;
const STATUS_STALE_AFTER_MS: u64 = 30_000;
const STATUS_FUTURE_SKEW_MS: u64 = 5_000;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

fn increment() {
    OBJECT_COUNT.fetch_add(1, Ordering::Relaxed);
}

fn decrement() {
    OBJECT_COUNT.fetch_sub(1, Ordering::Relaxed);
}

fn wide_to_string(pointer: PWSTR) -> Result<String, String> {
    if pointer.is_null() {
        return Err("null wide string".to_owned());
    }
    let mut length = 0usize;
    unsafe {
        while length < MAX_PATH_CHARS {
            if *pointer.0.add(length) == 0 {
                return String::from_utf16(std::slice::from_raw_parts(pointer.0, length))
                    .map_err(|_| "invalid UTF-16".to_owned());
            }
            length += 1;
        }
    }
    Err("wide string exceeds the Windows bound".to_owned())
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

fn shell_directory() -> Result<PathBuf, String> {
    let raw = unsafe { SHGetKnownFolderPath(&FOLDERID_LocalAppData, KF_FLAG_DEFAULT, None) }
        .map_err(|_| "known-folder lookup failed".to_owned())?;
    let path = wide_to_string(raw);
    unsafe { CoTaskMemFree(Some(raw.0 as *const core::ffi::c_void)) };
    let path = path?;
    if path.is_empty() {
        return Err("LocalAppData is unavailable".to_owned());
    }
    Ok(Path::new(&path).join("HFDrive").join("shell"))
}

fn requests_directory() -> Result<PathBuf, String> {
    Ok(shell_directory()?.join("requests"))
}

fn load_targets_from_local_cache() -> Vec<ImportTarget> {
    let Ok(path) = shell_directory() else {
        return Vec::new();
    };
    let path = path.join("import-targets.json");
    let Ok(file) = std::fs::File::open(&path) else {
        return Vec::new();
    };
    let Ok(metadata) = file.metadata() else {
        return Vec::new();
    };
    if !metadata.is_file() || metadata.len() > MAX_JSON_BYTES {
        return Vec::new();
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    if file
        .take(MAX_JSON_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() as u64 > MAX_JSON_BYTES
    {
        return Vec::new();
    }
    parse_targets(&bytes).unwrap_or_default()
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SyncStatusDocument {
    format: u8,
    root_path: String,
    status: String,
    #[serde(default)]
    updated_at_ms: u64,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct StatusProjection {
    value: &'static str,
    icon: &'static str,
}

fn projection_for_status(status: &str) -> Option<StatusProjection> {
    match status {
        "idle" => Some(StatusProjection {
            value: "Up to date",
            icon: "synced.ico",
        }),
        "paused" => Some(StatusProjection {
            value: "Paused",
            icon: "syncing.ico",
        }),
        "populate_namespace" | "populate_metadata" | "populate_content" | "sync_incremental"
        | "sync_full" => Some(StatusProjection {
            value: "Syncing",
            icon: "syncing.ico",
        }),
        "connectivity_lost" | "error" => Some(StatusProjection {
            value: "Sync error",
            icon: "sync-error.ico",
        }),
        _ => None,
    }
}

fn normalize_path(path: &str) -> String {
    let mut normalized = path.replace('/', "\\").to_lowercase();
    if let Some(stripped) = normalized.strip_prefix("\\\\?\\") {
        normalized = stripped.to_owned();
    } else if let Some(stripped) = normalized.strip_prefix("\\\\.\\") {
        normalized = stripped.to_owned();
    }
    while normalized.len() > 3 && normalized.ends_with('\\') {
        normalized.pop();
    }
    normalized
}

fn sync_status_for_path_in(base: &Path, item_path: &str) -> Option<StatusProjection> {
    let item = normalize_path(item_path);
    if item.is_empty() {
        return None;
    }
    let directory = base.join("sync-status");
    let now = now_ms();
    let entries = std::fs::read_dir(directory).ok()?;
    let mut best: Option<(usize, u64, StatusProjection)> = None;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().is_none_or(|extension| extension != "json") {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        if bytes.len() > 64 * 1024 {
            continue;
        }
        let Ok(document) = serde_json::from_slice::<SyncStatusDocument>(&bytes) else {
            continue;
        };
        if document.format != 1
            || document.updated_at_ms == 0
            || document.updated_at_ms > now.saturating_add(STATUS_FUTURE_SKEW_MS)
            || now.saturating_sub(document.updated_at_ms) > STATUS_STALE_AFTER_MS
        {
            continue;
        }
        let root = normalize_path(&document.root_path);
        if root.is_empty() || (item != root && !item.starts_with(&(root.clone() + "\\"))) {
            continue;
        }
        let Some(projection) = projection_for_status(&document.status) else {
            continue;
        };
        if best.as_ref().is_none_or(|(length, timestamp, _)| {
            root.len() > *length || (root.len() == *length && document.updated_at_ms >= *timestamp)
        }) {
            best = Some((root.len(), document.updated_at_ms, projection));
        }
    }
    best.map(|(_, _, projection)| projection)
}

fn sync_status_for_path(item_path: &str) -> Option<StatusProjection> {
    sync_status_for_path_in(&shell_directory().ok()?, item_path)
}

fn write_request_file_atomic(directory: &Path, uuid: Uuid, json: &str) -> Result<(), String> {
    if json.is_empty() || json.len() as u64 > MAX_JSON_BYTES {
        return Err("request payload exceeds 1 MiB".to_owned());
    }
    let temporary = directory.join(format!("{uuid}.tmp"));
    let final_path = directory.join(format!("{uuid}.json"));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .map_err(|error| error.to_string())?;
    let write_result = file
        .write_all(json.as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = write_result {
        let _ = std::fs::remove_file(temporary);
        return Err(error.to_string());
    }
    let temporary_wide = wide(&temporary.to_string_lossy());
    let final_wide = wide(&final_path.to_string_lossy());
    let result = unsafe {
        MoveFileExW(
            PCWSTR(temporary_wide.as_ptr()),
            PCWSTR(final_wide.as_ptr()),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if result.is_err() {
        let _ = std::fs::remove_file(temporary);
        return Err("could not publish the import request".to_owned());
    }
    Ok(())
}

fn collect_paths(items: &IShellItemArray) -> WinResult<Vec<String>> {
    let count = unsafe { items.GetCount() }?;
    if count == 0 || count as usize > MAX_SOURCES {
        return Err(Error::from_hresult(E_INVALIDARG));
    }
    let mut sources = Vec::with_capacity(count as usize);
    for index in 0..count {
        let item = unsafe { items.GetItemAt(index) }?;
        let raw = unsafe { item.GetDisplayName(SIGDN_FILESYSPATH) }?;
        let path = wide_to_string(raw);
        unsafe { CoTaskMemFree(Some(raw.0 as *const core::ffi::c_void)) };
        sources.push(path.map_err(|_| Error::from_hresult(E_INVALIDARG))?);
    }
    Ok(sources)
}

fn module_directory() -> Result<PathBuf, String> {
    let mut module = HMODULE(std::ptr::null_mut());
    unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            PCWSTR(module_directory as *const () as *const u16),
            &mut module,
        )
    }
    .map_err(|_| "could not locate the packaged shell module".to_owned())?;
    let mut buffer = vec![0u16; 32_768];
    let length = unsafe { GetModuleFileNameW(Some(module), &mut buffer) };
    if length == 0 || length as usize >= buffer.len() {
        return Err("could not locate the packaged shell module".to_owned());
    }
    buffer.truncate(length as usize);
    let module = String::from_utf16(&buffer).map_err(|_| "invalid module path".to_owned())?;
    let mut directory = PathBuf::from(module);
    if !directory.pop() {
        return Err("could not locate the packaged shell module".to_owned());
    }
    Ok(directory)
}

fn packaged_cli_path() -> Result<PathBuf, String> {
    let mut directory = module_directory()?;
    for _ in 0..4 {
        let candidate = directory.join("cli").join("hfdrive.exe");
        if candidate.is_file() {
            return Ok(candidate);
        }
        if !directory.pop() {
            break;
        }
    }
    Err("packaged cli/hfdrive.exe was not found".to_owned())
}

fn packaged_asset_path(name: &str) -> Result<PathBuf, String> {
    let path = module_directory()?.join("assets").join(name);
    if path.is_file() {
        Ok(path)
    } else {
        Err(format!("packaged shell asset is missing: {name}"))
    }
}

fn launch_import_request(cli: &Path, operation_id: Uuid) -> Result<(), String> {
    let command = format!("\"{}\" import --request {}", cli.display(), operation_id);
    let mut command_wide = wide(&command);
    let application = wide(&cli.to_string_lossy());
    let startup = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut process = PROCESS_INFORMATION::default();
    let result = unsafe {
        CreateProcessW(
            PCWSTR(application.as_ptr()),
            Some(PWSTR(command_wide.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_NO_WINDOW,
            None,
            None,
            &startup,
            &mut process,
        )
    };
    if result.is_err() {
        return Err("could not start the packaged CLI".to_owned());
    }
    unsafe {
        let _ = windows::Win32::Foundation::CloseHandle(process.hThread);
        let _ = windows::Win32::Foundation::CloseHandle(process.hProcess);
    }
    Ok(())
}

fn show_error(message: &str) {
    let message = wide(message);
    let caption = wide("Hugging Face Drive");
    unsafe {
        let _ = MessageBoxW(
            Some(windows::Win32::Foundation::HWND(std::ptr::null_mut())),
            PCWSTR(message.as_ptr()),
            PCWSTR(caption.as_ptr()),
            MB_OK | MB_ICONERROR | MB_SETFOREGROUND,
        );
    }
}

#[windows::core::implement(IExplorerCommand)]
struct ParentCommand {
    targets: Vec<ImportTarget>,
}

impl ParentCommand {
    fn new(targets: Vec<ImportTarget>) -> Self {
        increment();
        Self { targets }
    }
}

impl Drop for ParentCommand {
    fn drop(&mut self) {
        decrement();
    }
}

#[windows::core::implement(IExplorerCommand)]
struct ChildCommand {
    target: ImportTarget,
}

impl ChildCommand {
    fn new(target: ImportTarget) -> Self {
        increment();
        Self { target }
    }
}

impl Drop for ChildCommand {
    fn drop(&mut self) {
        decrement();
    }
}

#[windows::core::implement(IEnumExplorerCommand)]
struct CommandEnumerator {
    targets: Vec<ImportTarget>,
    position: Cell<usize>,
}

impl CommandEnumerator {
    fn new(targets: Vec<ImportTarget>) -> Self {
        increment();
        Self {
            targets,
            position: Cell::new(0),
        }
    }
}

impl Drop for CommandEnumerator {
    fn drop(&mut self) {
        decrement();
    }
}

#[windows::core::implement(IClassFactory)]
struct ClassFactory;

impl ClassFactory {
    fn new() -> Self {
        increment();
        Self
    }
}

impl Drop for ClassFactory {
    fn drop(&mut self) {
        decrement();
    }
}

impl IExplorerCommand_Impl for ParentCommand_Impl {
    fn GetTitle(&self, _items: Ref<IShellItemArray>) -> WinResult<PWSTR> {
        unsafe { SHStrDupW(PARENT_TITLE) }
    }

    fn GetIcon(&self, _items: Ref<IShellItemArray>) -> WinResult<PWSTR> {
        Err(Error::from_hresult(E_NOTIMPL))
    }

    fn GetToolTip(&self, _items: Ref<IShellItemArray>) -> WinResult<PWSTR> {
        Err(Error::from_hresult(E_NOTIMPL))
    }

    fn GetCanonicalName(&self) -> WinResult<GUID> {
        Ok(PARENT_CLSID)
    }

    fn GetState(&self, _items: Ref<IShellItemArray>, _slow: windows_core::BOOL) -> WinResult<u32> {
        Ok(if self.targets.is_empty() {
            ECS_HIDDEN.0 as u32
        } else {
            ECS_ENABLED.0 as u32
        })
    }

    fn Invoke(&self, _items: Ref<IShellItemArray>, _context: Ref<IBindCtx>) -> WinResult<()> {
        Err(Error::from_hresult(windows::Win32::Foundation::E_FAIL))
    }

    fn GetFlags(&self) -> WinResult<u32> {
        Ok(ECF_HASSUBCOMMANDS.0 as u32)
    }

    fn EnumSubCommands(&self) -> WinResult<IEnumExplorerCommand> {
        if self.targets.is_empty() {
            return Err(Error::from_hresult(windows::Win32::Foundation::E_FAIL));
        }
        Ok(CommandEnumerator::new(self.targets.clone()).into())
    }
}

impl IExplorerCommand_Impl for ChildCommand_Impl {
    fn GetTitle(&self, _items: Ref<IShellItemArray>) -> WinResult<PWSTR> {
        unsafe { SHStrDupW(PCWSTR(wide(&child_title(&self.target)).as_ptr())) }
    }

    fn GetIcon(&self, _items: Ref<IShellItemArray>) -> WinResult<PWSTR> {
        Err(Error::from_hresult(E_NOTIMPL))
    }

    fn GetToolTip(&self, _items: Ref<IShellItemArray>) -> WinResult<PWSTR> {
        Err(Error::from_hresult(E_NOTIMPL))
    }

    fn GetCanonicalName(&self) -> WinResult<GUID> {
        Ok(GUID::zeroed())
    }

    fn GetState(&self, _items: Ref<IShellItemArray>, _slow: windows_core::BOOL) -> WinResult<u32> {
        Ok(ECS_ENABLED.0 as u32)
    }

    fn Invoke(&self, items: Ref<IShellItemArray>, _context: Ref<IBindCtx>) -> WinResult<()> {
        let items = items.ok()?;
        let sources = collect_paths(items).inspect_err(|_| {
            show_error("HF Drive could not read the selected items. No import was started.");
        })?;
        let operation_id = Uuid::new_v4();
        let import_id = Uuid::new_v4();
        let json = build_request_json(operation_id, import_id, &self.target, &sources).map_err(
            |error| {
                show_error(&error);
                Error::from_hresult(E_INVALIDARG)
            },
        )?;
        let directory = requests_directory().map_err(|error| {
            show_error(&error);
            Error::from_hresult(E_INVALIDARG)
        })?;
        std::fs::create_dir_all(&directory).map_err(|error| {
            show_error(&error.to_string());
            Error::from_hresult(E_INVALIDARG)
        })?;
        write_request_file_atomic(&directory, operation_id, &json).map_err(|error| {
            show_error(&error);
            Error::from_hresult(E_INVALIDARG)
        })?;
        let cli = packaged_cli_path().map_err(|error| {
            show_error(&error);
            Error::from_hresult(E_INVALIDARG)
        })?;
        launch_import_request(&cli, operation_id).map_err(|error| {
            show_error(&error);
            Error::from_hresult(E_INVALIDARG)
        })
    }

    fn GetFlags(&self) -> WinResult<u32> {
        Ok(ECF_DEFAULT.0 as u32)
    }

    fn EnumSubCommands(&self) -> WinResult<IEnumExplorerCommand> {
        Err(Error::from_hresult(E_NOTIMPL))
    }
}

impl IEnumExplorerCommand_Impl for CommandEnumerator_Impl {
    fn Next(
        &self,
        celt: u32,
        commands: *mut Option<IExplorerCommand>,
        fetched: *mut u32,
    ) -> windows::core::HRESULT {
        if commands.is_null() {
            return E_POINTER;
        }
        if !fetched.is_null() {
            unsafe { *fetched = 0 };
        }
        let mut count = 0usize;
        while count < celt as usize && self.position.get() < self.targets.len() {
            let child = ChildCommand::new(self.targets[self.position.get()].clone());
            unsafe { commands.add(count).write(Some(child.into())) };
            self.position.set(self.position.get() + 1);
            count += 1;
        }
        if !fetched.is_null() {
            unsafe { *fetched = count as u32 };
        }
        if count == celt as usize {
            ERROR_SUCCESS.into()
        } else {
            windows::Win32::Foundation::S_FALSE
        }
    }

    fn Skip(&self, celt: u32) -> WinResult<()> {
        let remaining = self.targets.len().saturating_sub(self.position.get());
        let skipped = (celt as usize).min(remaining);
        self.position.set(self.position.get() + skipped);
        if skipped == celt as usize {
            Ok(())
        } else {
            Err(Error::from_hresult(windows::Win32::Foundation::S_FALSE))
        }
    }

    fn Reset(&self) -> WinResult<()> {
        self.position.set(0);
        Ok(())
    }

    fn Clone(&self) -> WinResult<IEnumExplorerCommand> {
        let clone = CommandEnumerator::new(self.targets.clone());
        clone.position.set(self.position.get());
        Ok(clone.into())
    }
}

#[windows::core::implement(IIterable<StorageProviderItemProperty>)]
struct StatusProperties {
    properties: Vec<StorageProviderItemProperty>,
}

impl StatusProperties {
    fn new(properties: Vec<StorageProviderItemProperty>) -> Self {
        increment();
        Self { properties }
    }
}

impl Drop for StatusProperties {
    fn drop(&mut self) {
        decrement();
    }
}

impl IIterable_Impl<StorageProviderItemProperty> for StatusProperties_Impl {
    fn First(&self) -> WinResult<IIterator<StorageProviderItemProperty>> {
        Ok(StatusPropertyIterator::new(self.properties.clone()).into())
    }
}

#[windows::core::implement(IIterator<StorageProviderItemProperty>)]
struct StatusPropertyIterator {
    properties: Vec<StorageProviderItemProperty>,
    position: Cell<usize>,
}

impl StatusPropertyIterator {
    fn new(properties: Vec<StorageProviderItemProperty>) -> Self {
        increment();
        Self {
            properties,
            position: Cell::new(0),
        }
    }
}

impl Drop for StatusPropertyIterator {
    fn drop(&mut self) {
        decrement();
    }
}

impl IIterator_Impl<StorageProviderItemProperty> for StatusPropertyIterator_Impl {
    fn Current(&self) -> WinResult<StorageProviderItemProperty> {
        self.properties
            .get(self.position.get())
            .cloned()
            .ok_or_else(|| Error::from_hresult(windows::core::HRESULT(0x8000000B_u32 as _)))
    }

    fn HasCurrent(&self) -> WinResult<bool> {
        Ok(self.position.get() < self.properties.len())
    }

    fn MoveNext(&self) -> WinResult<bool> {
        let current = self.position.get();
        if current < self.properties.len() {
            self.position.set(current + 1);
        }
        Ok(self.position.get() < self.properties.len())
    }

    fn GetMany(&self, values: &mut [Option<StorageProviderItemProperty>]) -> WinResult<u32> {
        let current = self.position.get();
        let actual = self
            .properties
            .len()
            .saturating_sub(current)
            .min(values.len());
        for (slot, property) in values
            .iter_mut()
            .zip(self.properties[current..current + actual].iter())
        {
            *slot = Some(property.clone());
        }
        self.position.set(current + actual);
        Ok(actual as u32)
    }
}

#[windows::core::implement(IStorageProviderItemPropertySource)]
struct CustomStateProvider;

impl CustomStateProvider {
    fn new() -> Self {
        increment();
        Self
    }
}

impl Drop for CustomStateProvider {
    fn drop(&mut self) {
        decrement();
    }
}

impl IStorageProviderItemPropertySource_Impl for CustomStateProvider_Impl {
    fn GetItemProperties(
        &self,
        item_path: &HSTRING,
    ) -> WinResult<IIterable<StorageProviderItemProperty>> {
        let mut properties = Vec::new();
        if let Some(projection) = sync_status_for_path(&item_path.to_string_lossy()) {
            let asset = packaged_asset_path(projection.icon)
                .map_err(|_| Error::from_hresult(E_INVALIDARG))?;
            let property = StorageProviderItemProperty::new()?;
            property.SetId(SYNC_STATUS_PROPERTY_ID)?;
            property.SetValue(&HSTRING::from(projection.value))?;
            property.SetIconResource(&HSTRING::from(asset.to_string_lossy().as_ref()))?;
            properties.push(property);
        }
        Ok(StatusProperties::new(properties).into())
    }
}

#[windows::core::implement(IClassFactory)]
struct CustomStateClassFactory;

impl CustomStateClassFactory {
    fn new() -> Self {
        increment();
        Self
    }
}

impl Drop for CustomStateClassFactory {
    fn drop(&mut self) {
        decrement();
    }
}

impl IClassFactory_Impl for CustomStateClassFactory_Impl {
    fn CreateInstance(
        &self,
        outer: Ref<windows::core::IUnknown>,
        riid: *const GUID,
        object: *mut *mut core::ffi::c_void,
    ) -> WinResult<()> {
        if object.is_null() {
            return Err(Error::from_hresult(E_POINTER));
        }
        unsafe { *object = std::ptr::null_mut() };
        if !outer.is_null() {
            return Err(Error::from_hresult(CLASS_E_NOAGGREGATION));
        }
        if riid.is_null()
            || unsafe {
                *riid != IStorageProviderItemPropertySource::IID
                    && *riid != windows::core::IUnknown::IID
            }
        {
            return Err(Error::from_hresult(
                windows::Win32::Foundation::E_NOINTERFACE,
            ));
        }
        let provider = CustomStateProvider::new();
        let interface: IStorageProviderItemPropertySource = provider.into();
        unsafe { *object = interface.into_raw() };
        Ok(())
    }

    fn LockServer(&self, lock: windows_core::BOOL) -> WinResult<()> {
        if lock.as_bool() {
            SERVER_LOCKS.fetch_add(1, Ordering::Relaxed);
        } else {
            SERVER_LOCKS.fetch_sub(1, Ordering::Relaxed);
        }
        Ok(())
    }
}

impl IClassFactory_Impl for ClassFactory_Impl {
    fn CreateInstance(
        &self,
        outer: Ref<windows::core::IUnknown>,
        riid: *const GUID,
        object: *mut *mut core::ffi::c_void,
    ) -> WinResult<()> {
        if object.is_null() {
            return Err(Error::from_hresult(E_POINTER));
        }
        unsafe { *object = std::ptr::null_mut() };
        if !outer.is_null() {
            return Err(Error::from_hresult(CLASS_E_NOAGGREGATION));
        }
        if riid.is_null()
            || unsafe { *riid != IExplorerCommand::IID && *riid != windows::core::IUnknown::IID }
        {
            return Err(Error::from_hresult(
                windows::Win32::Foundation::E_NOINTERFACE,
            ));
        }
        let command = ParentCommand::new(load_targets_from_local_cache());
        let interface: IExplorerCommand = command.into();
        unsafe { *object = interface.into_raw() };
        Ok(())
    }

    fn LockServer(&self, lock: windows_core::BOOL) -> WinResult<()> {
        if lock.as_bool() {
            SERVER_LOCKS.fetch_add(1, Ordering::Relaxed);
        } else {
            SERVER_LOCKS.fetch_sub(1, Ordering::Relaxed);
        }
        Ok(())
    }
}

/// Returns the class factory for the Explorer command extension.
///
/// # Safety
///
/// `class` and `iid` must be null or point to initialized GUIDs. `object`
/// must be null or valid for writing one interface pointer. On success, the
/// caller owns the returned COM reference and must release it.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllGetClassObject(
    class: *const GUID,
    iid: *const GUID,
    object: *mut *mut core::ffi::c_void,
) -> windows::core::HRESULT {
    if object.is_null() {
        return E_POINTER;
    }
    unsafe { *object = std::ptr::null_mut() };
    if class.is_null() {
        return windows::Win32::Foundation::CLASS_E_CLASSNOTAVAILABLE;
    }
    if iid.is_null() {
        return E_POINTER;
    }
    if unsafe { *iid != IClassFactory::IID && *iid != windows::core::IUnknown::IID } {
        return windows::Win32::Foundation::E_NOINTERFACE;
    }
    if unsafe { *class == CUSTOM_STATE_CLSID } {
        let factory = CustomStateClassFactory::new();
        let interface: IClassFactory = factory.into();
        unsafe { *object = interface.into_raw() };
        return ERROR_SUCCESS.into();
    }
    if unsafe { *class != PARENT_CLSID } {
        return windows::Win32::Foundation::CLASS_E_CLASSNOTAVAILABLE;
    }
    let factory = ClassFactory::new();
    let interface: IClassFactory = factory.into();
    unsafe { *object = interface.into_raw() };
    ERROR_SUCCESS.into()
}

/// Reports whether the COM server can be unloaded.
///
/// # Safety
///
/// The caller must keep this DLL loaded for the duration of the call. The
/// function only reads atomic object and server-lock counters.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllCanUnloadNow() -> windows::core::HRESULT {
    if OBJECT_COUNT.load(Ordering::Relaxed) == 0 && SERVER_LOCKS.load(Ordering::Relaxed) == 0 {
        ERROR_SUCCESS.into()
    } else {
        windows::Win32::Foundation::S_FALSE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hfdrive_protocol::{OwnerKind, Visibility};

    static COM_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn lock_com_tests() -> std::sync::MutexGuard<'static, ()> {
        COM_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn target() -> ImportTarget {
        ImportTarget {
            owner_kind: OwnerKind::Personal,
            owner_id: "owner".to_owned(),
            owner_namespace: "alice".to_owned(),
            bucket_id: "bucket".to_owned(),
            bucket_name: "data".to_owned(),
            visibility: Visibility::Private,
        }
    }

    #[test]
    fn request_directory_is_under_hfdrive_shell() {
        let directory = requests_directory().unwrap();
        assert!(
            directory.ends_with(
                Path::new("HFDrive")
                    .join("shell")
                    .join("requests")
                    .as_path()
            )
        );
    }

    #[test]
    fn request_creation_never_removes_a_preexisting_temporary_file() {
        let directory = tempfile::tempdir().unwrap();
        let id = Uuid::new_v4();
        let temporary = directory.path().join(format!("{id}.tmp"));
        std::fs::write(&temporary, "keep").unwrap();
        assert!(write_request_file_atomic(directory.path(), id, "{}").is_err());
        assert_eq!(std::fs::read_to_string(&temporary).unwrap(), "keep");
        assert!(!directory.path().join(format!("{id}.json")).exists());

        std::fs::remove_file(&temporary).unwrap();
        write_request_file_atomic(directory.path(), id, "{}").unwrap();
        assert_eq!(
            std::fs::read_to_string(directory.path().join(format!("{id}.json"))).unwrap(),
            "{}"
        );
        assert!(!temporary.exists());
    }

    #[test]
    fn enum_clone_and_failed_factory_requests_balance_live_objects() {
        let _guard = lock_com_tests();
        let enumerator: IEnumExplorerCommand =
            CommandEnumerator::new(vec![target(), target()]).into();
        let raw_skip = |command: &IEnumExplorerCommand, count| unsafe {
            (Interface::vtable(command).Skip)(Interface::as_raw(command), count)
        };
        assert_eq!(raw_skip(&enumerator, 1), ERROR_SUCCESS.into());
        let clone = unsafe { enumerator.Clone() }.unwrap();
        assert_eq!(raw_skip(&enumerator, 1), ERROR_SUCCESS.into());
        assert_eq!(raw_skip(&clone, 1), ERROR_SUCCESS.into());
        assert_eq!(raw_skip(&clone, 1), windows::Win32::Foundation::S_FALSE);
        unsafe { clone.Reset() }.unwrap();
        let mut commands = [None, None];
        let mut fetched = 0;
        assert_eq!(
            unsafe { clone.Next(&mut commands, Some(&mut fetched)) },
            ERROR_SUCCESS.into()
        );
        assert_eq!(fetched, 2);
        drop(commands);
        drop(clone);
        drop(enumerator);

        let mut object = std::ptr::dangling_mut::<core::ffi::c_void>();
        let unsupported = GUID::zeroed();
        assert_eq!(
            unsafe { DllGetClassObject(&PARENT_CLSID, &unsupported, &mut object) },
            windows::Win32::Foundation::E_NOINTERFACE
        );
        assert!(object.is_null());
        assert_eq!(unsafe { DllCanUnloadNow() }, ERROR_SUCCESS.into());
    }

    #[test]
    fn sync_status_projection_matches_root_and_ignores_disconnected() {
        let directory = tempfile::tempdir().unwrap();
        let status = directory.path().join("sync-status");
        std::fs::create_dir_all(&status).unwrap();
        let now = now_ms();
        std::fs::write(
            status.join("one.json"),
            format!(
                r#"{{"format":1,"root_path":"\\\\?\\C:\\Users\\test\\drive","status":"sync_incremental","updated_at_ms":{now}}}"#
            ),
        )
        .unwrap();
        assert_eq!(
            sync_status_for_path_in(directory.path(), "C:\\Users\\test\\drive\\file.txt"),
            Some(StatusProjection {
                value: "Syncing",
                icon: "syncing.ico",
            })
        );
        std::fs::write(
            status.join("one.json"),
            format!(
                r#"{{"format":1,"root_path":"C:\\Users\\test\\drive","status":"paused","updated_at_ms":{now}}}"#
            ),
        )
        .unwrap();
        assert_eq!(
            sync_status_for_path_in(directory.path(), "C:\\Users\\test\\drive\\file.txt"),
            Some(StatusProjection {
                value: "Paused",
                icon: "syncing.ico",
            })
        );
        let stale = now - STATUS_STALE_AFTER_MS - 1;
        std::fs::write(
            status.join("one.json"),
            serde_json::json!({
                "format": 1,
                "root_path": "C:\\Users\\test\\drive",
                "status": "idle",
                "updated_at_ms": stale,
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(
            sync_status_for_path_in(directory.path(), "C:\\Users\\test\\drive\\file.txt"),
            None,
            "a crashed provider's stale status must not stay authoritative"
        );
        let future = now_ms() + STATUS_FUTURE_SKEW_MS + 1_000;
        std::fs::write(
            status.join("one.json"),
            serde_json::json!({
                "format": 1,
                "root_path": "C:\\Users\\test\\drive",
                "status": "idle",
                "updated_at_ms": future,
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(
            sync_status_for_path_in(directory.path(), "C:\\Users\\test\\drive\\file.txt"),
            None,
            "a future-dated document must not stay authoritative"
        );
        std::fs::write(
            status.join("one.json"),
            format!(
                r#"{{"format":1,"root_path":"C:\\Users\\test\\drive","status":"disconnected","updated_at_ms":{now}}}"#
            ),
        )
        .unwrap();
        assert_eq!(
            sync_status_for_path_in(directory.path(), "C:\\Users\\test\\drive\\file.txt"),
            None
        );
    }

    #[test]
    fn custom_state_factory_creates_the_property_source() {
        let _guard = lock_com_tests();
        let mut object = std::ptr::dangling_mut::<core::ffi::c_void>();
        assert_eq!(
            unsafe { DllGetClassObject(&CUSTOM_STATE_CLSID, &IClassFactory::IID, &mut object) },
            ERROR_SUCCESS.into()
        );
        let factory = unsafe { IClassFactory::from_raw(object) };
        let mut provider_object = std::ptr::dangling_mut::<core::ffi::c_void>();
        unsafe {
            (Interface::vtable(&factory).CreateInstance)(
                Interface::as_raw(&factory),
                std::ptr::null_mut(),
                &IStorageProviderItemPropertySource::IID,
                &mut provider_object,
            )
        }
        .unwrap();
        let provider = unsafe { IStorageProviderItemPropertySource::from_raw(provider_object) };
        let properties = provider
            .GetItemProperties(&HSTRING::from("C:\\no-status\\file.txt"))
            .unwrap();
        let iterator = properties.First().unwrap();
        assert!(!iterator.HasCurrent().unwrap());
        drop(provider);
        drop(factory);
        assert_eq!(
            unsafe { DllCanUnloadNow() },
            windows::Win32::Foundation::S_FALSE
        );
        drop(iterator);
        assert_eq!(
            unsafe { DllCanUnloadNow() },
            windows::Win32::Foundation::S_FALSE
        );
        drop(properties);
        assert_eq!(unsafe { DllCanUnloadNow() }, ERROR_SUCCESS.into());
    }
}
