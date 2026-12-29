//! Sync-root validation through handles.
//!
//! A candidate root must be, all at once: on a fixed writable NTFS volume, a
//! case-**insensitive** directory, free of reparse points from the volume
//! mount down to the root itself, canonicalized (no traversal spelling), with
//! every path component a supported name, and non-overlapping with any other
//! configured HF Drive root, the application state/cache/staging directory,
//! or any sync root containing the candidate (`CfGetSyncRootInfoByPath`;
//! reconnect uses an exact registration ID lookup).
//! Everything is checked through open handles; nothing is inferred from
//! strings alone.
//!
//! Reconnect is the single exception to "no reparse points": the root of an
//! already registered HF Drive connection carries the cloud-family reparse
//! tag at the root directory itself. Such a root is admitted only when the
//! exact expected sync-root id is registered with Windows at this exact root,
//! proven through the Windows-recorded root path (the read-only
//! `SyncRootManager\<id>\UserSyncRoots` registry value — never a WinRT folder
//! object, so a deleted root cannot crash) and handle identity at that path;
//! that one registration
//! is also the only overlap exemption. A wrong or foreign registration id,
//! and any junction, mount point or symlink, is refused even when an id is
//! supplied; an id with no Windows record never adopts a root, and the
//! candidate is admitted under it only as an unowned root that no live sync
//! root contains. Every ancestor of the root still rejects every
//! reparse point, owned root or not.

use std::path::{Component, Path, PathBuf};

use crate::ffi::volume as raw;

use super::names::validate_component;
use super::volume::{FileIdentity, VolumeIdentity, is_cloud_family_tag, query_volume};
use super::{FsError, FsResult};

/// Inputs the caller supplies for overlap and state-directory checks.
pub struct RootContext {
    /// The application state/cache/staging directory (outside all roots).
    pub state_dir: PathBuf,
    /// Roots configured for other connections of this application.
    pub configured_roots: Vec<PathBuf>,
    /// Expected Windows registration ID on reconnect. Only that registration,
    /// at the same handle-verified root, may own a cloud reparse point or be
    /// exempt from overlap checks. New roots pass `None`.
    pub existing_sync_root_id: Option<String>,
}

/// A validated root plus the identity evidence captured at validation time.
#[derive(Clone, Debug)]
pub struct ValidatedRoot {
    /// The path as requested.
    pub path: PathBuf,
    /// Normalized DOS final path of the root (canonical, no `.`/`..`).
    pub final_path: PathBuf,
    pub volume: VolumeIdentity,
    pub identity: FileIdentity,
}

/// Validate `root` as an HF Drive sync root.
pub fn validate_sync_root(root: &Path, context: &RootContext) -> FsResult<ValidatedRoot> {
    crate::ffi::placeholder::expose();
    // 1. Every path component must be a supported final-component name.
    validate_components(root)?;

    // 2. Open without following reparse points. A claimed cloud root still
    //    needs exact registration and identity proof below.
    let handle = raw::open_query(root, true).map_err(|code| raw_classify(root, code))?;
    let attrs =
        raw::attr_tag(&handle).map_err(op("GetFileInformationByHandleEx(FileAttributeTagInfo)"))?;
    if attrs.attributes & raw::ATTR_DIRECTORY == 0 {
        return Err(FsError::UnsupportedFileType);
    }
    check_root_reparse(
        root,
        attrs.attributes,
        attrs.reparse_tag,
        context.existing_sync_root_id.is_some(),
    )?;
    let case_flags = raw::case_sensitive_flags(&handle)
        .map_err(op("GetFileInformationByHandleEx(FileCaseSensitiveInfo)"))?;
    if case_flags & raw::CS_FLAG_CASE_SENSITIVE_DIR != 0 {
        return Err(FsError::CaseSensitiveDirectory);
    }

    // 3. No reparse point anywhere from the volume mount down to the root.
    check_reparse_ancestors(root)?;

    // 4. Fixed, writable NTFS volume; the ACL writability probe below
    //    exercises the real write access check.
    let volume = query_volume(root)?;
    if !volume.is_supported() {
        return Err(FsError::NotFixedNtfs {
            file_system: volume.file_system.clone(),
            is_fixed: volume.is_fixed,
            read_only: volume.read_only,
        });
    }
    raw::check_writable(root).map_err(|_| FsError::NotWritable)?;

    // 5. Canonical final path (rejects traversal spelling and junction
    //    redirection: the final path must live on the same volume).
    let final_path =
        PathBuf::from(raw::final_path(&handle).map_err(op("GetFinalPathNameByHandleW"))?);

    let id = raw::id_info(&handle).map_err(op("GetFileInformationByHandleEx(FileIdInfo)"))?;
    // 6. Only the exact owned registration can exempt this root from overlap
    //    and cloud-reparse rejection.
    let owned = check_overlaps(&final_path, context, &id)?;
    check_root_reparse(root, attrs.attributes, attrs.reparse_tag, owned)?;
    let std = raw::standard_info(&handle)
        .map_err(op("GetFileInformationByHandleEx(FileStandardInfo)"))?;
    Ok(ValidatedRoot {
        path: root.to_path_buf(),
        final_path,
        volume,
        identity: FileIdentity {
            volume_serial_number: id.volume_serial_number,
            file_id: id.file_id,
            link_count: std.link_count,
            attributes: attrs.attributes,
            reparse_tag: attrs.reparse_tag,
        },
    })
}

/// Validate each path component as a supported name (rejects `.`/`..`,
/// reserved DOS device names, forbidden characters, trailing dot/space).
fn validate_components(path: &Path) -> FsResult<()> {
    for component in path.components() {
        match component {
            Component::Normal(part) => {
                let name = part.to_string_lossy();
                validate_component(&name)?;
            }
            Component::Prefix(_)
            | Component::RootDir
            | Component::CurDir
            | Component::ParentDir => {
                // Prefix/root are structural; `.`/`..` are resolved away by
                // the canonical final path but still rejected here to keep
                // the contract literal.
                if matches!(component, Component::CurDir | Component::ParentDir) {
                    return Err(FsError::InvalidName(
                        super::names::NameCheckError::ForbiddenCharacter,
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Reject any reparse point from the volume mount down to (and including)
/// each ancestor of the root.
fn check_reparse_ancestors(root: &Path) -> FsResult<()> {
    let mut current = root.parent().map(Path::to_path_buf);
    while let Some(dir) = current {
        if dir.as_os_str().is_empty() {
            break;
        }
        match raw::file_attributes(&dir) {
            Ok(Some(attrs)) => {
                if attrs & raw::ATTR_REPARSE_POINT != 0 {
                    return Err(FsError::ReparsePoint { path: dir });
                }
            }
            Ok(None) => {
                return Err(FsError::NotFound { path: dir });
            }
            Err(code) => return Err(raw_classify(&dir, code)),
        }
        if dir.parent() == Some(&dir) {
            break;
        }
        current = dir.parent().map(Path::to_path_buf);
    }
    Ok(())
}

fn check_root_reparse(path: &Path, attributes: u32, tag: u32, allow_cloud: bool) -> FsResult<()> {
    if (attributes & raw::ATTR_REPARSE_POINT != 0 || tag != 0)
        && !(allow_cloud && is_cloud_family_tag(tag))
    {
        return Err(FsError::ReparsePoint {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

fn registration_matches(
    candidate_path: &Path,
    candidate_id: &raw::IdInfo,
    registered_path: &Path,
    registered_identity: &raw::IdInfo,
) -> bool {
    candidate_id.volume_serial_number == registered_identity.volume_serial_number
        && candidate_id.file_id == registered_identity.file_id
        && crate::cfapi::registration::same_path(candidate_path, registered_path)
}

fn check_overlaps(
    final_path: &Path,
    context: &RootContext,
    identity: &raw::IdInfo,
) -> FsResult<bool> {
    // State/cache/staging must not live inside (or contain) a sync root.
    if let Ok(Some(state)) = canonicalize_existing(&context.state_dir)
        && overlaps(final_path, &state)
    {
        return Err(FsError::OverlapsConfiguredRoot { other: state });
    }

    for configured in &context.configured_roots {
        // A configured root that cannot be opened — an inaccessible or
        // deliberately disconnected directory — must never abort the
        // validation of an unrelated root, but its alias is not proof of
        // non-overlap either: the nearest accessible ancestry is
        // canonicalized (short names expand there) and the remaining raw
        // segments appended, so the overlap reservation survives.
        let other = match canonicalize_existing(configured) {
            Ok(Some(other)) => expand_short_names(&other),
            Ok(None) => continue,
            Err(_) => {
                let (other, unresolved) = canonicalize_ancestry(configured);
                let other = expand_short_names(&other);
                if overlaps(final_path, &other) {
                    return Err(FsError::OverlapsConfiguredRoot { other });
                }
                if !unresolved.is_empty() && alias_tail_overlaps(final_path, &other, &unresolved) {
                    // The alias tail cannot be ruled out: a short name in it
                    // may name the candidate's own spelling, and the overlap
                    // is rejected.
                    return Err(FsError::OverlapsConfiguredRoot { other });
                }
                continue;
            }
        };
        let candidate = expand_short_names(final_path);
        if overlaps(&candidate, &other) {
            return Err(FsError::OverlapsConfiguredRoot { other });
        }
    }

    let overlap = || FsError::OverlapsSyncRoot {
        other: final_path.to_path_buf(),
    };
    let registration_error = |error| match error {
        crate::cfapi::CfError::Win32 { operation, code } => FsError::Win32 { operation, code },
        _ => overlap(),
    };
    if let Some(expected) = context.existing_sync_root_id.as_deref() {
        use crate::cfapi::registration::RegistrationOwnership;
        match crate::cfapi::registration::sync_root_ownership(expected, final_path)
            .map_err(registration_error)?
        {
            // The exact expected ID owns this live root — Windows' recorded
            // root, or the live root's own exact native proof when the record
            // is missing entirely (the state the fenced repair restores); it
            // must resolve to the same open file.
            RegistrationOwnership::Owned { root_path } => {
                let handle = raw::open_query(&root_path, true)
                    .map_err(|code| raw_classify(&root_path, code))?;
                let registered_identity = raw::id_info(&handle)
                    .map_err(op("GetFileInformationByHandleEx(FileIdInfo)"))?;
                if registration_matches(final_path, identity, &root_path, &registered_identity) {
                    return Ok(true);
                }
                return Err(overlap());
            }
            // A wrong or foreign registration never adopts a root, and a
            // directory merely inside someone's root is never proven owned
            // (the native proof matches the root's SyncRootFileId against the
            // candidate's own file ID).
            RegistrationOwnership::Mismatched => return Err(overlap()),
            // Windows records no root for the expected ID (interrupted
            // bootstrap or a removed registration): the candidate is judged
            // unowned below. A live sync root here is then a foreign
            // registration by proof alone — the expected ID records no root —
            // so no other registration is enumerated and no other root's
            // possibly deleted folder is ever resolved.
            RegistrationOwnership::Absent => {}
        }
    }

    // Query the candidate directly; WinRT information lookups can report an
    // existing root absent, and resolving its folder can crash on stale paths.
    // An unowned registration is never admitted as a new root.
    let registered = crate::cfapi::registration::sync_root_registered_at_path(final_path)
        .map_err(registration_error)?;
    if registered {
        Err(overlap())
    } else {
        Ok(false)
    }
}

/// Canonicalize an existing path through a handle; `Ok(None)` when absent.
fn canonicalize_existing(path: &Path) -> FsResult<Option<PathBuf>> {
    match raw::open_query(path, true) {
        Ok(handle) => raw::final_path(&handle)
            .map(|s| Some(normalized(PathBuf::from(s))))
            .map_err(op("GetFinalPathNameByHandleW")),
        Err(code) if code == 2 || code == 3 => Ok(None),
        Err(code) => Err(raw_classify(path, code)),
    }
}

/// True when one path contains the other (or they are equal), comparing
/// path segments with Windows ordinal case-insensitive equality.
fn overlaps(a: &Path, b: &Path) -> bool {
    let a = segments(a);
    let b = segments(b);
    let shared = a.len().min(b.len());
    (0..shared).all(|i| super::names::windows_case_equivalent(&a[i], &b[i]))
}

/// Compare the complete candidate and configured paths when the configured
/// path has an unresolved tail. Resolved ancestry must match literally. In
/// the tail, every shared component must also match, either literally or by
/// the candidate's actual 8.3 spelling. An unavailable short spelling keeps
/// the comparison inconclusive, but a later mismatch still rules out overlap.
fn alias_tail_overlaps(
    candidate: &Path,
    resolved_other: &Path,
    unresolved: &[std::ffi::OsString],
) -> bool {
    alias_tail_overlaps_with(candidate, resolved_other, unresolved, short_name_of)
}

fn alias_tail_overlaps_with(
    candidate: &Path,
    resolved_other: &Path,
    unresolved: &[std::ffi::OsString],
    mut short_name: impl FnMut(&Path) -> Option<String>,
) -> bool {
    let other = segments(resolved_other);
    let resolved_depth = other.len().saturating_sub(unresolved.len());
    let candidate_segments = segments(candidate);
    let shared = candidate_segments.len().min(other.len());
    for depth in 0..shared {
        let candidate_component = &candidate_segments[depth];
        if super::names::windows_case_equivalent(candidate_component, &other[depth]) {
            continue;
        }
        if depth < resolved_depth {
            // Canonical ancestry cannot be an alias for a different parent.
            return false;
        }

        let name = unresolved[depth - resolved_depth].to_string_lossy();
        if !looks_like_short_name(&name) {
            // A differing literal spelling cannot alias anything else.
            return false;
        }
        let prefix = std::path::PathBuf::from(candidate_segments[..=depth].join("\\"));
        match short_name(&prefix) {
            Some(short) if super::names::windows_case_equivalent(&short, &name) => {}
            // A different actual 8.3 spelling rules out this complete path.
            Some(_) => return false,
            // Keep checking the remaining components: any definite mismatch
            // rules out overlap even though this component is inconclusive.
            None => {}
        }
    }
    // Every shared component matched or could not be ruled out, so the
    // shorter path contains the longer one (or the paths are equal).
    true
}

/// The 8.3 spelling of `path`'s final component as the filesystem reports it
/// (`None` when it cannot): the readable candidate side is spelled here so an
/// unresolvable configured alias can still be compared.
fn short_name_of(path: &Path) -> Option<String> {
    use windows::Win32::Storage::FileSystem::GetShortPathNameW;
    use windows::core::{HSTRING, PCWSTR};
    let wide = HSTRING::from(path.to_string_lossy().as_ref());
    let mut buffer = vec![0u16; 32_768];
    let len = unsafe { GetShortPathNameW(PCWSTR(wide.as_ptr()), Some(&mut buffer)) };
    if len == 0 || len as usize >= buffer.len() {
        return None;
    }
    let text = String::from_utf16_lossy(&buffer[..len as usize]);
    let (_, last) = text.rsplit_once(['\\', '/'])?;
    Some(last.to_owned())
}

/// Expands NTFS short names (`LONGNA~1`) in every resolvable prefix of
/// `path`: each existing prefix is expanded with `GetLongPathNameW`, so an
/// alias comparison sees the same long-name spelling on both sides instead
/// of a raw short name that no case-insensitive comparison can match.
fn expand_short_names(path: &Path) -> std::path::PathBuf {
    use windows::Win32::Storage::FileSystem::GetLongPathNameW;
    use windows::core::{HSTRING, PCWSTR};
    let text = path.to_string_lossy();
    let mut expanded = text.to_string();
    for (idx, _) in text.match_indices('\\') {
        let prefix = &text[..idx];
        if prefix.is_empty() {
            continue;
        }
        let wide = HSTRING::from(prefix);
        let mut buffer = vec![0u16; 32_768];
        let len = unsafe { GetLongPathNameW(PCWSTR(wide.as_ptr()), Some(&mut buffer)) };
        if len > 0 && (len as usize) < buffer.len() {
            let long = String::from_utf16_lossy(&buffer[..len as usize]);
            if !long.eq_ignore_ascii_case(prefix) {
                expanded = format!("{long}{}", &text[idx..]);
            }
        }
    }
    std::path::PathBuf::from(expanded)
}

/// Resolves the final path of a file or directory through an attribute-only
/// handle: `GetFinalPathNameByHandleW` needs nothing but traverse access, so
/// it maps an NTFS short name through a traversable-but-non-listable parent
/// where the enumeration-based expansion fails. `None` when the path cannot
/// be opened at all.
fn final_path_of(path: &Path) -> Option<std::path::PathBuf> {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, GETFINALPATHNAMEBYHANDLE_FLAGS,
        GetFinalPathNameByHandleW, OPEN_EXISTING,
    };
    use windows::core::{HSTRING, PCWSTR};
    let wide = HSTRING::from(path.to_string_lossy().as_ref());
    let handle: HANDLE = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            FILE_READ_ATTRIBUTES.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
    }
    .ok()?;
    let mut buffer = vec![0u16; 32_768];
    let len = unsafe {
        GetFinalPathNameByHandleW(handle, &mut buffer, GETFINALPATHNAMEBYHANDLE_FLAGS(0))
    };
    unsafe {
        let _ = CloseHandle(handle);
    }
    if len == 0 || len as usize >= buffer.len() {
        return None;
    }
    let text = String::from_utf16_lossy(&buffer[..len as usize]);
    let text = text
        .strip_prefix(r"\\?\UNC\")
        .map(|rest| format!(r"\\{rest}"))
        .or_else(|| text.strip_prefix(r"\\?\").map(str::to_owned))
        .unwrap_or(text);
    Some(std::path::PathBuf::from(text))
}

/// A component with legal 8.3 spelling can be an NTFS short alias even
/// without a generated `~<digits>` stem: aliases can be assigned explicitly
/// (for example, `longfile.txt` for `longfilename.txt`). The whole stem,
/// including any tilde and digits, must fit in eight characters.
fn looks_like_short_name(component: &str) -> bool {
    let (stem, extension) = component
        .split_once('.')
        .map_or((component, None), |(stem, extension)| {
            (stem, Some(extension))
        });
    !stem.is_empty()
        && stem.chars().count() <= 8
        && stem.chars().all(is_legal_short_name_character)
        && extension.is_none_or(|extension| {
            !extension.is_empty()
                && extension.chars().count() <= 3
                && !extension.contains('.')
                && extension.chars().all(is_legal_short_name_character)
        })
}

fn is_legal_short_name_character(character: char) -> bool {
    if !character.is_ascii() {
        // Whether a non-ASCII character has an OEM spelling is volume-specific;
        // only characters that are unconditionally invalid are ruled out here.
        return !character.is_whitespace() && !character.is_control();
    }
    character.is_ascii_alphanumeric()
        || matches!(
            character,
            '$' | '%'
                | '\''
                | '-'
                | '_'
                | '@'
                | '~'
                | '`'
                | '!'
                | '('
                | ')'
                | '{'
                | '}'
                | '^'
                | '#'
                | '&'
        )
}

/// Canonicalizes the nearest accessible ancestry of `path` and returns it
/// with the unresolved components (in path order) kept **separate**: an NTFS
/// short name in an inaccessible tail still expands where a handle can be
/// opened (traverse access suffices), and an alias that cannot be resolved is
/// never silently treated as a literal name.
fn canonicalize_ancestry(path: &Path) -> (std::path::PathBuf, Vec<std::ffi::OsString>) {
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut current = path.to_path_buf();
    loop {
        if let Some(canonical) = final_path_of(&current).or_else(|| {
            std::fs::canonicalize(&current)
                .ok()
                .map(|path| path.to_path_buf())
        }) {
            let mut result = canonical;
            for segment in tail.iter().rev() {
                result.push(segment);
            }
            tail.reverse();
            return (result, tail);
        }
        match (current.parent(), current.file_name()) {
            (Some(parent), Some(name)) => {
                tail.push(name.to_os_string());
                current = parent.to_path_buf();
            }
            _ => {
                tail.reverse();
                return (path.to_path_buf(), tail);
            }
        }
    }
}

fn segments(path: &Path) -> Vec<String> {
    let text = path.to_string_lossy();
    // Extended (`\\?\C:\...`, `\\?\UNC\server\share`) and ordinary DOS/UNC
    // spellings name the same directory: the prefix is normalized before the
    // component comparison, so `C:\work\child` against `\\?\C:\work` compares
    // `C:`/`work`/`child` against `C:`/`work` — never `?` against `C:` — and
    // an overlapping parent can never slip through on a spelling difference.
    let normalized;
    let text: &str = if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        normalized = format!(r"\\{rest}");
        &normalized
    } else if let Some(rest) = text.strip_prefix(r"\\?\") {
        rest
    } else {
        text.as_ref()
    };
    text.split(['\\', '/'])
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect()
}

fn normalized(path: PathBuf) -> PathBuf {
    let text = path.to_string_lossy();
    let trimmed = text.trim_end_matches(['\\', '/']);
    PathBuf::from(trimmed)
}

fn raw_classify(path: &Path, code: u32) -> FsError {
    match code {
        2 | 3 => FsError::NotFound {
            path: path.to_path_buf(),
        },
        32 | 33 => FsError::SharingViolation,
        _ => FsError::Win32 {
            operation: "CreateFileW",
            code,
        },
    }
}

fn op(operation: &'static str) -> impl Fn(u32) -> FsError {
    move |code: u32| FsError::Win32 { operation, code }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlap_is_segment_wise_and_symmetric() {
        let a = Path::new("C:\\Data\\Root");
        let b = Path::new("c:\\data\\root\\inner");
        assert!(overlaps(a, b));
        assert!(overlaps(b, a));
        assert!(overlaps(a, a));
        assert!(!overlaps(Path::new("C:\\Data\\Root2"), a));
    }

    #[test]
    fn components_reject_dot_segments() {
        assert!(validate_components(Path::new("C:\\Data\\..\\Root")).is_err());
        assert!(validate_components(Path::new("C:\\Data\\Root")).is_ok());
    }

    #[test]
    fn segment_splitting_normalizes_separators() {
        assert_eq!(segments(Path::new("C:\\a/b")), vec!["C:", "a", "b"]);
    }

    /// A traversable short-name alias resolves through the attribute-only
    /// handle even where enumeration-based expansion cannot run: the readable
    /// long spelling is compared, never the raw alias.
    #[test]
    fn a_traversable_short_name_alias_resolves_to_its_long_spelling() {
        let base = std::env::temp_dir().join(format!("hfdrive-alias2-{}", std::process::id()));
        let long = base.join("Long Folder Name");
        std::fs::create_dir_all(long.join("Drive")).unwrap();
        let short_component = match short_name_of(&long) {
            Some(name) if looks_like_short_name(&name) => name,
            _ => {
                let _ = std::fs::remove_dir_all(&base);
                eprintln!("skipping native alias check: the volume provides no 8.3 alias");
                return;
            }
        };
        let alias = base.join(&short_component).join("Drive");
        let resolved =
            final_path_of(&alias).expect("the alias resolves through a traverse-only handle");
        let expected = long.join("Drive");
        assert!(
            crate::filesystem::names::windows_case_equivalent(
                &resolved.to_string_lossy(),
                &expected.to_string_lossy()
            ),
            "the alias {:?} must resolve to {:?}, got {:?}",
            alias,
            expected,
            resolved
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn unrelated_resolved_parents_rule_out_an_alias_match() {
        let candidate = Path::new(r"C:\B\Long Folder Name\Drive");
        let other = Path::new(r"C:\A\LONGNA~1\Drive");
        let unresolved = vec![
            std::ffi::OsString::from("LONGNA~1"),
            std::ffi::OsString::from("Drive"),
        ];
        assert!(!alias_tail_overlaps_with(
            candidate,
            other,
            &unresolved,
            |_| panic!("resolved ancestry must rule out overlap before alias lookup")
        ));
    }

    #[test]
    fn an_alias_match_still_checks_every_remaining_component() {
        let candidate = Path::new(r"C:\A\Long Folder Name\Other");
        let other = Path::new(r"C:\A\LONGNA~1\Long Child Name");
        let unresolved = vec![
            std::ffi::OsString::from("LONGNA~1"),
            std::ffi::OsString::from("Long Child Name"),
        ];
        assert!(!alias_tail_overlaps_with(
            candidate,
            other,
            &unresolved,
            |_| { Some("LONGNA~1".to_owned()) }
        ));
    }

    /// An unresolvable 8.3 tail never proves non-overlap: the candidate's own
    /// spelling is compared against it, and a candidate the filesystem cannot
    /// spell either is rejected — while a sibling with a different 8.3
    /// spelling is never blocked.
    #[test]
    fn an_unresolvable_short_name_tail_is_rejected_only_for_the_alias_it_may_name() {
        let candidate = Path::new(r"C:\A\Long Folder Name\Drive");
        let other = Path::new(r"C:\A\LONGNA~1\Drive");
        let unresolved = vec![
            std::ffi::OsString::from("LONGNA~1"),
            std::ffi::OsString::from("Drive"),
        ];
        assert!(alias_tail_overlaps_with(
            candidate,
            other,
            &unresolved,
            |_| { Some("LONGNA~1".to_owned()) }
        ));
        assert!(!alias_tail_overlaps_with(
            candidate,
            other,
            &unresolved,
            |_| { Some("OTHER~1".to_owned()) }
        ));
        assert!(alias_tail_overlaps_with(
            candidate,
            other,
            &unresolved,
            |_| None
        ));
    }

    #[test]
    fn an_unknown_alias_cannot_hide_a_later_literal_mismatch() {
        let candidate = Path::new(r"C:\A\Long Folder Name\Other");
        let other = Path::new(r"C:\A\LONGNA~1\Long Child Name");
        let unresolved = vec![
            std::ffi::OsString::from("LONGNA~1"),
            std::ffi::OsString::from("Long Child Name"),
        ];
        assert!(!alias_tail_overlaps_with(
            candidate,
            other,
            &unresolved,
            |_| None
        ));
    }

    #[test]
    fn short_names_with_extensions_participate_in_alias_comparison() {
        assert!(looks_like_short_name("LONGNA~1.OLD"));
        assert!(!looks_like_short_name("LONGNA~1.TOOLONG"));
        let candidate = Path::new(r"C:\A\Long Folder Name.old\Drive");
        let other = Path::new(r"C:\A\LONGNA~1.OLD\Drive");
        let unresolved = vec![
            std::ffi::OsString::from("LONGNA~1.OLD"),
            std::ffi::OsString::from("Drive"),
        ];
        assert!(alias_tail_overlaps_with(
            candidate,
            other,
            &unresolved,
            |path| {
                assert_eq!(path, Path::new(r"C:\A\Long Folder Name.old"));
                Some("longna~1.old".to_owned())
            }
        ));
    }

    #[test]
    fn an_explicitly_assigned_alias_without_a_tilde_is_compared() {
        assert!(looks_like_short_name("longfile.txt"));
        let candidate = Path::new(r"C:\A\longfilename.txt\Drive");
        let other = Path::new(r"C:\A\longfile.txt\Drive");
        let unresolved = vec![
            std::ffi::OsString::from("longfile.txt"),
            std::ffi::OsString::from("Drive"),
        ];
        assert!(alias_tail_overlaps_with(
            candidate,
            other,
            &unresolved,
            |path| {
                assert_eq!(path, Path::new(r"C:\A\longfilename.txt"));
                Some("LONGFILE.TXT".to_owned())
            }
        ));
        assert!(alias_tail_overlaps_with(
            candidate,
            other,
            &unresolved,
            |_| None
        ));
    }

    #[test]
    fn an_overlong_generated_stem_cannot_be_an_alias() {
        assert!(!looks_like_short_name("ABCDEFG~123"));
        assert!(looks_like_short_name("ABCDEF~1"));
        let candidate = Path::new(r"C:\A\Long Folder Name\Drive");
        let other = Path::new(r"C:\A\ABCDEFG~123\Drive");
        let unresolved = vec![
            std::ffi::OsString::from("ABCDEFG~123"),
            std::ffi::OsString::from("Drive"),
        ];
        assert!(!alias_tail_overlaps_with(
            candidate,
            other,
            &unresolved,
            |_| panic!("an impossible 8.3 spelling needs no alias lookup")
        ));
    }

    #[test]
    fn an_unresolved_name_with_a_space_cannot_be_an_alias() {
        assert!(!looks_like_short_name("A B"));
        let candidate = Path::new(r"C:\A\Sibling\Drive");
        let other = Path::new(r"C:\A\A B\Drive");
        let unresolved = vec![
            std::ffi::OsString::from("A B"),
            std::ffi::OsString::from("Drive"),
        ];
        assert!(!alias_tail_overlaps_with(
            candidate,
            other,
            &unresolved,
            |_| panic!("a space is illegal in 8.3 and needs no alias lookup")
        ));
    }

    /// An unresolved name too long for 8.3 cannot be an alias, so an
    /// inaccessible leaf with that spelling cannot block its siblings.
    #[test]
    fn a_plain_unresolved_leaf_does_not_block_its_siblings() {
        let candidate = Path::new(r"C:\A\Sibling\Drive");
        let other = Path::new(r"C:\A\Missing Folder\Drive");
        let unresolved = vec![
            std::ffi::OsString::from("Missing Folder"),
            std::ffi::OsString::from("Drive"),
        ];
        assert!(!alias_tail_overlaps_with(
            candidate,
            other,
            &unresolved,
            |_| panic!("a plain unresolved name needs no alias lookup")
        ));
    }

    /// A real 8.3 alias expands back to the long spelling before the overlap
    /// comparison, so a short-name configured root cannot slip past a
    /// candidate written under the long name.
    #[test]
    fn a_short_name_alias_expands_before_the_overlap_comparison() {
        let base = std::env::temp_dir().join(format!("hfdrive-alias-{}", std::process::id()));
        let long = base.join("Long Folder Name");
        std::fs::create_dir_all(long.join("Drive")).unwrap();
        let short_component = match short_name_of(&long) {
            Some(name) if looks_like_short_name(&name) => name,
            _ => {
                let _ = std::fs::remove_dir_all(&base);
                eprintln!("skipping native alias check: the volume provides no 8.3 alias");
                return;
            }
        };
        let short = base.join(short_component);
        let expanded = expand_short_names(&short.join("Drive"));
        let expected = long.join("Drive");
        assert!(
            crate::filesystem::names::windows_case_equivalent(
                &expanded.to_string_lossy(),
                &expected.to_string_lossy()
            ),
            "the short alias {:?} must expand to {:?}, got {:?}",
            short.join("Drive"),
            expected,
            expanded
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn only_the_exact_registered_cloud_root_is_admitted() {
        let path = Path::new("C:\\Data\\Drive");
        let id = raw::IdInfo {
            volume_serial_number: 7,
            file_id: [1; 16],
        };
        let owned = registration_matches(path, &id, Path::new("c:\\data\\DRIVE\\"), &id);
        assert!(owned);
        for tag in [super::super::volume::IO_REPARSE_TAG_CLOUD, 0x9000_101A] {
            check_root_reparse(
                path,
                raw::ATTR_DIRECTORY | raw::ATTR_REPARSE_POINT,
                tag,
                owned,
            )
            .expect("the exact owned cloud root reconnects");
        }
    }

    #[test]
    fn ownership_matches_across_extended_and_dos_spellings_of_the_same_root() {
        let id = raw::IdInfo {
            volume_serial_number: 7,
            file_id: [1; 16],
        };
        // The validated candidate carries the extended `\\?\` spelling while
        // Windows records the ordinary DOS path of the same root.
        let owned = registration_matches(
            Path::new(r"\\?\C:\Data\Drive"),
            &id,
            Path::new(r"c:\data\drive"),
            &id,
        );
        assert!(owned);
    }

    #[test]
    fn a_claimed_id_cannot_adopt_a_foreign_or_replaced_cloud_root() {
        let path = Path::new("C:\\Data\\Drive");
        let id = raw::IdInfo {
            volume_serial_number: 7,
            file_id: [1; 16],
        };
        let other_volume = raw::IdInfo {
            volume_serial_number: 8,
            file_id: [1; 16],
        };
        let replacement = raw::IdInfo {
            volume_serial_number: 7,
            file_id: [2; 16],
        };
        for (registered_path, registered_identity) in [
            (Path::new("C:\\Data\\Other"), &id),
            (path, &other_volume),
            (path, &replacement),
        ] {
            let owned = registration_matches(path, &id, registered_path, registered_identity);
            assert!(!owned);
            assert!(matches!(
                check_root_reparse(
                    path,
                    raw::ATTR_DIRECTORY | raw::ATTR_REPARSE_POINT,
                    0x9000_101A,
                    owned
                ),
                Err(FsError::ReparsePoint { .. })
            ));
        }
    }

    #[test]
    fn ownership_never_permits_junctions_symlinks_or_unknown_reparse_tags() {
        for tag in [0xA000_0003, 0xA000_000C, 0] {
            assert!(matches!(
                check_root_reparse(
                    Path::new("C:\\Data\\Drive"),
                    raw::ATTR_DIRECTORY | raw::ATTR_REPARSE_POINT,
                    tag,
                    true
                ),
                Err(FsError::ReparsePoint { .. })
            ));
        }
    }

    #[test]
    fn a_reparse_ancestor_is_rejected_even_for_a_cloud_root_candidate() {
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("target");
        let junction = temp.path().join("junction");
        std::fs::create_dir(&target).unwrap();
        let result = std::process::Command::new("cmd.exe")
            .args(["/D", "/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&target)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "failed to create isolated junction"
        );
        assert!(matches!(
            check_reparse_ancestors(&junction.join("candidate")),
            Err(FsError::ReparsePoint { path }) if path == junction
        ));
    }
}
