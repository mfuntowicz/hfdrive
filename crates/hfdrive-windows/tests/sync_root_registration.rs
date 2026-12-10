//! Deterministic tests for the Windows name rules and stable registration
//! identities. Pure data; no OS mutation.

use hfdrive_core::ids::ConnectionId;
use hfdrive_windows::cfapi::{
    CfError, HFDRIVE_PROVIDER_GUID, HardlinkPolicy, HydrationModifiers, HydrationPolicy,
    PopulationPolicy, SYNC_POLICY, SYNC_ROOT_ID_MAX_LEN, sync_root_id,
};
use hfdrive_windows::filesystem::names::{
    NameCheckError, decode_component, validate_component, windows_case_equivalent,
    windows_exact_equal,
};

#[test]
fn portable_component_rules_are_enforced() {
    assert_eq!(validate_component("report.txt"), Ok(()));
    assert_eq!(validate_component("résumé"), Ok(()));
    assert_eq!(validate_component("報告"), Ok(()));
    assert!(validate_component("").is_err());
    assert!(validate_component("a.").is_err());
    assert!(validate_component("a ").is_err());
    assert!(validate_component("a/b").is_err());
    assert!(validate_component("a\\b").is_err());
    assert!(validate_component("a:b").is_err());
    assert!(validate_component("CON").is_err());
    assert!(validate_component("nul.txt").is_err());
    assert!(
        validate_component("Lpt\u{b9}.txt").is_err(),
        "superscript digits"
    );
}

#[test]
fn wide_decoding_is_strict() {
    assert_eq!(decode_component(&[b'o' as u16, b'k' as u16]).unwrap(), "ok");
    assert_eq!(
        decode_component(&[b'a' as u16, 0]),
        Err(NameCheckError::ControlCharacter),
        "embedded NUL is rejected"
    );
    assert!(decode_component(&[0xD83D]).is_err(), "unpaired surrogate");
}

#[test]
fn windows_case_comparison_matches_ordinal_semantics() {
    assert!(windows_case_equivalent("Report.txt", "REPORT.TXT"));
    assert!(!windows_case_equivalent("Report.txt", "Report.txu"));
    assert!(windows_exact_equal("Report.txt", "Report.txt"));
    assert!(!windows_exact_equal("Report.txt", "report.txt"));
}

#[test]
fn provider_guid_is_frozen_for_the_product() {
    assert_eq!(
        HFDRIVE_PROVIDER_GUID.to_string(),
        "f727443d-0db5-4746-a08f-16afb2d2f289"
    );
}

#[test]
fn sync_root_ids_are_stable_and_bounded() {
    let connection = ConnectionId::new();
    let id = sync_root_id("S-1-5-21-1-2-3-1001", connection).expect("id");
    assert_eq!(id, format!("HFDrive!S-1-5-21-1-2-3-1001!{connection}"));
    assert!(id.len() <= SYNC_ROOT_ID_MAX_LEN);

    let long_sid = format!("S-1-5-21-{}", "1".repeat(200));
    assert!(matches!(
        sync_root_id(&long_sid, connection),
        Err(CfError::SyncRootIdTooLong { .. })
    ));
    assert!(sync_root_id("", connection).is_err());
    assert!(sync_root_id("bad!sid", connection).is_err());
}

#[test]
fn registration_policy_is_frozen_to_the_supported_combination() {
    assert_eq!(SYNC_POLICY.hydration, HydrationPolicy::Partial);
    assert_eq!(SYNC_POLICY.hydration_modifiers, HydrationModifiers::None);
    assert_eq!(SYNC_POLICY.population, PopulationPolicy::Full);
    assert_eq!(SYNC_POLICY.hardlinks, HardlinkPolicy::None);
}

#[test]
fn candidate_registration_does_not_require_enumerating_deleted_roots() {
    use hfdrive_windows::cfapi::{RegistrationInfo, register_sync_root, unregister_sync_root};
    use hfdrive_windows::filesystem::{FsError, RootContext, validate_sync_root};

    let mut directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("candidate");
    let other = directory.path().join("other");
    std::fs::create_dir(&root).unwrap();
    std::fs::create_dir(&other).unwrap();
    let mut context = RootContext {
        state_dir: directory.path().join("state"),
        configured_roots: Vec::new(),
        existing_sync_root_id: None,
    };
    let validated = validate_sync_root(&root, &context).unwrap();
    let other_root = validate_sync_root(&other, &context).unwrap();
    let connection = ConnectionId::new();
    let pipe = hfdrive_windows::ipc::current_pipe_name().unwrap();
    let sid = pipe
        .strip_prefix(r"\\.\pipe\LOCAL\HFDrive.")
        .and_then(|name| name.strip_suffix(".v1"))
        .unwrap();
    let info = RegistrationInfo {
        connection,
        display_name: "HF Drive registration test".to_owned(),
        // The upgrade-stable system reference every registration uses.
        icon_resource: hfdrive_windows::cfapi::registration::ICON_RESOURCE.to_owned(),
        version: "0.1.0".to_owned(),
    };
    // The fixture may hold a live sync root from here on: automatic deletion
    // is disabled before the first registration effect so any panic leaves
    // the tree behind instead of deleting a live root's directory. The
    // guarded teardown re-enables deletion only once native retirement is
    // proven at the known connection path (or retains the tree).
    directory.disable_cleanup(true);
    let first = register_sync_root(&validated, sid, &info);
    if first.is_err() {
        // Even a pre-mutation preparation failure must not leave the tree
        // behind without attempting retirement: the fenced teardown runs
        // first and, when it is proven, the tree is deleted; otherwise both
        // the registration and the retirement errors are reported with the
        // retained path.
        let retirement = unregister_sync_root(sid, connection, &validated.final_path);
        if matches!(retirement, Ok(true)) {
            // The retirement is proven — the tree may go.
            directory.disable_cleanup(false);
            directory.close().unwrap();
        } else {
            let retained = directory.keep();
            panic!(
                "the disposable registration failed ({first:?}); retirement {retirement:?}; the tree is retained at {}",
                retained.display()
            );
        }
        panic!(
            "the disposable registration failed ({first:?}); the retirement proved and the tree is gone"
        );
    }
    let registered = hfdrive_windows::cfapi::sync_root_registered_at_path(&validated.final_path);
    let presence = hfdrive_windows::cfapi::registration::sync_root_registered(sid, connection);
    context.existing_sync_root_id = Some(sync_root_id(sid, connection).unwrap());
    let reconnect = validate_sync_root(&root, &context);
    let wrong_root = validate_sync_root(&other, &context);
    context.existing_sync_root_id = Some(sync_root_id(sid, ConnectionId::new()).unwrap());
    let wrong_id = validate_sync_root(&root, &context);
    // Black-box: the unforced registration must leave the restored state in
    // place. The outcome is deliberately not predicted from an earlier probe
    // — the decision takes its own evidence inside its fence — so the
    // assertions below are the state after the call.
    let adopted = register_sync_root(&validated, sid, &info);
    let presence_after_adopt =
        hfdrive_windows::cfapi::registration::sync_root_registered(sid, connection);
    let native_after_adopt =
        hfdrive_windows::cfapi::sync_root_registered_at_path(&validated.final_path);
    let rebind = register_sync_root(&other_root, sid, &info);
    let unregistered = unregister_sync_root(sid, connection, &validated.final_path);
    let presence_after_teardown =
        hfdrive_windows::cfapi::registration::sync_root_registered(sid, connection);
    // Teardown is idempotent: unregistering an absent registration succeeds.
    let unregister_again = unregister_sync_root(sid, connection, &validated.final_path);
    // A teardown that failed before native retirement must retain the tree —
    // deleting a still-registered root's tree is exactly the crash surface
    // the synchronous teardown exists to prevent. The settlement proof is
    // the fenced retirement proof each unregistration returns itself — a
    // later unfenced query could observe a replacement registered in between
    // — so only two positive proofs settle the teardown. The ID-scoped
    // presence proof reports absence while a native root is live (a missing
    // record hides it), so it is an assertion, never the settlement proof.
    let settled = matches!(unregistered, Ok(true))
        && matches!(unregister_again, Ok(true))
        && presence_after_teardown
            .as_ref()
            .is_ok_and(|present| !*present);
    if !settled {
        let retained = directory.keep();
        panic!(
            "failed to retire the registration test root \
             ({unregistered:?}, {unregister_again:?}, {presence_after_teardown:?}): {}",
            retained.display()
        );
    }
    // Teardown is settled: the tree holds no live root and may go.
    directory.disable_cleanup(false);
    assert_eq!(
        reconnect.unwrap().identity.file_id,
        validated.identity.file_id
    );
    assert!(matches!(wrong_root, Err(FsError::OverlapsSyncRoot { .. })));
    assert!(matches!(wrong_id, Err(FsError::OverlapsSyncRoot { .. })));
    assert!(adopted.is_ok(), "the unforced registration succeeds");
    assert!(
        presence_after_adopt.unwrap(),
        "the restored registration is present after the unforced call"
    );
    assert!(
        native_after_adopt.unwrap(),
        "the native root is still at the known connection path"
    );
    assert!(matches!(rebind, Err(CfError::Precondition(_))));
    assert!(
        registered.unwrap(),
        "the canonical extended path must detect the registered root"
    );
    assert!(
        presence.unwrap(),
        "presence is proved for the valid registration by its stable ID"
    );
    assert!(
        !presence_after_teardown.unwrap(),
        "teardown removes the registration presence proof"
    );

    let missing = directory.path().join("missing");
    assert!(!hfdrive_windows::cfapi::sync_root_registered_at_path(&missing).unwrap());
}
