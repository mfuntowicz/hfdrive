mod account;
mod args;
mod client;
mod import;

use args::{Cli, Command, ProviderCommand};
use base64::Engine;
use clap::Parser;
use hfdrive_core::ids::ConnectionId;
use hfdrive_protocol::{
    ClientRole, ConnectRequest, ExitProviderRequest, ExportDiagnosticsRequest, GetStatusRequest,
    HelloRequest, ListBucketsRequest, ListConflictsRequest, ListHistoryRequest, ListOwnersRequest,
    LoginFlow, PauseRequest, PrepareUnlinkRequest, ProbeStorageRequest,
    PublicationProtectionContext, RepairStorageRequest, Request, ResponseResult, RestoreRequest,
    ResumeRequest, SetPublicationCredentialsRequest, SignOutRequest, StartLoginRequest,
    UnlinkRequest,
};
use hfdrive_windows::cfapi::registration::{
    registered_hfdrive_root_at_path, sync_root_info_for_id, unregister_sync_root_if,
};
use hfdrive_windows::ipc::{IpcClient, IpcPolicy};
use std::{io::Write, path::Path, process::ExitCode, time::Duration};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
enum CliError {
    #[error(transparent)]
    Ipc(#[from] hfdrive_windows::IpcError),
    #[error(transparent)]
    Client(#[from] client::ClientError),
    #[error(transparent)]
    Output(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("provider request timed out; accepted durable work may still be pending")]
    Timeout,
    #[error("provider returned an incompatible response")]
    Response,
    #[error(
        "online-only content cannot open while the provider is stopped; repeat with --confirm to exit"
    )]
    ExitConfirmation,
    #[error("this build does not advertise that command; no work was submitted")]
    Unavailable,
    #[error(
        "another login attempt replaced this one; inspect the provider's current account state"
    )]
    LoginSuperseded,
    #[error("login ended: {0:?}")]
    LoginEnded(hfdrive_protocol::LoginPhase),
    #[error(
        "storage credentials were verified and saved, but the provider has not reconnected the drive"
    )]
    RepairIncomplete,
    #[error(
        "repair requires either --credentials-from or a replacement pair entered through secure prompts or redirected stdin"
    )]
    RepairCredentials,
    #[error("current-user credential protection failed: {0}")]
    Credential(#[from] hfdrive_windows::CredentialError),
    #[error(
        "--accept-online-only-data-loss requires --accept-preview <id> to confirm the exact reviewed preview"
    )]
    UnlinkConsentWithoutAccept,
    #[error(
        "--accept-online-only-data-loss is only valid with --remove-unavailable; a safe remove never discards unavailable bytes"
    )]
    UnlinkConsentWithoutLossyMode,
    #[error(transparent)]
    Import(#[from] import::ImportRequestError),
    #[error("the folder belongs to active connection {0}; use Remove connection first")]
    CleanupActive(String),
    #[error("no HF Drive sync-root registration was found at {0}")]
    CleanupNotFound(String),
    #[error("sync-root registration is malformed: {0}")]
    CleanupMalformed(String),
    #[error("sync-root registration could not be removed: {0}")]
    CleanupFailed(String),
}

fn policy() -> Result<IpcPolicy, CliError> {
    let policy = IpcPolicy::for_current_process()?;
    #[cfg(debug_assertions)]
    {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        Ok(policy.with_dev_allow_path(
            root.join("target/x86_64-pc-windows-msvc/debug/hfdrive-provider.exe"),
        ))
    }
    #[cfg(not(debug_assertions))]
    Ok(policy)
}

fn normalized_path_text(path: &Path) -> String {
    path.to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .to_ascii_lowercase()
}

async fn cleanup_root<S>(
    stream: &mut S,
    path: &Path,
    cancel: &CancellationToken,
) -> Result<(), CliError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let status = client::call(stream, Request::GetStatus(GetStatusRequest {}), cancel).await?;
    let ResponseResult::GetStatus(status) = status else {
        return Err(CliError::Response);
    };
    if let Some(active) = status.connections.iter().find(|connection| {
        normalized_path_text(path) == normalized_path_text(Path::new(&connection.root_path))
    }) {
        return Err(CliError::CleanupActive(active.connection_id.to_string()));
    }

    let (id, recorded) = registered_hfdrive_root_at_path(path)
        .map_err(|error| CliError::CleanupFailed(error.to_string()))?
        .ok_or_else(|| CliError::CleanupNotFound(path.display().to_string()))?;
    let mut parts = id.splitn(3, '!');
    if parts.next() != Some("HFDrive") {
        return Err(CliError::CleanupMalformed(id));
    }
    let sid = parts
        .next()
        .ok_or_else(|| CliError::CleanupMalformed(id.clone()))?;
    let connection_text = parts
        .next()
        .ok_or_else(|| CliError::CleanupMalformed(id.clone()))?;
    let connection_uuid = Uuid::parse_str(connection_text)
        .map_err(|error| CliError::CleanupMalformed(format!("{id}: {error}")))?;
    let connection = ConnectionId::from_uuid(connection_uuid)
        .map_err(|error| CliError::CleanupMalformed(format!("{id}: {error:?}")))?;

    let retired = unregister_sync_root_if(sid, connection, &recorded, |_| true)
        .map_err(|error| CliError::CleanupFailed(error.to_string()))?;
    if retired != Some(true) {
        return Err(CliError::CleanupFailed(
            "Windows still reports a live sync root at this folder".to_owned(),
        ));
    }
    if sync_root_info_for_id(&id)
        .map_err(|error| CliError::CleanupFailed(error.to_string()))?
        .is_some()
    {
        return Err(CliError::CleanupFailed(
            "Windows still reports the registration record".to_owned(),
        ));
    }
    println!(
        "Removed sync-root registration {id} at {}",
        recorded.display()
    );
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    hfdrive_windows::expose_placeholders();
    let arguments = Cli::parse();
    match run(arguments).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("hfdrive: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run(arguments: Cli) -> Result<(), CliError> {
    if matches!(
        &arguments.command,
        Command::Provider {
            command: ProviderCommand::Exit { confirm: false }
        }
    ) {
        return Err(CliError::ExitConfirmation);
    }
    if let Command::Unlink {
        accept_preview,
        remove_unavailable,
        accept_online_only_data_loss,
        ..
    } = &arguments.command
    {
        // Invalid flag combinations are rejected before any request is sent.
        if *accept_online_only_data_loss && accept_preview.is_none() {
            return Err(CliError::UnlinkConsentWithoutAccept);
        }
        if *accept_online_only_data_loss && !*remove_unavailable {
            return Err(CliError::UnlinkConsentWithoutLossyMode);
        }
    }
    let import_request = match &arguments.command {
        Command::Import { request } => Some(import::load_request(*request)?),
        _ => None,
    };
    let repair_credentials = match &arguments.command {
        Command::RepairStorage {
            credentials_from: None,
            ..
        } => Some(account::read_repair_credentials()?),
        _ => None,
    };
    let mut repair_staging_operation = None;
    let cancellation = CancellationToken::new();
    let stop = cancellation.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            stop.cancel();
        }
    });
    let mut stream = IpcClient::connect(&policy()?).await?;
    let hello = Request::Hello(HelloRequest {
        protocol_major: 1,
        protocol_minor: 0,
        role: ClientRole::Cli,
        build_version: env!("CARGO_PKG_VERSION").to_owned(),
    });
    let hello = tokio::time::timeout(
        Duration::from_secs(10),
        client::call(&mut stream, hello, &cancellation),
    )
    .await
    .map_err(|_| CliError::Timeout)??;
    let ResponseResult::Hello(hello) = hello else {
        return Err(CliError::Response);
    };
    if hello.protocol_major != 1 || hello.protocol_minor != 0 {
        return Err(CliError::Response);
    }
    if let Command::CleanupRoot { path } = &arguments.command {
        cleanup_root(&mut stream, path, &cancellation).await?;
        return Ok(());
    }
    if let Command::RepairStorage {
        connection,
        credentials_from,
    } = &arguments.command
    {
        match (credentials_from, repair_credentials.as_ref()) {
            (Some(_), None) => {}
            (None, Some(pair)) => {
                repair_staging_operation = Some(
                    stage_cli_repair_credentials(
                        &mut stream,
                        *connection,
                        pair.key_id.trim(),
                        &pair.secret_key,
                        &cancellation,
                    )
                    .await?,
                );
            }
            _ => return Err(CliError::RepairCredentials),
        }
    }
    let request = match &arguments.command {
        Command::Status { .. } => Request::GetStatus(GetStatusRequest {}),
        Command::Import { .. } => {
            Request::Import(import_request.clone().ok_or(CliError::Response)?)
        }
        Command::Pause(connection) => Request::Pause(PauseRequest {
            operation_id: Uuid::new_v4(),
            connection_id: Some(connection.connection),
        }),
        Command::Resume(connection) => Request::Resume(ResumeRequest {
            operation_id: Uuid::new_v4(),
            connection_id: Some(connection.connection),
        }),
        Command::Login {
            device,
            purpose,
            organization_id,
        } => Request::StartLogin(StartLoginRequest {
            operation_id: Uuid::new_v4(),
            flow: if *device {
                LoginFlow::Device
            } else {
                LoginFlow::Pkce
            },
            purpose: match purpose {
                args::LoginPurpose::Signin => hfdrive_protocol::LoginPurpose::Signin,
                args::LoginPurpose::ReadStorage => hfdrive_protocol::LoginPurpose::ReadStorage,
                args::LoginPurpose::WriteStorage => hfdrive_protocol::LoginPurpose::WriteStorage,
                args::LoginPurpose::CreateStorage => hfdrive_protocol::LoginPurpose::CreateStorage,
            },
            organization_id: organization_id.clone(),
        }),
        Command::Logout => Request::SignOut(SignOutRequest {
            operation_id: Uuid::new_v4(),
        }),
        Command::Owners => Request::ListOwners(ListOwnersRequest {
            cursor: None,
            limit: 200,
        }),
        Command::Buckets { owner } => Request::ListBuckets(ListBucketsRequest {
            owner_namespace: owner.clone(),
            cursor: None,
            limit: 200,
        }),
        Command::Connect {
            accept_preview: Some(preview_id),
            accept_public_history,
            ..
        } => Request::Connect(ConnectRequest {
            operation_id: Uuid::new_v4(),
            preview_id: *preview_id,
            accept_public_history: *accept_public_history,
            // `--accept-preview` is the CLI's explicit acceptance of that
            // exact reviewed plan, including any collisions it contains.
            accept_review: true,
        }),
        Command::Probe { connection, run_id } => Request::ProbeStorage(ProbeStorageRequest {
            operation_id: Uuid::new_v4(),
            connection_id: *connection,
            run_id: *run_id,
        }),
        Command::RepairStorage {
            connection,
            credentials_from,
        } => Request::RepairStorage(RepairStorageRequest {
            operation_id: Uuid::new_v4(),
            connection_id: *connection,
            credentials_from_connection_id: if repair_credentials.is_some() {
                *connection
            } else {
                (*credentials_from).ok_or(CliError::RepairCredentials)?
            },
            staging_operation_id: repair_staging_operation,
        }),
        Command::History { item, cursor } => Request::ListHistory(ListHistoryRequest {
            connection_id: item.connection,
            item_id: Some(item.item),
            cursor: cursor.clone(),
            limit: 200,
        }),
        Command::Conflicts { connection, cursor } => Request::ListConflicts(ListConflictsRequest {
            connection_id: connection.connection,
            cursor: cursor.clone(),
            limit: 200,
        }),
        Command::Restore { item, version } => Request::Restore(RestoreRequest {
            operation_id: Uuid::new_v4(),
            connection_id: item.connection,
            item_id: item.item,
            version_id: *version,
        }),
        Command::Unlink {
            connection,
            accept_preview,
            export_to,
            remove_unavailable,
            accept_online_only_data_loss,
        } => {
            if export_to.is_some() {
                return Err(CliError::Unavailable);
            }
            let mode = if *remove_unavailable {
                hfdrive_protocol::UnlinkMode::RemoveUnavailable
            } else {
                hfdrive_protocol::UnlinkMode::SafeRemove
            };
            match accept_preview {
                Some(preview_id) => Request::Unlink(UnlinkRequest {
                    // Fresh durable operation id: distinct from the reviewed
                    // preview id, so retrying cannot replay another mutation.
                    operation_id: Uuid::new_v4(),
                    connection_id: connection.connection,
                    mode,
                    preview_id: *preview_id,
                    accept_online_only_data_loss: *accept_online_only_data_loss,
                }),
                None => Request::PrepareUnlink(PrepareUnlinkRequest {
                    operation_id: Uuid::new_v4(),
                    connection_id: connection.connection,
                    mode,
                }),
            }
        }
        Command::Diagnostics {
            command: args::DiagnosticsCommand::Export { output },
        } => Request::ExportDiagnostics(ExportDiagnosticsRequest {
            operation_id: Uuid::new_v4(),
            connection_id: None,
            destination_path: output.to_string_lossy().into_owned(),
        }),
        Command::Provider {
            command: ProviderCommand::Exit { confirm: true },
        } => Request::ExitProvider(ExitProviderRequest {
            operation_id: Uuid::new_v4(),
        }),
        Command::Provider {
            command: ProviderCommand::PrepareUpgrade { .. },
        } => Request::PrepareUpgrade(hfdrive_protocol::PrepareUpgradeRequest {
            operation_id: Uuid::new_v4(),
        }),
        _ => return Err(CliError::Unavailable),
    };
    let request_timeout = match &arguments.command {
        Command::Import { .. } => Duration::from_secs(600),
        Command::Connect { .. } | Command::Probe { .. } | Command::RepairStorage { .. } => {
            Duration::from_secs(180)
        }
        _ => Duration::from_secs(30),
    };
    if !hello
        .supported_features
        .iter()
        .any(|method| method == request.method())
    {
        return Err(CliError::Unavailable);
    }
    let response = tokio::time::timeout(
        request_timeout,
        client::call(&mut stream, request, &cancellation),
    )
    .await
    .map_err(|_| CliError::Timeout)??;
    match (&arguments.command, response) {
        (Command::Status { json }, ResponseResult::GetStatus(status)) => {
            let mut output = std::io::stdout().lock();
            if *json {
                serde_json::to_writer_pretty(&mut output, &status)?;
                writeln!(output)?;
            } else {
                writeln!(output, "Provider {} connected.", hello.provider_version)?;
                match status.account.state {
                    hfdrive_protocol::AuthenticationState::SignedIn => {
                        let profile = status.account.profile.as_ref().ok_or(CliError::Response)?;
                        writeln!(
                            output,
                            "Signed in as {} (account {}).",
                            profile.namespace, profile.account_key
                        )?;
                    }
                    hfdrive_protocol::AuthenticationState::SignedOut => {
                        writeln!(output, "Not signed in.")?
                    }
                    hfdrive_protocol::AuthenticationState::SigningIn => {
                        writeln!(output, "Waiting for authorization.")?
                    }
                    hfdrive_protocol::AuthenticationState::NeedsSignIn => {
                        writeln!(output, "Sign-in required; local work is retained.")?
                    }
                }
                if status.connections.is_empty() {
                    writeln!(output, "No configured connections.")?;
                }
                for connection in status.connections {
                    writeln!(
                        output,
                        "{}  {}  {} / {}  {}",
                        connection.connection_id,
                        state_text(&connection),
                        connection
                            .owner
                            .namespace
                            .as_deref()
                            .unwrap_or("namespace not reported"),
                        connection.bucket.name,
                        connection.root_path
                    )?;
                }
            }
        }
        (Command::Import { request }, ResponseResult::Import(result)) => {
            let mut output = std::io::stdout().lock();
            writeln!(
                output,
                "Imported {} file(s), {} bytes, into {}.",
                result.file_count, result.total_bytes, result.prefix
            )?;
            if result.empty_directory_count > 0 {
                writeln!(
                    output,
                    "{} empty director{} not imported: native buckets contain files, not standalone directory objects.",
                    result.empty_directory_count,
                    if result.empty_directory_count == 1 {
                        "y was"
                    } else {
                        "ies were"
                    }
                )?;
            }
            let mut page = result;
            let mut previous_cursor = None;
            loop {
                for file in page.files {
                    writeln!(
                        output,
                        "{}\t{}\t{}\t{}",
                        file.key, file.size, file.sha256, file.xet_file_id
                    )?;
                }
                let Some(cursor) = page.next_cursor else {
                    break;
                };
                if previous_cursor.as_ref() == Some(&cursor) {
                    return Err(CliError::Response);
                }
                previous_cursor = Some(cursor.clone());
                let continuation = import_request.clone().ok_or(CliError::Response)?;
                let next = tokio::time::timeout(
                    request_timeout,
                    client::call(
                        &mut stream,
                        Request::Import(hfdrive_protocol::ImportRequest {
                            files_cursor: Some(cursor),
                            ..continuation
                        }),
                        &cancellation,
                    ),
                )
                .await
                .map_err(|_| CliError::Timeout)??;
                let ResponseResult::Import(next) = next else {
                    return Err(CliError::Response);
                };
                page = next;
            }
            import::remove_completed_request(*request)?;
        }
        (Command::Pause(_), ResponseResult::Pause(result)) => {
            writeln!(
                std::io::stdout().lock(),
                "Paused connections: {:?}",
                result.paused_connection_ids
            )?;
        }
        (Command::Resume(_), ResponseResult::Resume(result)) => {
            writeln!(
                std::io::stdout().lock(),
                "Resumed connections: {:?}",
                result.resumed_connection_ids
            )?;
        }
        (Command::Login { .. }, ResponseResult::StartLogin(login)) => {
            account::wait_for_login(&mut stream, login, &cancellation).await?;
        }
        (Command::Logout, ResponseResult::SignOut(result)) if result.signed_out => {
            writeln!(
                std::io::stdout().lock(),
                "Signed out. Local work and registered folders are retained."
            )?;
        }
        (Command::Owners, ResponseResult::ListOwners(mut page)) => {
            let mut previous_cursor = None;
            loop {
                {
                    let mut output = std::io::stdout().lock();
                    for owner in page.items {
                        writeln!(
                            output,
                            "{:?}\t{}\t{}\trole={:?}\trestrictions={:?}",
                            owner.owner_kind,
                            owner.owner_id,
                            owner
                                .namespace
                                .as_deref()
                                .unwrap_or("namespace not reported"),
                            owner.role,
                            owner.restrictions
                        )?;
                    }
                }
                let Some(cursor) = page.next_cursor else {
                    break;
                };
                if previous_cursor.as_ref() == Some(&cursor) {
                    return Err(CliError::Response);
                }
                previous_cursor = Some(cursor.clone());
                let result = tokio::time::timeout(
                    request_timeout,
                    client::call(
                        &mut stream,
                        Request::ListOwners(ListOwnersRequest {
                            cursor: Some(cursor),
                            limit: 200,
                        }),
                        &cancellation,
                    ),
                )
                .await
                .map_err(|_| CliError::Timeout)??;
                let ResponseResult::ListOwners(next) = result else {
                    return Err(CliError::Response);
                };
                page = next;
            }
        }
        (Command::Buckets { owner }, ResponseResult::ListBuckets(mut page)) => {
            let mut previous_cursor = None;
            loop {
                {
                    let mut output = std::io::stdout().lock();
                    for bucket in page.items {
                        writeln!(
                            output,
                            "{}\t{}/{}\t{:?}",
                            bucket.bucket_id, bucket.namespace, bucket.name, bucket.visibility
                        )?;
                    }
                }
                let Some(cursor) = page.next_cursor else {
                    break;
                };
                if previous_cursor.as_ref() == Some(&cursor) {
                    return Err(CliError::Response);
                }
                previous_cursor = Some(cursor.clone());
                let result = tokio::time::timeout(
                    request_timeout,
                    client::call(
                        &mut stream,
                        Request::ListBuckets(ListBucketsRequest {
                            owner_namespace: owner.clone(),
                            cursor: Some(cursor),
                            limit: 200,
                        }),
                        &cancellation,
                    ),
                )
                .await
                .map_err(|_| CliError::Timeout)??;
                let ResponseResult::ListBuckets(next) = result else {
                    return Err(CliError::Response);
                };
                page = next;
            }
        }
        (Command::Connect { .. }, ResponseResult::Connect(result)) => {
            let mut output = std::io::stdout().lock();
            writeln!(
                output,
                "Connected {}. State: {:?}. Root: {}.",
                result.status.connection_id, result.status.state, result.status.root_path
            )?;
            if let Some(evidence) = result.capability_evidence {
                writeln!(
                    output,
                    "Capability check {}: {:?}.",
                    evidence.run_id, evidence.capability
                )?;
                if let Some(path) = evidence.report_path {
                    writeln!(output, "Report: {path}")?;
                }
                for check in evidence.checks {
                    writeln!(
                        output,
                        "{:?}\t{:?}\t{}\t{}\t{}",
                        check.kind,
                        check.outcome,
                        check.expected,
                        check.observed,
                        check.detail.unwrap_or_default()
                    )?;
                }
            }
        }
        (Command::Probe { .. }, ResponseResult::ProbeStorage(result)) => {
            let mut output = std::io::stdout().lock();
            writeln!(
                output,
                "Probe {} capability: {:?}",
                result.run_id, result.capability
            )?;
            if let Some(path) = result.report_path {
                writeln!(output, "Report: {path}")?;
            }
            for check in result.checks {
                writeln!(
                    output,
                    "{:?}\t{:?}\t{}\t{}\t{}",
                    check.kind,
                    check.outcome,
                    check.expected,
                    check.observed,
                    check.detail.unwrap_or_default()
                )?;
            }
        }
        (Command::RepairStorage { .. }, ResponseResult::RepairStorage(result)) => {
            let mut output = std::io::stdout().lock();
            if result.repaired {
                writeln!(
                    output,
                    "Storage access repaired for connection {}.",
                    result.connection_id
                )?;
            } else {
                writeln!(
                    output,
                    "Storage credentials were saved for connection {}, but the live binding is not active.",
                    result.connection_id
                )?;
            }
            writeln!(
                output,
                "Probe {}: state {:?}, capability {:?}.",
                result.run_id, result.status.state, result.status.capability
            )?;
            if let Some(path) = result.report_path {
                writeln!(output, "Report: {path}")?;
            }
            if !result.repaired {
                return Err(CliError::RepairIncomplete);
            }
        }
        (Command::History { .. }, ResponseResult::ListHistory(mut page)) => {
            let mut previous_cursor = None;
            loop {
                {
                    let mut output = std::io::stdout().lock();
                    for record in page.items {
                        writeln!(
                            output,
                            "commit {}\tparent={:?}\tgeneration={}\tdevice={}\t{}",
                            record.commit_id,
                            record.parent_commit_id,
                            record
                                .generation
                                .map(|id| id.to_string())
                                .unwrap_or_else(|| "unknown".to_owned()),
                            record.device_id,
                            record.created_at
                        )?;
                        for change in record.changes {
                            writeln!(
                                output,
                                "  {}\t{:?}\t{}\tparent={:?}",
                                change.item_id, change.kind, change.name, change.parent_id
                            )?;
                        }
                    }
                }
                let Some(cursor) = page.next_cursor else {
                    break;
                };
                if previous_cursor.as_ref() == Some(&cursor) {
                    return Err(CliError::Response);
                }
                previous_cursor = Some(cursor.clone());
                let item = match &arguments.command {
                    Command::History { item, .. } => item,
                    _ => return Err(CliError::Response),
                };
                let result = tokio::time::timeout(
                    request_timeout,
                    client::call(
                        &mut stream,
                        Request::ListHistory(ListHistoryRequest {
                            connection_id: item.connection,
                            item_id: Some(item.item),
                            cursor: Some(cursor),
                            limit: 200,
                        }),
                        &cancellation,
                    ),
                )
                .await
                .map_err(|_| CliError::Timeout)??;
                let ResponseResult::ListHistory(next) = result else {
                    return Err(CliError::Response);
                };
                page = next;
            }
        }
        (Command::Conflicts { .. }, ResponseResult::ListConflicts(mut page)) => {
            let mut previous_cursor = None;
            loop {
                {
                    let mut output = std::io::stdout().lock();
                    for conflict in page.items {
                        writeln!(
                            output,
                            "conflict {}\titem={}\t{:?}\t{:?}\t{}",
                            conflict.conflict_id,
                            conflict.item_id,
                            conflict.kind,
                            conflict.resolution_state,
                            conflict.detected_at
                        )?;
                        writeln!(
                            output,
                            "  operations={:?}\trevisions={:?}\tnames={:?}",
                            conflict.competing_operation_ids,
                            conflict.revisions,
                            conflict.original_names
                        )?;
                    }
                }
                let Some(cursor) = page.next_cursor else {
                    break;
                };
                if previous_cursor.as_ref() == Some(&cursor) {
                    return Err(CliError::Response);
                }
                previous_cursor = Some(cursor.clone());
                let connection = match &arguments.command {
                    Command::Conflicts { connection, .. } => connection.connection,
                    _ => return Err(CliError::Response),
                };
                let result = tokio::time::timeout(
                    request_timeout,
                    client::call(
                        &mut stream,
                        Request::ListConflicts(ListConflictsRequest {
                            connection_id: connection,
                            cursor: Some(cursor),
                            limit: 200,
                        }),
                        &cancellation,
                    ),
                )
                .await
                .map_err(|_| CliError::Timeout)??;
                let ResponseResult::ListConflicts(next) = result else {
                    return Err(CliError::Response);
                };
                page = next;
            }
        }
        (Command::Restore { .. }, ResponseResult::Restore(result)) => {
            writeln!(
                std::io::stdout().lock(),
                "Restore queued as operation {}. Connection state: {:?}.",
                result.operation_id,
                result.status.state
            )?;
        }
        (
            Command::Unlink {
                accept_preview: None,
                ..
            },
            ResponseResult::PrepareUnlink(result),
        ) => {
            let mut output = std::io::stdout().lock();
            writeln!(
                output,
                "Safe to unlink: {}. Online-only={} partial={} dirty={} conflicts={} export-bytes={}",
                result.safe_to_unlink,
                result.online_only_files,
                result.partial_files,
                result.dirty_files,
                result.conflict_files,
                result.required_export_bytes
            )?;
            for reason in result.blocking_reasons {
                writeln!(output, "Blocked: {reason}")?;
            }
            writeln!(output, "Affected files ({}):", result.affected_files.len())?;
            for file in &result.affected_files {
                writeln!(
                    output,
                    "{}\t{}\t{}",
                    file.path,
                    file.size,
                    if file.partial {
                        "partial"
                    } else {
                        "not-resident"
                    }
                )?;
            }
            writeln!(output, "preview_id: {}", result.preview_id)?;
            writeln!(
                output,
                "preview_fingerprint: {}",
                result.preview_fingerprint
            )?;
            if result.online_only_data_loss {
                writeln!(
                    output,
                    "WARNING: this removal would permanently discard the listed unavailable bytes on this device."
                )?;
                writeln!(
                    output,
                    "They cannot be recovered without re-syncing from remote content. Review the affected files above."
                )?;
                writeln!(
                    output,
                    "To proceed, accept the exact reviewed preview with --accept-preview {} --accept-online-only-data-loss.",
                    result.preview_id
                )?;
            } else {
                writeln!(
                    output,
                    "To proceed, accept the exact reviewed preview with --accept-preview {}.",
                    result.preview_id
                )?;
            }
            writeln!(
                output,
                "No connection has been removed; this is a preview only."
            )?;
        }
        (
            Command::Unlink {
                accept_preview: Some(_),
                ..
            },
            ResponseResult::Unlink(result),
        ) => {
            writeln!(
                std::io::stdout().lock(),
                "Connection {} unregistered={} retained-for-recovery={}.",
                result.connection_id,
                result.unregistered,
                result.retained_for_recovery
            )?;
            if result.retained_for_recovery {
                writeln!(
                    std::io::stdout().lock(),
                    "The binding and registration were retained for recovery; this is not a completed removal."
                )?;
            }
        }
        (Command::Diagnostics { .. }, ResponseResult::ExportDiagnostics(result)) => {
            writeln!(
                std::io::stdout().lock(),
                "Redacted diagnostics archive: {} (redacted={}).",
                result.archive_path,
                result.redacted
            )?;
        }
        (
            Command::Provider {
                command: ProviderCommand::Exit { .. },
            },
            ResponseResult::ExitProvider(result),
        ) if result.accepted => {
            writeln!(
                std::io::stdout().lock(),
                "Provider exit accepted. Registrations and durable work are retained."
            )?;
        }
        (
            Command::Provider {
                command: ProviderCommand::PrepareUpgrade { json },
            },
            ResponseResult::PrepareUpgrade(result),
        ) => {
            if !result.checkpointed {
                return Err(CliError::Response);
            }
            let mut output = std::io::stdout().lock();
            if *json {
                serde_json::to_writer(
                    &mut output,
                    &serde_json::json!({
                        "checkpointed": result.checkpointed, "pending_operations": result.pending_operations,
                    }),
                )?;
                writeln!(output)?;
            } else {
                writeln!(
                    output,
                    "Provider checkpointed and exited for upgrade; {} pending external operations retained.",
                    result.pending_operations
                )?;
            }
        }
        _ => return Err(CliError::Response),
    }
    Ok(())
}

/// Stages a newly entered pair directly on its existing connected drive.
/// The plaintext is DPAPI-protected before IPC and wiped locally immediately
/// after protection; the provider still has to verify this candidate through
/// the ordinary fresh repair probe before adopting it.
async fn stage_cli_repair_credentials<S>(
    stream: &mut S,
    connection: Uuid,
    key_id: &str,
    secret_key: &str,
    cancellation: &CancellationToken,
) -> Result<Uuid, CliError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let status = tokio::time::timeout(
        Duration::from_secs(30),
        client::call(
            stream,
            Request::GetStatus(GetStatusRequest {}),
            cancellation,
        ),
    )
    .await
    .map_err(|_| CliError::Timeout)??;
    let ResponseResult::GetStatus(status) = status else {
        return Err(CliError::Response);
    };
    let target = status
        .connections
        .iter()
        .find(|candidate| candidate.connection_id == connection)
        .ok_or(CliError::Response)?;
    if target.mode != hfdrive_protocol::ConnectionMode::Writable {
        return Err(CliError::RepairCredentials);
    }
    let profile = status.account.profile.as_ref().ok_or(CliError::Response)?;
    let context = PublicationProtectionContext {
        connection_id: connection,
        account_key: profile.account_key.clone(),
        issuer: profile.issuer.clone(),
        subject: profile.subject.clone(),
        owner_id: target.owner.owner_id.clone(),
        owner_kind: target.owner.owner_kind,
        bucket_id: target.bucket.bucket_id.clone(),
        workspace_id: target.workspace_id,
        prefix: ".hfdrive".to_owned(),
    };
    let operation_id = Uuid::new_v4();
    let entropy = context
        .entropy(operation_id)
        .map_err(|_| CliError::Response)?;
    let mut plaintext = serde_json::to_vec(&serde_json::json!({
        "context": &context,
        "key_id": key_id,
        "secret_key": secret_key,
    }))?;
    let protected =
        hfdrive_windows::credentials::CredentialStore::protect(&plaintext, Some(&entropy));
    plaintext.fill(0);
    let protected_credentials = base64::engine::general_purpose::STANDARD.encode(protected?);
    let stored = tokio::time::timeout(
        Duration::from_secs(180),
        client::call(
            stream,
            Request::SetPublicationCredentials(SetPublicationCredentialsRequest {
                operation_id,
                connection_id: connection,
                protected_credentials,
            }),
            cancellation,
        ),
    )
    .await
    .map_err(|_| CliError::Timeout)??;
    match stored {
        ResponseResult::SetPublicationCredentials(result) if result.stored => Ok(operation_id),
        ResponseResult::SetPublicationCredentials(_) => Err(CliError::RepairCredentials),
        _ => Err(CliError::Response),
    }
}

/// The canonical inventory-unstarted diagnostic message: the exact contract
/// text of the provider's typed `Busy` diagnostic for an unstarted ordinary
/// inventory. Consumers key the "pending discovery" display on it.
const INVENTORY_UNSTARTED: &str = "the ordinary inventory has not been observed yet: \
    remote changes are unknown until the first listing completes and local files are preserved";

/// The primary clause of a compound diagnostic message: secondary evidence
/// and manual-action text are appended after `; `.
fn primary_clause(message: &str) -> &str {
    message
        .split_once("; ")
        .map_or(message, |(primary, _)| primary)
}

fn state_text(connection: &hfdrive_protocol::ConnectionStatus) -> &'static str {
    use hfdrive_protocol::ConnectionState::*;
    // An unstarted inventory projects the legacy `PendingUpload` state so old
    // decoders stay valid; its typed `Busy` diagnostic carries the real
    // meaning. The display reads "Pending discovery" only when that
    // diagnostic is the message's primary clause and no genuine local work is
    // queued: secondary evidence or manual-action clauses keep the meaning
    // beside their own primary, and real pending/dirty work keeps the
    // ordinary queued-upload wording.
    let discovery_pending = connection.state == PendingUpload
        && connection.pending_files == 0
        && connection.dirty_files == 0
        && connection.last_error.as_ref().is_some_and(|error| {
            error.code == hfdrive_protocol::ProtocolErrorCode::Busy
                && primary_clause(&error.message) == INVENTORY_UNSTARTED
        });
    if discovery_pending {
        return "Pending discovery";
    }
    match connection.state {
        UpToDate => "Up to date",
        PendingUpload => "Pending upload",
        Uploading => "Uploading",
        PublishingChanges => "Publishing changes",
        Downloading => "Downloading",
        Offline => "Offline",
        NeedsSignIn => "Needs sign-in",
        StorageSetupRequired => "Storage setup required",
        PermissionDenied => "Permission denied",
        Conflict => "Conflict",
        DiskFull => "Disk full",
        WriteSyncPaused => "Write sync paused",
    }
}
