//! Durable setup reservation and supplemental-credential persistence.
//!
//! Setup never creates a bucket implicitly and never treats a name or an HTTP
//! 409 as ownership. Creation provenance is an exact committed operation
//! receipt; the reserved connection ID binds both the IPC ciphertext and the
//! provider's stable at-rest DPAPI record.
//! Preview captures have their own account-local durable journal because a
//! setup is not yet a registered connection. Capture intent precedes file
//! creation; retained bytes survive preview replacement, failure and restart,
//! and participate in the same staging admission as synchronization snapshots.

use std::collections::HashMap;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use base64::Engine;
use hfdrive_core::format::{self, ItemKind as FormatItemKind};
use hfdrive_core::ids::{ConnectionId, GenerationId, ItemId, OperationId, SetupId, SnapshotId};
use hfdrive_core::names;
use hfdrive_core::storage::{BucketBinding, BucketName, DriveBinding, ImmutableKey, Sha256Digest};
use hfdrive_hf::{BucketSummary, NativeBucketStore, NativeControl, NativeLease, OwnerLocator};
use hfdrive_protocol as wire;
use hfdrive_publication::{AccountIdentity, PublicationBinding, SupplementalCredentialRecord};
use hfdrive_state::{
    ConnectionMode as StoredMode, CredentialRef, OperationState, SetupDraft, SetupRecord,
    SetupStatus,
};
use hfdrive_windows::credentials::{CredentialStore, RecordName};
use hfdrive_windows::filesystem::volume::FileState;
use hfdrive_windows::filesystem::{
    self, FsError, MetadataEntry, ScanBudget, ScanReport, VisitFlow,
};
use sha2::{Digest, Sha256};

use crate::{
    Provider,
    operations::error,
    storage::{invalid, native_failure},
};

impl Provider {
    pub(crate) async fn begin_setup(
        &self,
        request: wire::BeginSetupRequest,
    ) -> Result<wire::BeginSetupResult, wire::ProtocolError> {
        let profile = self.current_account()?;
        let requested_account = request
            .account_key
            .parse::<hfdrive_core::ids::AccountKey>()
            .map_err(|_| invalid("Invalid account key"))?;
        if requested_account != profile.account_key {
            return Err(error(
                wire::ProtocolErrorCode::PermissionDenied,
                "The setup account is not the signed-in account",
            ));
        }
        let binding = self.typed_binding(&request.binding)?;
        let creation = request
            .bucket_creation_operation_id
            .map(|id| {
                OperationId::from_uuid(id).map_err(|_| {
                    invalid("A nonzero bucket-creation operation identifier is required")
                })
            })
            .transpose()?;
        if let Some(creation) = creation {
            self.validate_creation_receipt(creation, &binding, profile.account_key)
                .await?;
        }
        let control = self.native_control(profile.account_key);
        let lease = control.capture_lease().map_err(native_failure)?;
        verify_bucket_location(
            &control,
            &lease,
            &binding.bucket,
            &self.operations.cancellation,
        )
        .await?;
        let reservation = self
            .state
            .reserve_setup(SetupDraft {
                operation_id: OperationId::from_uuid(request.operation_id)
                    .map_err(|_| invalid("A nonzero setup operation identifier is required"))?,
                account_key: profile.account_key,
                binding: binding.clone(),
                // Enable-versus-connect is inferred from the fresh preview
                // classification (`PreviewConnectResult.enable`), never fixed by a
                // request flag; the durable authorization lives in the reviewed
                // preview document.
                initialize: false,
            })
            .await
            .map_err(crate::operations::state_error)?;
        let publication = PublicationBinding::new(
            &binding,
            &AccountIdentity {
                issuer: &profile.issuer,
                subject: &profile.subject,
            },
        )
        .map_err(|_| {
            error(
                wire::ProtocolErrorCode::Conflict,
                "The setup binding does not match the signed-in identity",
            )
        })?;
        Ok(wire::BeginSetupResult {
            setup_id: *reservation.setup_id.as_uuid(),
            connection_id: *reservation.connection_id.as_uuid(),
            binding: Self::public_binding(&binding),
            protection_context: publication
                .protection_context(*reservation.connection_id.as_uuid()),
        })
    }

    async fn validate_creation_receipt(
        &self,
        creation: OperationId,
        binding: &hfdrive_core::storage::DriveBinding,
        account: hfdrive_core::ids::AccountKey,
    ) -> Result<(), wire::ProtocolError> {
        let record = self
            .state
            .get_operation(creation)
            .await
            .map_err(crate::operations::state_error)?
            .ok_or_else(|| {
                error(
                    wire::ProtocolErrorCode::NotFound,
                    "The bucket-creation receipt does not exist",
                )
            })?;
        if record.state != OperationState::Committed
            || record.kind != "create_bucket"
            || record.account_key != Some(account)
        {
            return Err(error(
                wire::ProtocolErrorCode::Conflict,
                "Bucket-creation provenance is not a completed operation for this account",
            ));
        }
        let result: wire::CreateBucketResult =
            serde_json::from_value(record.result_json.ok_or_else(|| {
                error(
                    wire::ProtocolErrorCode::Conflict,
                    "Bucket-creation receipt has no result",
                )
            })?)
            .map_err(|_| {
                error(
                    wire::ProtocolErrorCode::Conflict,
                    "Bucket-creation receipt is invalid",
                )
            })?;
        let bucket = &binding.bucket;
        if !result.completed
            || result.bucket.bucket_id != bucket.bucket_id.as_str()
            || result.bucket.name != bucket.bucket_name.as_str()
            || result.bucket.namespace != bucket.owner_namespace.as_str()
        {
            return Err(error(
                wire::ProtocolErrorCode::Conflict,
                "Bucket-creation provenance does not match this setup binding",
            ));
        }
        Ok(())
    }

    pub(crate) async fn set_publication_credentials(
        &self,
        request: wire::SetPublicationCredentialsRequest,
    ) -> Result<wire::SetPublicationCredentialsResult, wire::ProtocolError> {
        let profile = self.current_account()?;
        let connection = ConnectionId::from_uuid(request.connection_id)
            .map_err(|_| invalid("A nonzero connection identifier is required"))?;
        let setup = self
            .state
            .get_setup_by_connection(connection)
            .await
            .map_err(crate::operations::state_error)?
            .ok_or_else(|| {
                error(
                    wire::ProtocolErrorCode::NotFound,
                    "The setup reservation does not exist",
                )
            })?;
        if setup.account_key != profile.account_key
            || !matches!(
                setup.status,
                hfdrive_state::SetupStatus::Active | hfdrive_state::SetupStatus::Connected
            )
        {
            return Err(error(
                wire::ProtocolErrorCode::Conflict,
                "The setup reservation is not active for this account",
            ));
        }
        if setup.status == hfdrive_state::SetupStatus::Connected {
            // Repair stages directly on the existing drive. Do not create a
            // second reservation or admit another root/remote prefix; the
            // existing connection remains on its old pair until repair's
            // fresh verification and guarded commit complete.
            let connection_record = self
                .state
                .open_account(profile.account_key)
                .await
                .map_err(crate::operations::state_error)?
                .get_connection(connection)
                .await
                .map_err(crate::operations::state_error)?
                .ok_or_else(|| {
                    error(
                        wire::ProtocolErrorCode::NotFound,
                        "The connected drive does not exist for this account",
                    )
                })?;
            if connection_record.mode != StoredMode::Writable
                || connection_record.binding != setup.binding
            {
                return Err(error(
                    wire::ProtocolErrorCode::Conflict,
                    "Repair credentials require the existing writable drive binding",
                ));
            }
        }
        let publication = PublicationBinding::new(
            &setup.binding,
            &AccountIdentity {
                issuer: &profile.issuer,
                subject: &profile.subject,
            },
        )
        .map_err(|_| {
            error(
                wire::ProtocolErrorCode::Conflict,
                "The credential binding does not match the signed-in identity",
            )
        })?;
        let context = publication.protection_context(request.connection_id);
        let ipc_entropy = context
            .entropy(request.operation_id)
            .map_err(|_| invalid("A nonzero credential-operation identifier is required"))?;
        let ciphertext = base64::engine::general_purpose::STANDARD
            .decode(request.protected_credentials.as_bytes())
            .map_err(|_| invalid("The protected credential envelope is not valid base64"))?;
        let plaintext =
            CredentialStore::unprotect(&ciphertext, Some(&ipc_entropy)).map_err(|_| {
                error(
                    wire::ProtocolErrorCode::PermissionDenied,
                    "The credential envelope is not valid for this user and operation",
                )
            })?;
        let record = SupplementalCredentialRecord::decode(plaintext.expose())
            .map_err(|_| invalid("The protected credential record is invalid"))?;
        record.validate_context(&context).map_err(|_| {
            error(
                wire::ProtocolErrorCode::Conflict,
                "The credential record is bound to different storage",
            )
        })?;
        let encoded = record.encode().map_err(|_| crate::operations::internal())?;
        let stored_entropy = context
            .entropy(request.connection_id)
            .map_err(|_| invalid("A nonzero connection identifier is required"))?;
        // Operation-versioned records are immutable capabilities. A later
        // submission writes a different name, so an in-flight probe keeps
        // reading the exact pair its finalization fence names.
        let name_text = setup_credential_record_name(request.operation_id);
        let name = RecordName::new(&name_text).map_err(|_| crate::operations::internal())?;
        let store = CredentialStore::open(
            self.paths
                .account(profile.account_key)
                .credentials()
                .to_path_buf(),
        )
        .map_err(|_| crate::operations::internal())?;
        store
            .save_record(&name, encoded.as_slice(), Some(&stored_entropy))
            .map_err(|_| crate::operations::internal())?;
        let reference = CredentialRef(name_text);
        if setup.status == hfdrive_state::SetupStatus::Connected {
            self.state
                .stage_storage_repair_credentials(
                    setup.setup_id,
                    OperationId::from_uuid(request.operation_id).map_err(|_| {
                        invalid("A nonzero credential-operation identifier is required")
                    })?,
                    reference,
                )
                .await
                .map_err(crate::operations::state_error)?;
        } else {
            self.state
                .record_setup_credentials(setup.setup_id, reference)
                .await
                .map_err(crate::operations::state_error)?;
        }
        Ok(wire::SetPublicationCredentialsResult {
            stored: true,
            capability: wire::CapabilityState::StorageSetupRequired,
        })
    }
}

fn setup_credential_record_name(operation_id: uuid::Uuid) -> String {
    // ASCII operation UUID, within CredentialStore's 64-byte record-name bound.
    format!("s3-setup-{operation_id}")
}

pub(crate) async fn verify_bucket_location<T: hfdrive_auth::TokenSource>(
    control: &NativeControl<T>,
    lease: &NativeLease,
    bucket: &BucketBinding,
    cancel: &tokio_util::sync::CancellationToken,
) -> Result<BucketSummary, wire::ProtocolError> {
    let owner = control
        .verify_owner(
            lease,
            &OwnerLocator {
                owner_id: bucket.owner_id.clone(),
                owner_kind: bucket.owner_kind,
                claimed_namespace: Some(bucket.owner_namespace.clone()),
            },
            cancel,
        )
        .await
        .map_err(native_failure)?;
    let name = BucketName::new(bucket.bucket_name.as_str().to_owned())
        .map_err(|_| invalid("Invalid bucket name"))?;
    let summary = control
        .resolve_bucket(
            lease,
            &owner.owner_ref(),
            &name,
            Some(&bucket.bucket_id),
            cancel,
        )
        .await
        .map_err(native_failure)?
        .ok_or_else(|| {
            error(
                wire::ProtocolErrorCode::NotFound,
                "The selected bucket does not exist for this account",
            )
        })?;
    let live = summary.binding.clone();
    if live.owner_id != bucket.owner_id
        || live.owner_kind != bucket.owner_kind
        || live.owner_namespace != bucket.owner_namespace
        || live.bucket_id != bucket.bucket_id
        || live.bucket_name != bucket.bucket_name
    {
        return Err(error(
            wire::ProtocolErrorCode::Conflict,
            "The live bucket identity no longer matches the setup binding",
        ));
    }
    Ok(summary)
}

// ---------------------------------------------------------------------------
// preview_connect
// ---------------------------------------------------------------------------

/// Versioned preview document persisted in the setup journal. `connect`
/// revalidates its inputs against live state before applying anything.
const PREVIEW_SCHEMA: &str = "hfdrive-preview-v2";
/// Representative path/action records are bounded; counts are complete.
const PREVIEW_SAMPLE_LIMIT: usize = 200;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Local,
    Remote,
}

/// One local root entry normalized to a portable relative path.
struct LocalView {
    components: Vec<String>,
    display: String,
    invalid_name: bool,
    is_directory: bool,
    size: u64,
    state: FileState,
    /// Why this source cannot be synchronized as-is, when it cannot.
    unsupported: Option<&'static str>,
}

/// One remote entry normalized to a portable relative path: a committed
/// catalog item, an ordinary bucket object observed at its literal key, or
/// both merged into one peer of the local tree.
struct RemoteView {
    components: Vec<String>,
    display: String,
    invalid_name: bool,
    /// Managed item identity when the committed catalog has one; ordinary
    /// objects have none until they are adopted.
    item_id: Option<ItemId>,
    is_directory: bool,
    size: Option<u64>,
    sha256: Option<Sha256Digest>,
    /// Native content identity of the observed object at this path, when the
    /// service reports one; `None` means the bytes are unproven.
    content_id: Option<String>,
}

/// A coherent staged capture used only as digest proof. The staged file is
/// retained (never deleted here): it is unsynchronized data the user may need,
/// and `connect` can adopt it instead of recapturing.
struct CaptureRecord {
    relative_path: String,
    snapshot_id: SnapshotId,
    staged_path: String,
    size: u64,
    sha256: String,
}

const SETUP_CAPTURES_SCOPE: &str = "setup/captures/v1";

/// Independent of replaceable preview evidence. A missing size means capture
/// did not finish journaling; only its exact owned path is inspected on recovery.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SetupCapture {
    setup_id: SetupId,
    snapshot_id: SnapshotId,
    relative_path: String,
    staged_path: PathBuf,
    size: Option<u64>,
    sha256: Option<Sha256Digest>,
}

struct SetupCaptures {
    revision: Option<u64>,
    entries: Vec<SetupCapture>,
}

impl SetupCaptures {
    async fn load(
        account: &hfdrive_state::AccountStore,
    ) -> Result<Self, hfdrive_state::StateError> {
        match account.settings(SETUP_CAPTURES_SCOPE.to_owned()).await? {
            Some(row) => Ok(Self {
                revision: Some(row.revision),
                entries: serde_json::from_value(row.value_json).map_err(|_| {
                    hfdrive_state::StateError::Corrupt {
                        detail: "invalid setup capture journal".to_owned(),
                    }
                })?,
            }),
            None => Ok(Self {
                revision: None,
                entries: Vec::new(),
            }),
        }
    }

    /// Every writer holds the scheduler's staging-admission guard. CAS also
    /// refuses a stale journal rather than replacing another capture's intent.
    async fn save(
        &mut self,
        account: &hfdrive_state::AccountStore,
    ) -> Result<(), hfdrive_state::StateError> {
        let value = serde_json::to_value(&self.entries).map_err(|_| {
            hfdrive_state::StateError::Corrupt {
                detail: "invalid setup capture journal".to_owned(),
            }
        })?;
        let row = account
            .set_settings(SETUP_CAPTURES_SCOPE.to_owned(), value, self.revision)
            .await?;
        self.revision = Some(row.revision);
        Ok(())
    }

    fn retained_bytes(&self) -> Result<u64, hfdrive_state::StateError> {
        self.entries.iter().try_fold(0u64, |total, capture| {
            let size = match capture.size {
                Some(size) => size,
                None => match std::fs::metadata(&capture.staged_path) {
                    Ok(metadata) => metadata.len(),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
                    Err(error) => return Err(error.into()),
                },
            };
            Ok(total.saturating_add(size))
        })
    }
}

pub(crate) async fn retained_setup_capture_bytes(
    account: &hfdrive_state::AccountStore,
) -> Result<u64, hfdrive_state::StateError> {
    SetupCaptures::load(account).await?.retained_bytes()
}

/// One deterministic plan entry: an actionable or colliding path.
struct PlanEntry {
    relative_path: String,
    item_id: Option<uuid::Uuid>,
    action: wire::ProposedAction,
    collision: wire::CollisionKind,
    has_local: bool,
    has_remote: bool,
    local_size: Option<u64>,
    local_sha256: Option<String>,
    remote_size: Option<u64>,
    remote_sha256: Option<String>,
}

impl Provider {
    /// Previews connecting one reserved setup to a local root: fresh remote
    /// identity/HEAD validation, engine root admission, a complete local
    /// metadata scan, digest-proven content comparison, and one durable
    /// versioned preview document. No access mode needs supplemental
    /// credentials or probe evidence here. Nothing is registered, uploaded or deleted here.
    pub(crate) async fn preview_connect(
        &self,
        request: wire::PreviewConnectRequest,
    ) -> Result<wire::PreviewConnectResult, wire::ProtocolError> {
        let profile = self.current_account()?;
        self.preview_connect_for(&profile, request).await
    }

    /// Preview using the exact account reservation held by its caller.
    pub(crate) async fn preview_connect_for(
        &self,
        profile: &hfdrive_auth::AccountProfile,
        request: wire::PreviewConnectRequest,
    ) -> Result<wire::PreviewConnectResult, wire::ProtocolError> {
        self.preview_connect_for_guarded(profile, request, None)
            .await
    }

    /// Connect uses this entry point so its re-review cannot switch identities
    /// or overwrite a newer review between the durable operation reservation
    /// and runtime installation. Persistence is conditional on the exact
    /// accepted preview ID and credential generation when they are supplied.
    pub(crate) async fn preview_connect_for_guarded(
        &self,
        profile: &hfdrive_auth::AccountProfile,
        request: wire::PreviewConnectRequest,
        expected_review: Option<(SetupId, u64)>,
    ) -> Result<wire::PreviewConnectResult, wire::ProtocolError> {
        // ---- 1. Active setup for the reserved account and selected mode ----
        let connection = ConnectionId::from_uuid(request.connection_id)
            .map_err(|_| invalid("A nonzero connection identifier is required"))?;
        OperationId::from_uuid(request.operation_id)
            .map_err(|_| invalid("A nonzero preview operation identifier is required"))?;
        let setup = self
            .state
            .get_setup_by_connection(connection)
            .await
            .map_err(crate::operations::state_error)?
            .ok_or_else(|| {
                error(
                    wire::ProtocolErrorCode::NotFound,
                    "The connection has no durable setup reservation",
                )
            })?;
        if setup.account_key != profile.account_key {
            return Err(error(
                wire::ProtocolErrorCode::PermissionDenied,
                "The setup reservation belongs to a different account",
            ));
        }
        if !matches!(setup.status, SetupStatus::Active | SetupStatus::Connected) {
            return Err(error(
                wire::ProtocolErrorCode::Conflict,
                "The setup reservation is not active",
            ));
        }
        let mode = match request.mode {
            wire::ConnectionMode::ReadOnly => StoredMode::ReadOnly,
            wire::ConnectionMode::Writable => StoredMode::Writable,
        };
        let evidence_fingerprint = validate_preview_evidence(&setup, request.mode)?;
        let account = self
            .state
            .open_account(setup.account_key)
            .await
            .map_err(crate::operations::state_error)?;
        // The account-side connection commits before SetupStatus::Connected.
        // Its durable identities therefore constrain a same-folder re-review
        // even when the setup journal still says Active.
        let persisted_connection = account
            .get_connection(connection)
            .await
            .map_err(crate::operations::state_error)?;
        if persisted_connection.as_ref().is_some_and(|record| {
            record.account_key != setup.account_key || record.binding != setup.binding
        }) {
            return Err(error(
                wire::ProtocolErrorCode::Conflict,
                "The persisted connection does not match this setup reservation",
            ));
        }

        // ---- 2. Local root admission (pure validation, no registration) ----
        let root_path = PathBuf::from(&request.root_path);
        let registration_established = persisted_connection.is_some();
        if (setup.status == SetupStatus::Connected || registration_established)
            && (persisted_connection
                .as_ref()
                .map(|record| &record.root_path)
                .or(setup.root_path.as_ref())
                != Some(&root_path)
                || persisted_connection
                    .as_ref()
                    .map(|record| record.mode)
                    .or(setup.mode)
                    != Some(mode))
        {
            return Err(error(
                wire::ProtocolErrorCode::Conflict,
                "A connected bootstrap review cannot change its registered root or access mode",
            ));
        }
        if !root_path.is_absolute() {
            return Err(invalid("The local root path must be absolute"));
        }
        // A connected setup already owns this root's registration. Use the
        // same ownership-aware restore as Connect itself; plain admission has
        // no expected registration ID and would reject our own live root.
        self.admit_connect_target(profile.account_key, connection, &root_path, &setup.binding)
            .await?;

        // ---- 3. Fresh bucket identity, visibility and complete read-only namespace ----
        let reviewed_visibility_revision = setup
            .preview_json
            .as_ref()
            .and_then(|preview| preview.get("visibility_revision"))
            .and_then(serde_json::Value::as_u64)
            .into_iter()
            .chain(
                persisted_connection
                    .as_ref()
                    .and_then(|record| record.config_json.get("visibility_revision"))
                    .and_then(serde_json::Value::as_u64),
            )
            .max()
            .unwrap_or(0);
        let cancel = &self.operations.cancellation;
        let control = self.native_control(profile.account_key);
        let lease = control.capture_lease().map_err(native_failure)?;
        let summary =
            verify_bucket_location(&control, &lease, &setup.binding.bucket, cancel).await?;
        let visibility = if summary.private {
            wire::Visibility::Private
        } else {
            wire::Visibility::Public
        };
        // Visibility is verified before the fallible inventory, control reads,
        // catalog decoding and local scan. A standalone Preview of a registered
        // connection must therefore quiesce and durably block a Public writer
        // even when any of those later steps fails. No user pause intent is
        // rewritten; the returned revision lets the candidate preview continue
        // from the safety observation it just installed.
        let installed_visibility_revision =
            if persisted_connection.is_some() && visibility == wire::Visibility::Public {
                self.persist_refused_public_observation(
                    profile.account_key,
                    connection,
                    reviewed_visibility_revision,
                    // The setup-time admission.
                    &self.admission_guard(profile.account_key),
                )
                .await?
            } else {
                None
            };
        // A complete paginated inventory plus two bounded control reads decide
        // Enable versus Connect. Nothing here mutates the bucket: a nonempty
        // ordinary bucket is valid, and reserved-root conflicts or foreign
        // control data are rejected by exact path.
        let inventory = crate::setup_namespace::read_bucket_inventory(
            &control,
            &lease,
            &setup.binding.bucket,
            cancel,
        )
        .await?;
        let head_state = crate::setup_namespace::read_head_state(
            &control,
            &lease,
            &setup.binding.bucket,
            cancel,
        )
        .await?;
        let native = control
            .open_store(setup.binding.clone())
            .map_err(native_failure)?;
        let binding_state =
            crate::setup_namespace::read_binding_state(&native, &lease, cancel).await?;
        let state =
            crate::setup_namespace::classify_namespace(&inventory, &head_state, &binding_state)
                .map_err(|rejection| crate::setup_namespace::namespace_rejection(&rejection))?;
        // The reviewed owner/bucket/workspace must be exactly the one the
        // remote records name; nothing is silently reassigned.
        if let Some(record) = state.binding_record()
            && !record.covers(&setup.binding) {
                return Err(error(
                    wire::ProtocolErrorCode::Conflict,
                    "The reserved namespace holds a binding record for a different bucket or workspace",
                ));
            }
        if let crate::setup_namespace::WorkspaceState::Established { head, .. } = &state
            && head.workspace_id != setup.binding.workspace_id {
                return Err(error(
                    wire::ProtocolErrorCode::Conflict,
                    "The prefix holds a different managed workspace; ordinary drives are never imported or relabeled",
                ));
            }
        let enable = state.enable();
        let established = reviewed_workspace_was_established(
            setup.status == SetupStatus::Connected || registration_established,
            setup.preview_json.as_ref(),
            enable,
        );
        if request.mode == wire::ConnectionMode::ReadOnly && enable {
            return Err(error(
                wire::ProtocolErrorCode::Conflict,
                "A read-only connection attaches only to an existing valid committed workspace; it never enables one",
            ));
        }

        // ---- 4. Committed catalog, stable root identity, persisted bootstrap ----
        let (root_item_id, head_generation, head_commit_id, catalog_views) = match &state {
            crate::setup_namespace::WorkspaceState::Established { head, .. } => {
                let binding = DriveBinding {
                    account_key: profile.account_key,
                    workspace_id: head.workspace_id,
                    bucket: setup.binding.bucket.clone(),
                    prefix: setup.binding.prefix.clone(),
                };
                let items = crate::inspect::load_catalog_items(
                    &native,
                    &lease,
                    &binding,
                    head.commit_id,
                    cancel,
                )
                .await?;
                if !items.iter().any(|item| {
                    item.item_id == head.root_item_id && item.parent_id.is_none() && !item.deleted
                }) {
                    return Err(error(
                        wire::ProtocolErrorCode::UnsupportedFormat,
                        "The catalog root does not match HEAD",
                    ));
                }
                let views = remote_plan_entries(&native, &lease, &binding, &items, cancel).await?;
                (
                    head.root_item_id,
                    Some(head.generation),
                    Some(head.commit_id),
                    views,
                )
            }
            other => (
                other.root_item_id().unwrap_or_else(ItemId::new),
                None,
                None,
                Vec::new(),
            ),
        };
        let durable_root_item_id = durable_established_root(&setup, persisted_connection.as_ref())?;
        if let Some(expected) = durable_root_item_id {
            require_durable_root(expected, &state)?;
        }
        // Bootstrap identities are persisted before any remote effect and are
        // re-used verbatim: a refreshed equivalent preview preserves them, a
        // resume joins the ones already in the binding record, and a resumed
        // bootstrap never invents a fresh identity.
        let bootstrap = bootstrap_ids(&setup, state.binding_record(), self.device_id);
        let probe_run_id = local_probe_run_id(&setup);
        let root_item_id = durable_root_item_id
            .or_else(|| state.root_item_id())
            .or_else(|| prior_root_item_id(&setup))
            .unwrap_or(root_item_id);
        let remotes = merge_ordinary_views(catalog_views, &inventory);

        // ---- 5. Complete local metadata scan (cancellation-aware) ----
        let (scan_entries, scan_report) = run_local_scan(&root_path, cancel).await?;
        if !scan_report.denied.is_empty() || scan_report.overflow {
            return Err(error(
                wire::ProtocolErrorCode::LocalRootInvalid,
                "The local root could not be enumerated completely; the preview would not have complete counts",
            ));
        }
        if scan_entries
            .iter()
            .any(|entry| entry.is_directory && component_invalid(entry))
        {
            return Err(error(
                wire::ProtocolErrorCode::LocalRootInvalid,
                "A directory with an unsupported name hides part of the local root from a complete preview",
            ));
        }
        let locals: Vec<LocalView> = scan_entries.iter().map(local_view).collect();
        let (local_fingerprint, local_scan_generation) =
            local_fingerprint(&scan_entries, scan_report.complete);
        drop(scan_entries);

        // ---- 6. Deterministic reconciliation plan with digest proof ----
        let staging_dir = self
            .paths
            .account(profile.account_key)
            .drive(setup.binding.workspace_id)
            .snapshots();
        let mut entries: Vec<PlanEntry> = Vec::new();
        let mut captures: Vec<CaptureRecord> = Vec::new();
        let mut parent_groups: HashMap<Vec<u8>, Vec<(Side, usize)>> = HashMap::new();
        for (index, view) in locals.iter().enumerate() {
            parent_groups
                .entry(match_key(
                    &view.components[..view.components.len().saturating_sub(1)],
                ))
                .or_default()
                .push((Side::Local, index));
        }
        for (index, view) in remotes.iter().enumerate() {
            parent_groups
                .entry(match_key(
                    &view.components[..view.components.len().saturating_sub(1)],
                ))
                .or_default()
                .push((Side::Remote, index));
        }
        let mut group_keys: Vec<Vec<u8>> = parent_groups.keys().cloned().collect();
        group_keys.sort();
        for key in group_keys {
            let mut members = parent_groups.remove(&key).unwrap_or_default();
            members.sort_by(|a, b| {
                let (display_a, display_b) = (
                    member_display(&locals, &remotes, *a),
                    member_display(&locals, &remotes, *b),
                );
                utf16_cmp(display_a, display_b)
                    .then_with(|| u8::from(a.0 == Side::Remote).cmp(&u8::from(b.0 == Side::Remote)))
                    .then_with(|| a.1.cmp(&b.1))
            });
            let last_names: Vec<String> = members
                .iter()
                .map(|member| member_last_name(&locals, &remotes, *member).to_owned())
                .collect();
            for cluster in cluster_case_equivalent(&last_names) {
                let cluster_members: Vec<(Side, usize)> =
                    cluster.iter().map(|position| members[*position]).collect();
                let invalid_cluster = cluster_members.iter().any(|&(side, index)| match side {
                    Side::Local => locals[index].invalid_name,
                    Side::Remote => remotes[index].invalid_name,
                });
                let local_members: Vec<usize> = cluster_members
                    .iter()
                    .filter(|(side, _)| *side == Side::Local)
                    .map(|(_, index)| *index)
                    .collect();
                let remote_members: Vec<usize> = cluster_members
                    .iter()
                    .filter(|(side, _)| *side == Side::Remote)
                    .map(|(_, index)| *index)
                    .collect();
                let exact_pair = cluster_members.len() == 2
                    && local_members.len() == 1
                    && remote_members.len() == 1
                    && locals[local_members[0]].components == remotes[remote_members[0]].components;

                if invalid_cluster {
                    // Unportable names never match, adopt, or upload; every
                    // affected entry is surfaced for review with complete counts.
                    for &(side, index) in &cluster_members {
                        let (display, item_id, _is_directory, local, remote, size, sha) = match side
                        {
                            Side::Local => {
                                let view = &locals[index];
                                (
                                    view.display.clone(),
                                    None,
                                    view.is_directory,
                                    true,
                                    false,
                                    Some(view.size),
                                    None,
                                )
                            }
                            Side::Remote => {
                                let view = &remotes[index];
                                (
                                    view.display.clone(),
                                    view.item_id.map(|id| *id.as_uuid()),
                                    view.is_directory,
                                    false,
                                    true,
                                    view.size,
                                    view.sha256.map(|digest| digest.to_string()),
                                )
                            }
                        };
                        entries.push(PlanEntry {
                            relative_path: display,
                            item_id,
                            action: wire::ProposedAction::RequiresReview,
                            collision: wire::CollisionKind::NameInvalid,
                            has_local: local,
                            has_remote: remote,
                            local_size: if local { size } else { None },
                            local_sha256: if local { sha.clone() } else { None },
                            remote_size: if remote { size } else { None },
                            remote_sha256: if remote { sha } else { None },
                        });
                    }
                    continue;
                }

                if exact_pair {
                    let local = &locals[local_members[0]];
                    let remote = &remotes[remote_members[0]];
                    // Directory/file mismatch or content difference keeps both
                    // sides; only a coherent digest proof adopts identical bytes.
                    let local_digest = if local.is_directory {
                        None
                    } else {
                        match capture_digest_proof(
                            &account,
                            &self.scheduler,
                            &setup,
                            &root_path,
                            local,
                            &staging_dir,
                            cancel,
                        )
                        .await?
                        {
                            Some(record) => {
                                let digest = record.sha256.clone();
                                captures.push(record);
                                Some(digest)
                            }
                            None => None,
                        }
                    };
                    let remote_digest = remote.sha256.map(|digest| digest.to_string());
                    if let Some((collision, action)) = classify_both_present(
                        local.is_directory,
                        remote.is_directory,
                        local.size,
                        remote.size.unwrap_or(u64::MAX),
                        local_digest.as_deref(),
                        remote_digest.as_deref(),
                    ) {
                        entries.push(PlanEntry {
                            relative_path: local.display.clone(),
                            item_id: remote.item_id.map(|id| *id.as_uuid()),
                            action,
                            collision,
                            has_local: true,
                            has_remote: true,
                            local_size: Some(local.size),
                            local_sha256: local_digest,
                            remote_size: remote.size,
                            remote_sha256: remote_digest,
                        });
                    }
                    continue;
                }

                if cluster_members.len() == 1 {
                    match cluster_members[0] {
                        (Side::Local, index) => {
                            let view = &locals[index];
                            let (action, collision, reason) = match view.unsupported {
                                Some(reason) => (
                                    wire::ProposedAction::RequiresReview,
                                    wire::CollisionKind::LocalOnly,
                                    Some(reason),
                                ),
                                None => (
                                    wire::ProposedAction::QueueLocal,
                                    wire::CollisionKind::LocalOnly,
                                    None,
                                ),
                            };
                            entries.push(PlanEntry {
                                relative_path: match reason {
                                    Some(reason) => format!("{} ({reason})", view.display),
                                    None => view.display.clone(),
                                },
                                item_id: None,
                                action,
                                collision,
                                has_local: true,
                                has_remote: false,
                                local_size: Some(view.size),
                                local_sha256: None,
                                remote_size: None,
                                remote_sha256: None,
                            });
                        }
                        (Side::Remote, index) => {
                            let view = &remotes[index];
                            entries.push(PlanEntry {
                                relative_path: view.display.clone(),
                                item_id: view.item_id.map(|id| *id.as_uuid()),
                                action: wire::ProposedAction::DownloadRemote,
                                collision: wire::CollisionKind::RemoteOnly,
                                has_local: false,
                                has_remote: true,
                                local_size: None,
                                local_sha256: None,
                                remote_size: view.size,
                                remote_sha256: view.sha256.map(|digest| digest.to_string()),
                            });
                        }
                    }
                    continue;
                }

                // Windows case-equivalent spellings cannot share one directory
                // on the case-insensitive root; keep every spelling for review.
                for &(side, index) in &cluster_members {
                    let (display, item_id, local, remote, size, sha) = match side {
                        Side::Local => {
                            let view = &locals[index];
                            (
                                view.display.clone(),
                                None,
                                true,
                                false,
                                Some(view.size),
                                None,
                            )
                        }
                        Side::Remote => {
                            let view = &remotes[index];
                            (
                                view.display.clone(),
                                view.item_id.map(|id| *id.as_uuid()),
                                false,
                                true,
                                view.size,
                                view.sha256.map(|digest| digest.to_string()),
                            )
                        }
                    };
                    entries.push(PlanEntry {
                        relative_path: display,
                        item_id,
                        action: wire::ProposedAction::RequiresReview,
                        collision: wire::CollisionKind::CaseCollision,
                        has_local: local,
                        has_remote: remote,
                        local_size: if local { size } else { None },
                        local_sha256: if local { sha.clone() } else { None },
                        remote_size: if remote { size } else { None },
                        remote_sha256: if remote { sha } else { None },
                    });
                }
            }
        }
        entries.sort_by(|a, b| utf16_cmp(&a.relative_path, &b.relative_path));
        captures.sort_by(|a, b| utf16_cmp(&a.relative_path, &b.relative_path));

        // ---- 7. Complete counts, bounded samples, review requirement ----
        let mut counts = [0u64; 6];
        for entry in &entries {
            counts[collision_slot(entry.collision)] += 1;
        }
        let collision_summary: Vec<wire::CollisionCategorySummary> = [
            wire::CollisionKind::IdenticalContent,
            wire::CollisionKind::DifferentContent,
            wire::CollisionKind::LocalOnly,
            wire::CollisionKind::RemoteOnly,
            wire::CollisionKind::CaseCollision,
            wire::CollisionKind::NameInvalid,
        ]
        .iter()
        .copied()
        .map(|kind| wire::CollisionCategorySummary {
            kind,
            count: counts[collision_slot(kind)],
        })
        .collect();
        let requires_review = entries
            .iter()
            .any(|entry| entry_needs_review(entry.action, entry.collision));
        let collisions: Vec<wire::Collision> = entries
            .iter()
            .filter(|entry| entry_needs_review(entry.action, entry.collision))
            .take(PREVIEW_SAMPLE_LIMIT)
            .map(|entry| wire::Collision {
                kind: entry.collision,
                relative_path: entry.relative_path.clone(),
                item_id: entry.item_id,
                proposed_action: entry.action,
            })
            .collect();
        let proposed_actions: Vec<wire::ProposedActionRecord> = entries
            .iter()
            .take(PREVIEW_SAMPLE_LIMIT)
            .map(|entry| wire::ProposedActionRecord {
                item_id: entry.item_id,
                action: entry.action,
                description: action_description(entry.action, &entry.relative_path),
            })
            .collect();

        // ---- 8. One durable versioned preview document ----
        let preview_id = uuid::Uuid::new_v4();
        let visibility_revision =
            installed_visibility_revision.unwrap_or(reviewed_visibility_revision);
        // Read-only registration never created or claimed the remote binding.
        // In particular, an initial HEAD-only read-only attach must not freeze
        // locally invented bootstrap IDs that would reject a peer's later real
        // binding. Actual observation remains `binding_observed`, not ownership.
        let binding_confirmed = mode == StoredMode::Writable
            && (persisted_connection.is_some()
                || state.binding_record().is_some()
                || setup.preview_json.as_ref().is_some_and(|prior| {
                    prior
                        .get("binding_confirmed")
                        .and_then(serde_json::Value::as_bool)
                        .or_else(|| {
                            prior
                                .get("binding_observed")
                                .and_then(serde_json::Value::as_bool)
                        })
                        == Some(true)
                }));
        let binding_dispatched = mode == StoredMode::Writable
            && (binding_confirmed
                || setup.preview_json.as_ref().is_some_and(|prior| {
                    prior
                        .get("binding_dispatched")
                        .and_then(serde_json::Value::as_bool)
                        == Some(true)
                }));
        let capture_evidence = captures
            .iter()
            .map(|capture| {
                let mut record = serde_json::Map::new();
                record.insert(
                    "relative_path".to_owned(),
                    serde_json::json!(capture.relative_path),
                );
                record.insert(
                    "snapshot_id".to_owned(),
                    serde_json::Value::String(capture.snapshot_id.to_string()),
                );
                record.insert(
                    "staged_path".to_owned(),
                    serde_json::json!(capture.staged_path),
                );
                record.insert("size".to_owned(), serde_json::json!(capture.size));
                record.insert("sha256".to_owned(), serde_json::json!(capture.sha256));
                serde_json::Value::Object(record)
            })
            .collect::<Vec<_>>();
        let preview_json = serde_json::json!({
            "schema": PREVIEW_SCHEMA,
            "preview_id": preview_id.to_string(),
            "operation_id": request.operation_id.to_string(),
            "setup_id": setup.setup_id.to_string(),
            "connection_id": connection.to_string(),
            "evidence_generation": setup.evidence_generation,
            "evidence_fingerprint": evidence_fingerprint,
            "credential_ref": setup.credential_ref.as_ref().map(|reference| reference.0.as_str()),
            "binding": Self::public_binding(&setup.binding),
            "mode": match request.mode {
                wire::ConnectionMode::ReadOnly => "read_only",
                wire::ConnectionMode::Writable => "writable",
            },
            "visibility": match visibility {
                wire::Visibility::Private => "private",
                wire::Visibility::Public => "public",
            },
            "visibility_revision": visibility_revision,
            "enable": enable,
            "established": established,
            "binding_observed": state.binding_record().is_some(),
            "binding_confirmed": binding_confirmed,
            "binding_dispatched": binding_dispatched,
            "root_item_id": root_item_id.to_string(),
            "bootstrap": serde_json::to_value(&bootstrap).map_err(|_| crate::operations::internal())?,
            "probe_run_id": probe_run_id.to_string(),
            "head_generation": head_generation.map(|generation| generation.to_string()),
            "head_commit_id": head_commit_id.map(|commit| commit.to_string()),
            "ordinary_inventory_fingerprint": crate::setup_namespace::ordinary_fingerprint(&inventory).to_string(),
            "ordinary_file_count": crate::setup_namespace::ordinary_file_count(&inventory),
            "reserved_conflicts": crate::setup_namespace::reserved_conflicts(&inventory),
            "unverified_content": crate::setup_namespace::unverified_content(&inventory),
            "local_scan_generation": local_scan_generation,
            "local_fingerprint": local_fingerprint.to_string(),
            "local_scan_complete": scan_report.complete,
            "entries": entries.iter().map(|entry| serde_json::json!({
                "relative_path": entry.relative_path,
                "local": entry.has_local.then(|| serde_json::json!({
                    "size": entry.local_size,
                    "sha256": entry.local_sha256,
                })),
                "remote": entry.has_remote.then(|| serde_json::json!({
                    "size": entry.remote_size,
                    "sha256": entry.remote_sha256,
                })),
                "action": entry.action,
                "collision_kind": entry.collision,
                "item_id": entry.item_id,
            })).collect::<Vec<_>>(),
            "collision_summary": &collision_summary,
            "collisions": &collisions,
            "proposed_action_count": entries.len() as u64,
            "proposed_actions": &proposed_actions,
            "requires_review": requires_review,
            "evidence": {
                "local_paths": true,
                "captures": capture_evidence,
            },
        });
        let persisted = self
            .state
            .attach_setup_preview_guarded(
                setup.setup_id,
                expected_review,
                preview_json,
                root_path,
                mode,
            )
            .await
            .map_err(crate::operations::state_error)?;
        if persisted.is_none() {
            return Err(error(
                wire::ProtocolErrorCode::PreviewChanged,
                "The accepted preview or the connection's durable root changed; review the refreshed preview",
            ));
        }

        Ok(wire::PreviewConnectResult {
            preview_id,
            connection_id: request.connection_id,
            binding: Self::public_binding(&setup.binding),
            enable,
            visibility,
            head_generation: head_generation.map(|generation| *generation.as_uuid()),
            ordinary_file_count: crate::setup_namespace::ordinary_file_count(&inventory),
            local_scan_generation,
            collision_summary,
            collisions,
            proposed_action_count: entries.len() as u64,
            proposed_actions,
            requires_review,
        })
    }
}

/// Journals ownership before creating the file and completion before releasing
/// admission. Failed captures are forgotten only when their exact path is
/// absent; partial bytes stay tracked. Successful captures are never reclaimed
/// here, even if the enclosing preview is cancelled, replaced or fails to save.
async fn capture_digest_proof(
    account: &hfdrive_state::AccountStore,
    scheduler: &crate::scheduler::Scheduler,
    setup: &SetupRecord,
    root: &Path,
    local: &LocalView,
    staging_dir: &Path,
    cancel: &tokio_util::sync::CancellationToken,
) -> Result<Option<CaptureRecord>, wire::ProtocolError> {
    if local.unsupported.is_some() {
        return Ok(None);
    }
    if cancel.is_cancelled() {
        return Err(error(
            wire::ProtocolErrorCode::Cancelled,
            "The preview was cancelled",
        ));
    }
    let mut source = root.to_path_buf();
    for component in &local.components {
        source.push(component);
    }
    // The shared sample includes both registered snapshots and every retained
    // setup capture. The free-space check still targets the staging volume.
    let admission = scheduler
        .staging_admission(
            crate::scheduler::WorkClass::LocalEdit,
            *setup.binding.workspace_id.as_uuid(),
            staging_dir,
            local.size,
            crate::sync::capture::retained_staging_bytes(account),
            cancel,
        )
        .await;
    let admission = match admission {
        Ok(admission) => admission,
        Err(crate::scheduler::StagingAdmissionError::RetainedOccupancy(error)) => {
            return Err(crate::operations::state_error(error));
        }
        // No proof, no new journal entry, no staged bytes, no deletion.
        Err(crate::scheduler::StagingAdmissionError::Refused(_)) => return Ok(None),
    };
    let mut journal = SetupCaptures::load(account)
        .await
        .map_err(crate::operations::state_error)?;
    let snapshot_id = SnapshotId::new();
    let staged_path = staging_dir.join(format!("{snapshot_id}.snap"));
    journal.entries.push(SetupCapture {
        setup_id: setup.setup_id,
        snapshot_id,
        relative_path: local.display.clone(),
        staged_path: staged_path.clone(),
        size: None,
        sha256: None,
    });
    journal
        .save(account)
        .await
        .map_err(crate::operations::state_error)?;
    let staging = staging_dir.to_path_buf();
    let expected = local.state.clone();
    // A dropped async caller cannot release admission while spawn_blocking
    // still writes. Its result owns the guard until completion is journaled;
    // if the caller vanished, the prewritten exact-path intent accounts for
    // any bytes left behind once the worker and guard finish.
    let (captured, _admission) = tokio::task::spawn_blocking(move || {
        let captured =
            filesystem::capture_snapshot(&source, &staging, snapshot_id, Some(&expected));
        (captured, admission)
    })
    .await
    .map_err(|_| crate::operations::internal())?;
    match captured {
        Ok(captured) => {
            let entry = journal
                .entries
                .last_mut()
                .ok_or_else(crate::operations::internal)?;
            entry.size = Some(captured.size);
            entry.sha256 = Some(captured.sha256);
            journal
                .save(account)
                .await
                .map_err(crate::operations::state_error)?;
            Ok(Some(CaptureRecord {
                relative_path: local.display.clone(),
                snapshot_id: captured.snapshot_id,
                staged_path: captured.staged_path.to_string_lossy().into_owned(),
                size: captured.size,
                sha256: captured.sha256.to_string(),
            }))
        }
        Err(capture_error) => {
            if let Err(error) = std::fs::symlink_metadata(&staged_path) {
                if error.kind() == std::io::ErrorKind::NotFound {
                    // The capture worker has stopped and no bytes remain.
                    // Never remove another capture or a partial retained file.
                    journal.entries.pop();
                    journal
                        .save(account)
                        .await
                        .map_err(crate::operations::state_error)?;
                } else {
                    return Err(crate::operations::state_error(error.into()));
                }
            }
            match capture_error {
                FsError::Cancelled => Err(error(
                    wire::ProtocolErrorCode::Cancelled,
                    "The preview was cancelled",
                )),
                _ => Ok(None),
            }
        }
    }
}

/// Review evidence never requires supplemental credentials or a capability
/// probe. Both are dispatch-time inputs gathered after final writable consent.
/// The returned fingerprint is diagnostic only and is deliberately excluded
/// from Connect's reviewed-input comparison, so recording probe results does
/// not invalidate an otherwise unchanged review.
fn validate_preview_evidence(
    setup: &SetupRecord,
    _mode: wire::ConnectionMode,
) -> Result<String, wire::ProtocolError> {
    let mut hasher = Sha256::new();
    hasher.update(
        setup
            .credential_ref
            .as_ref()
            .map(|reference| reference.0.as_str())
            .unwrap_or("")
            .as_bytes(),
    );
    hasher.update([0]);
    let probe_json = setup
        .probe_evidence_json
        .as_ref()
        .map(|value| value.to_string())
        .unwrap_or_default();
    hasher.update(probe_json.as_bytes());
    Ok(hex::encode(hasher.finalize()))
}

/// Structural validation of the persisted probe report for a writable
/// preview or repair commit: full mode, every measured check passed, and full
/// write/Xet/S3/conditional-publication capability flags.
pub(crate) fn probe_proves_writable(
    evidence: &serde_json::Value,
    connection: ConnectionId,
) -> bool {
    if evidence
        .get("connection_id")
        .and_then(serde_json::Value::as_str)
        != Some(connection.to_string().as_str())
    {
        return false;
    }
    if evidence.get("mode").and_then(serde_json::Value::as_str) != Some("full") {
        return false;
    }
    let Some(capabilities) = evidence.get("capabilities") else {
        return false;
    };
    for flag in [
        "native_write",
        "xet_upload",
        "xet_range",
        "s3_read",
        "conditional_create",
        "conditional_replace",
        "strong_etag",
    ] {
        if capabilities.get(flag).and_then(serde_json::Value::as_bool) != Some(true) {
            return false;
        }
    }
    if capabilities
        .get("read_only")
        .and_then(serde_json::Value::as_bool)
        != Some(false)
    {
        return false;
    }
    let Some(checks) = evidence.get("checks").and_then(serde_json::Value::as_array) else {
        return false;
    };
    !checks.is_empty()
        && checks
            .iter()
            .all(|check| check.get("outcome").and_then(serde_json::Value::as_str) == Some("passed"))
}

/// Whether this review belongs to a workspace that was already established.
/// A connected re-review carries that identity forward even when the current
/// namespace observation would replace `enable: false` with `enable: true`.
/// The separate bit prevents an established attach interrupted before its
/// first Applied commit from becoming authorization to initialize again.
fn reviewed_workspace_was_established(
    _connected: bool,
    prior_preview: Option<&serde_json::Value>,
    current_enable: bool,
) -> bool {
    let prior = prior_preview.and_then(|preview| {
        let verified_head = preview
            .get("head_generation")
            .and_then(serde_json::Value::as_str)
            .is_some()
            && preview
                .get("head_commit_id")
                .and_then(serde_json::Value::as_str)
                .is_some();
        verified_head.then_some(true).or_else(|| {
            preview
                .get("established")
                .and_then(serde_json::Value::as_bool)
                .or_else(|| {
                    preview
                        .get("enable")
                        .and_then(serde_json::Value::as_bool)
                        .map(|enable| !enable)
                })
        })
    });
    // A HEAD verified by either the current or any prior review is monotonic
    // evidence, including before the first Applied baseline. It never depends
    // on the original Enable intent, registration status or binding presence.
    // Registration alone is not HEAD proof: an interrupted initial Enable may
    // still resume its own first initialization when no HEAD was ever seen.
    !current_enable || prior == Some(true)
}

/// The durable bootstrap identities of this setup: an observed binding
/// record's persisted ids are adopted verbatim (a racing winner changes the
/// refreshed review instead of being replaced), otherwise the ids a previous
/// preview already fixed are preserved, otherwise fresh ones are minted once.
/// Fresh identities are never invented while anything already committed one.
fn bootstrap_ids(
    setup: &SetupRecord,
    record: Option<&crate::setup_namespace::WorkspaceBindingRecord>,
    device_id: hfdrive_core::ids::DeviceId,
) -> crate::setup_namespace::BootstrapIds {
    if let Some(record) = record {
        return record.bootstrap.clone();
    }
    let mut ids = prior_bootstrap(setup)
        .unwrap_or_else(|| crate::setup_namespace::BootstrapIds::fresh_for_device(device_id));
    // A pre-author local preview that has not confirmed a binding may complete
    // its author evidence before the first remote effect. Confirmed ownership
    // is different: its root and bootstrap bytes are immutable historical
    // identity, so an authorless legacy bootstrap stays authorless and the
    // initialization planner rejects it rather than inventing a new author.
    let binding_identity_fixed = setup.preview_json.as_ref().is_some_and(|preview| {
        [
            "binding_confirmed",
            "binding_observed",
            "binding_dispatched",
        ]
        .into_iter()
        .any(|key| preview.get(key).and_then(serde_json::Value::as_bool) == Some(true))
    });
    if ids.author_device_id.is_none() && !binding_identity_fixed {
        ids.author_device_id = Some(*device_id.as_uuid());
    }
    ids
}

/// The capability-probe namespace belongs to this local setup reservation,
/// not to the shared remote binding. Every device therefore gets its own keys
/// while retaining the exact bootstrap ids needed for immutable publication.
/// A retained established review also preserves this identity when credential
/// replacement invalidates its consent ID.
fn local_probe_run_id(setup: &SetupRecord) -> GenerationId {
    setup
        .preview_json
        .as_ref()
        .and_then(|preview| preview.get("probe_run_id"))
        .and_then(serde_json::Value::as_str)
        .and_then(|value| value.parse::<GenerationId>().ok())
        .unwrap_or_default()
}

/// The bootstrap identities a previous preview persisted for this setup.
fn prior_bootstrap(setup: &SetupRecord) -> Option<crate::setup_namespace::BootstrapIds> {
    let preview = setup.preview_json.as_ref()?;
    let ids: crate::setup_namespace::BootstrapIds =
        serde_json::from_value(preview.get("bootstrap")?.clone()).ok()?;
    ids.validate().ok().map(|_| ids)
}

/// The root identity a previous preview fixed for this setup, if any. Fresh
/// identities are never invented while a prior preview already committed one
/// to the journal.
fn prior_root_item_id(setup: &SetupRecord) -> Option<ItemId> {
    let preview = setup.preview_json.as_ref()?;
    preview
        .get("root_item_id")
        .and_then(serde_json::Value::as_str)?
        .parse::<ItemId>()
        .ok()
}

/// The root fixed by the account registry or by an accepted established
/// review. A live replacement HEAD/binding cannot redefine it for an existing
/// connection, even when every new remote record is internally consistent.
fn durable_established_root(
    setup: &SetupRecord,
    connection: Option<&hfdrive_state::ConnectionRecord>,
) -> Result<Option<ItemId>, wire::ProtocolError> {
    if let Some(connection) = connection {
        return connection
            .config_json
            .get("root_item_id")
            .and_then(serde_json::Value::as_str)
            .and_then(|value| value.parse::<ItemId>().ok())
            .map(Some)
            .ok_or_else(|| {
                error(
                    wire::ProtocolErrorCode::Conflict,
                    "The established connection has no valid durable root identity",
                )
            });
    }
    let prior_established = setup.preview_json.as_ref().is_some_and(|preview| {
        preview
            .get("established")
            .and_then(serde_json::Value::as_bool)
            .or_else(|| {
                preview
                    .get("enable")
                    .and_then(serde_json::Value::as_bool)
                    .map(|enable| !enable)
            })
            == Some(true)
    });
    if setup.status == SetupStatus::Connected || prior_established {
        return prior_root_item_id(setup).map(Some).ok_or_else(|| {
            error(
                wire::ProtocolErrorCode::PreviewChanged,
                "The established review has no durable root identity",
            )
        });
    }
    Ok(None)
}

fn require_durable_root(
    expected: ItemId,
    state: &crate::setup_namespace::WorkspaceState,
) -> Result<(), wire::ProtocolError> {
    let observed = state.root_item_id();
    let binding_root = state
        .binding_record()
        .and_then(|record| ItemId::from_uuid(record.root_item_id).ok());
    if observed.is_some_and(|root| root != expected)
        || binding_root.is_some_and(|root| root != expected)
    {
        return Err(error(
            wire::ProtocolErrorCode::Conflict,
            "The committed workspace root identity does not match the established connection",
        ));
    }
    Ok(())
}

/// Merges the observed ordinary bucket inventory into the committed catalog
/// views so the remote side of the plan is the ordinary Hub tree as a peer of
/// the catalog. Content is claimed stable only with proof: an ordinary object
/// carries no digest, so a catalog digest is adopted exactly when the
/// observed content identity equals the committed version's — never on size
/// agreement alone. Entries whose bytes have no identity keep no digest and
/// are surfaced for resolution instead.
fn merge_ordinary_views(
    mut catalog: Vec<RemoteView>,
    inventory: &[crate::setup_namespace::InventoryEntry],
) -> Vec<RemoteView> {
    use std::collections::HashMap;
    let mut by_path: HashMap<Vec<String>, usize> = HashMap::new();
    for (index, view) in catalog.iter().enumerate() {
        by_path.insert(view.components.clone(), index);
    }
    for entry in crate::setup_namespace::ordinary_entries(inventory) {
        let components: Vec<String> = entry.key.split('/').map(str::to_owned).collect();
        let is_directory = !entry.is_file;
        let observed_content = (!entry.content_id.is_empty()).then(|| entry.content_id.clone());
        match by_path.get(&components).copied() {
            Some(index) => {
                let view = &mut catalog[index];
                let proven = view.size == Some(entry.size)
                    && view.content_id.is_some()
                    && view.content_id == observed_content;
                view.size = if is_directory { None } else { Some(entry.size) };
                if !proven {
                    // The observed object is not proven to hold the committed
                    // bytes; its content is unresolved until verified.
                    view.sha256 = None;
                }
                view.content_id = observed_content;
                view.is_directory = is_directory;
            }
            None => {
                by_path.insert(components.clone(), catalog.len());
                catalog.push(RemoteView {
                    display: components.join("\\"),
                    invalid_name: components
                        .iter()
                        .any(|name| names::validate_name(name).is_err()),
                    item_id: None,
                    is_directory,
                    size: if is_directory { None } else { Some(entry.size) },
                    sha256: None,
                    content_id: observed_content,
                    components,
                });
            }
        }
    }
    catalog.sort_by(|a, b| utf16_cmp(&a.display, &b.display));
    catalog
}

/// Loads every live committed item as a relative path plus its immutable
/// version record (size and application SHA-256). A missing or mismatched
/// version record is `RemoteContentUnavailable`/`UnsupportedFormat`, never an
/// invented digest.
async fn remote_plan_entries<T: hfdrive_auth::TokenSource>(
    native: &NativeBucketStore<T>,
    lease: &NativeLease,
    binding: &DriveBinding,
    items: &[format::ItemRecord],
    cancel: &tokio_util::sync::CancellationToken,
) -> Result<Vec<RemoteView>, wire::ProtocolError> {
    let mut by_id: HashMap<ItemId, &format::ItemRecord> = HashMap::new();
    for item in items {
        by_id.insert(item.item_id, item);
    }
    let mut views = Vec::new();
    for item in items {
        if cancel.is_cancelled() {
            return Err(error(
                wire::ProtocolErrorCode::Cancelled,
                "The preview was cancelled",
            ));
        }
        if item.deleted || item.parent_id.is_none() {
            continue;
        }
        let mut components = Vec::new();
        let mut cursor = Some(item.item_id);
        let mut depth = 0usize;
        while let Some(id) = cursor {
            let entry = by_id.get(&id).ok_or_else(|| {
                error(
                    wire::ProtocolErrorCode::UnsupportedFormat,
                    "The managed catalog is invalid",
                )
            })?;
            let Some(parent) = entry.parent_id else {
                break;
            };
            components.push(entry.name.clone());
            cursor = Some(parent);
            depth += 1;
            if depth > 1024 {
                return Err(error(
                    wire::ProtocolErrorCode::UnsupportedFormat,
                    "The managed catalog is invalid",
                ));
            }
        }
        components.reverse();
        let invalid_name = components
            .iter()
            .any(|name| names::validate_name(name).is_err());
        let is_directory = item.kind == FormatItemKind::Directory;
        let (size, sha256, content_id) = match item.content_version_id {
            Some(version_id) => {
                let key = binding
                    .prefix
                    .immutable_key(ImmutableKey::Version(version_id));
                let bytes = native.read_record(lease, &key, format::MAX_VERSION_BYTES, cancel).await.map_err(native_failure)?
                    .ok_or_else(|| error(wire::ProtocolErrorCode::RemoteContentUnavailable,
                        "A referenced immutable version record is not yet available; no deletion is inferred"))?;
                let version = format::from_version_bytes(&bytes).map_err(|_| {
                    error(
                        wire::ProtocolErrorCode::UnsupportedFormat,
                        "A managed version record is invalid",
                    )
                })?;
                if version.version_id != version_id || version.workspace_id != binding.workspace_id
                {
                    return Err(error(
                        wire::ProtocolErrorCode::UnsupportedFormat,
                        "A managed version record does not match its workspace binding",
                    ));
                }
                (
                    Some(version.size),
                    Some(version.sha256),
                    version.xet_file_id.map(|id| id.as_str().to_owned()),
                )
            }
            None => (None, None, None),
        };
        views.push(RemoteView {
            display: components.join("\\"),
            invalid_name,
            item_id: Some(item.item_id),
            is_directory,
            size,
            sha256,
            content_id,
            components,
        });
    }
    Ok(views)
}

/// One complete metadata enumeration pass (no content reads). Synchronous
/// core; the caller drives it through `spawn_blocking`. `connect` reuses this
/// exact scan for preview freshness.
pub(crate) fn scan_local_metadata(
    root: &Path,
    cancel: &AtomicBool,
) -> Result<(Vec<MetadataEntry>, ScanReport), FsError> {
    let mut entries = Vec::new();
    let budget = ScanBudget {
        max_entries: 1_000_000,
        max_depth: 512,
    };
    let report = filesystem::scan_metadata(root, &budget, cancel, &mut |entry| {
        entries.push(entry.clone());
        VisitFlow::Continue
    })?;
    Ok((entries, report))
}

async fn run_local_scan(
    root: &Path,
    cancel: &tokio_util::sync::CancellationToken,
) -> Result<(Vec<MetadataEntry>, ScanReport), wire::ProtocolError> {
    let flag = Arc::new(AtomicBool::new(false));
    let watcher = {
        let token = cancel.clone();
        let flag = Arc::clone(&flag);
        tokio::spawn(async move {
            token.cancelled().await;
            flag.store(true, Ordering::SeqCst);
        })
    };
    let root_path = root.to_path_buf();
    let scan_flag = Arc::clone(&flag);
    let outcome =
        tokio::task::spawn_blocking(move || scan_local_metadata(&root_path, &scan_flag)).await;
    watcher.abort();
    match outcome {
        Ok(Ok(result)) => Ok(result),
        Ok(Err(error_value)) => Err(scan_failure(error_value)),
        Err(_) => Err(error(
            wire::ProtocolErrorCode::Cancelled,
            "The preview scan was cancelled",
        )),
    }
}

fn scan_failure(error_value: FsError) -> wire::ProtocolError {
    match error_value {
        FsError::Cancelled => error(
            wire::ProtocolErrorCode::Cancelled,
            "The preview scan was cancelled",
        ),
        FsError::NotFound { .. } => error(
            wire::ProtocolErrorCode::LocalRootInvalid,
            "The local root does not exist",
        ),
        FsError::DiskFull => error(
            wire::ProtocolErrorCode::DiskFull,
            "The local volume is out of disk space",
        ),
        _ => error(
            wire::ProtocolErrorCode::LocalRootInvalid,
            "The local root could not be enumerated",
        ),
    }
}

/// Deterministic local scan fingerprint: SHA-256 over every entry sorted by
/// (relative path UTF-16, kind), each hashed as path, NUL, kind flag, size,
/// modification time, volume serial and file id, plus the scan-completeness
/// flag. The derived generation is the first 8 fingerprint bytes as
/// little-endian u64; identical trees always produce identical generations.
/// `connect` recomputes the full fingerprint and requires equality.
pub(crate) fn local_fingerprint(entries: &[MetadataEntry], complete: bool) -> (Sha256Digest, u64) {
    let mut sorted: Vec<&MetadataEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| {
        path_units(&a.relative_path)
            .cmp(&path_units(&b.relative_path))
            .then_with(|| a.is_directory.cmp(&b.is_directory))
    });
    let mut hasher = Sha256::new();
    for entry in sorted {
        for unit in entry.relative_path.as_os_str().encode_wide() {
            hasher.update(unit.to_le_bytes());
        }
        hasher.update([0]);
        hasher.update([if entry.is_directory { b'd' } else { b'f' }]);
        hasher.update([0]);
        hasher.update(entry.size.to_string().as_bytes());
        hasher.update([0]);
        hasher.update(entry.last_write_time_100ns.to_string().as_bytes());
        hasher.update([0]);
        hasher.update(entry.identity.volume_serial_number.to_string().as_bytes());
        hasher.update([0]);
        hasher.update(hex::encode(entry.identity.file_id).as_bytes());
        hasher.update([0]);
    }
    hasher.update(format!("incomplete:{}", if complete { 0 } else { 1 }).as_bytes());
    let digest = Sha256Digest::from_bytes(hasher.finalize().into());
    let generation = u64::from_le_bytes(digest.as_bytes()[..8].try_into().unwrap_or([0; 8]));
    (digest, generation)
}

fn path_units(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().collect()
}

fn utf16_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// Portable match key of a relative path: per-component NFC + full default
/// case folding. Equal keys identify the same portable namespace entry.
fn match_key(components: &[String]) -> Vec<u8> {
    let mut key = Vec::new();
    for name in components {
        key.extend_from_slice(&names::collision_key(name));
        key.push(0);
    }
    key
}

fn component_invalid(entry: &MetadataEntry) -> bool {
    entry.name.is_empty() || names::validate_name(&entry.name).is_err()
}

/// Normalizes one scanned entry; invalid names are retained lossily so they
/// can be counted and reviewed, never silently dropped.
fn local_view(entry: &MetadataEntry) -> LocalView {
    let components: Vec<String> = entry
        .relative_path
        .components()
        .map(|component| component.as_os_str().to_string_lossy().into_owned())
        .collect();
    let invalid_name = components
        .iter()
        .any(|name| names::validate_name(name).is_err());
    let unsupported = if entry.identity.is_reparse_point() {
        Some("reparse point")
    } else if entry.identity.is_encrypted() {
        Some("EFS-encrypted")
    } else if entry.identity.has_multiple_links() {
        Some("multiply linked")
    } else if entry.identity.may_not_be_materialized() {
        Some("not fully materialized")
    } else {
        None
    };
    LocalView {
        display: components.join("\\"),
        invalid_name,
        is_directory: entry.is_directory,
        size: entry.size,
        state: FileState {
            identity: entry.identity.clone(),
            size: entry.size,
            last_write_time_100ns: entry.last_write_time_100ns,
            usn: None,
        },
        components,
        unsupported,
    }
}

fn member_display<'a>(
    locals: &'a [LocalView],
    remotes: &'a [RemoteView],
    member: (Side, usize),
) -> &'a str {
    match member {
        (Side::Local, index) => &locals[index].display,
        (Side::Remote, index) => &remotes[index].display,
    }
}

fn member_last_name<'a>(
    locals: &'a [LocalView],
    remotes: &'a [RemoteView],
    member: (Side, usize),
) -> &'a str {
    let components = match member {
        (Side::Local, index) => &locals[index].components,
        (Side::Remote, index) => &remotes[index].components,
    };
    components.last().map(String::as_str).unwrap_or("")
}

/// Groups name indices whose spellings are Windows case-equivalent
/// (`CompareStringOrdinal(..., TRUE)`). Groups follow the order of their first
/// member and keep ascending index order, so grouping is deterministic.
fn cluster_case_equivalent(names: &[String]) -> Vec<Vec<usize>> {
    let mut buckets: HashMap<String, Vec<usize>> = HashMap::new();
    for (index, name) in names.iter().enumerate() {
        buckets.entry(name.to_uppercase()).or_default().push(index);
    }
    let mut bucket_keys: Vec<String> = buckets.keys().cloned().collect();
    bucket_keys.sort();
    let mut groups: Vec<Vec<usize>> = Vec::new();
    for key in bucket_keys {
        let members = buckets.get(&key).cloned().unwrap_or_default();
        let mut parent: Vec<usize> = (0..members.len()).collect();
        for i in 0..members.len() {
            for j in (i + 1)..members.len() {
                if filesystem::windows_case_equivalent(&names[members[i]], &names[members[j]]) {
                    let (root_i, root_j) = (find_root(&mut parent, i), find_root(&mut parent, j));
                    if root_i != root_j {
                        parent[root_j] = root_i;
                    }
                }
            }
        }
        let mut grouped: HashMap<usize, Vec<usize>> = HashMap::new();
        for (position, &member) in members.iter().enumerate() {
            grouped
                .entry(find_root(&mut parent, position))
                .or_default()
                .push(member);
        }
        let mut roots: Vec<usize> = grouped.keys().copied().collect();
        roots.sort();
        for root in roots {
            let mut group = grouped.remove(&root).unwrap_or_default();
            group.sort_unstable();
            groups.push(group);
        }
    }
    groups.sort_by_key(|group| group.first().copied().unwrap_or(0));
    groups
}

fn find_root(parent: &mut [usize], mut node: usize) -> usize {
    while parent[node] != node {
        parent[node] = parent[parent[node]];
        node = parent[node];
    }
    node
}

/// Pure both-present classification. `None` means both sides are matching
/// directories needing no action. Identical content is claimed only with
/// proof (empty files, or equal coherent digests); unproven bytes are never
/// silently adopted or declared different.
fn classify_both_present(
    local_is_directory: bool,
    remote_is_directory: bool,
    local_size: u64,
    remote_size: u64,
    local_digest: Option<&str>,
    remote_digest: Option<&str>,
) -> Option<(wire::CollisionKind, wire::ProposedAction)> {
    if local_is_directory && remote_is_directory {
        return None;
    }
    if local_is_directory != remote_is_directory {
        return Some((
            wire::CollisionKind::DifferentContent,
            wire::ProposedAction::RequiresReview,
        ));
    }
    if local_size != remote_size {
        return Some((
            wire::CollisionKind::DifferentContent,
            wire::ProposedAction::KeepBoth,
        ));
    }
    if local_size == 0 {
        // Two empty files are byte-identical by size alone.
        return Some((
            wire::CollisionKind::IdenticalContent,
            wire::ProposedAction::AdoptIdentical,
        ));
    }
    match (local_digest, remote_digest) {
        (Some(local), Some(remote)) => {
            if local == remote {
                Some((
                    wire::CollisionKind::IdenticalContent,
                    wire::ProposedAction::AdoptIdentical,
                ))
            } else {
                Some((
                    wire::CollisionKind::DifferentContent,
                    wire::ProposedAction::KeepBoth,
                ))
            }
        }
        _ => Some((
            wire::CollisionKind::DifferentContent,
            wire::ProposedAction::RequiresReview,
        )),
    }
}

/// Review requirement: any unresolvable entry, and every category that
/// changes what the user sees (differing content, case collisions, invalid
/// names) must be reviewed before registration.
fn entry_needs_review(action: wire::ProposedAction, collision: wire::CollisionKind) -> bool {
    action == wire::ProposedAction::RequiresReview
        || matches!(
            collision,
            wire::CollisionKind::DifferentContent
                | wire::CollisionKind::CaseCollision
                | wire::CollisionKind::NameInvalid
        )
}

fn collision_slot(kind: wire::CollisionKind) -> usize {
    match kind {
        wire::CollisionKind::IdenticalContent => 0,
        wire::CollisionKind::DifferentContent => 1,
        wire::CollisionKind::LocalOnly => 2,
        wire::CollisionKind::RemoteOnly => 3,
        wire::CollisionKind::CaseCollision => 4,
        wire::CollisionKind::NameInvalid => 5,
    }
}

fn action_description(action: wire::ProposedAction, path: &str) -> String {
    match action {
        wire::ProposedAction::AdoptIdentical => {
            format!("Adopt \"{path}\" after digest verification")
        }
        wire::ProposedAction::KeepBoth => format!("Keep both sides of \"{path}\""),
        wire::ProposedAction::QueueLocal => format!("Queue \"{path}\" as local-only work"),
        wire::ProposedAction::DownloadRemote => {
            format!("Download \"{path}\" from the managed drive")
        }
        wire::ProposedAction::RequiresReview => format!("Review \"{path}\" before connecting"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn credential_record_names_are_immutable_operation_versions() {
        let first = setup_credential_record_name(Uuid::from_bytes([1; 16]));
        let second = setup_credential_record_name(Uuid::from_bytes([2; 16]));
        assert_ne!(first, second);
        assert!(RecordName::new(&first).is_ok());
        assert!(RecordName::new(&second).is_ok());
    }

    struct StagingProbe {
        available: u64,
        asked: std::sync::Mutex<Vec<PathBuf>>,
    }

    impl crate::scheduler::FreeSpaceProbe for StagingProbe {
        fn available_bytes(&self, path: &Path) -> Option<u64> {
            self.asked.lock().unwrap().push(path.to_path_buf());
            Some(self.available)
        }
    }

    fn capture_scheduler(available: u64) -> (crate::scheduler::Scheduler, Arc<StagingProbe>) {
        let scheduler = crate::scheduler::Scheduler::new(crate::scheduler::SchedulerConfig {
            staging_admission_bytes: 10,
            minimum_free_bytes: 100,
            ..Default::default()
        });
        let probe = Arc::new(StagingProbe {
            available,
            asked: std::sync::Mutex::new(Vec::new()),
        });
        scheduler.set_free_space_probe(Some(probe.clone()));
        (scheduler, probe)
    }

    async fn capture_setup(fixture: &crate::sync::test_support::TestConnection) -> SetupRecord {
        let mut binding = fixture
            .account
            .get_connection(fixture.connection)
            .await
            .unwrap()
            .unwrap()
            .binding;
        binding.workspace_id = hfdrive_core::ids::WorkspaceId::new();
        binding.prefix = hfdrive_core::storage::RemotePrefix::workspace();
        let reservation = fixture
            .state
            .reserve_setup(SetupDraft {
                operation_id: OperationId::new(),
                account_key: fixture.account.account_key(),
                binding,
                initialize: false,
            })
            .await
            .unwrap();
        fixture
            .state
            .get_setup(reservation.setup_id)
            .await
            .unwrap()
            .unwrap()
    }

    fn capture_local(root: &Path, name: &str) -> LocalView {
        let state =
            hfdrive_windows::filesystem::volume::query_file_state(&root.join(name)).unwrap();
        LocalView {
            components: vec![name.to_owned()],
            display: name.to_owned(),
            invalid_name: false,
            is_directory: false,
            size: state.size,
            state,
            unsupported: None,
        }
    }

    /// Scaled 6 + 6 > 10 regression, using real coherent captures and durable
    /// state. No finalized connection or saved preview owns the first capture.
    #[tokio::test]
    async fn successive_preview_captures_share_durable_staging_budget() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        let setup = capture_setup(&fixture).await;
        assert!(
            fixture
                .account
                .get_connection(setup.connection_id)
                .await
                .unwrap()
                .is_none()
        );
        let staging = fixture.directory.path().join("setup-staging");
        std::fs::create_dir(&staging).unwrap();
        let unrelated = staging.join("unrelated.snap");
        std::fs::write(&unrelated, b"unrelated bytes exceed the entire budget").unwrap();
        std::fs::write(fixture.root.join("first.bin"), b"first!").unwrap();
        std::fs::write(fixture.root.join("second.bin"), b"second").unwrap();
        let first = capture_local(&fixture.root, "first.bin");
        let second = capture_local(&fixture.root, "second.bin");
        let cancel = tokio_util::sync::CancellationToken::new();
        let (scheduler, probe) = capture_scheduler(200);
        let captured = capture_digest_proof(
            &fixture.account,
            &scheduler,
            &setup,
            &fixture.root,
            &first,
            &staging,
            &cancel,
        )
        .await
        .unwrap()
        .expect("the first six bytes fit; unrelated files never count");
        assert_eq!(captured.size, 6);
        assert_eq!(std::fs::read(&captured.staged_path).unwrap(), b"first!");
        assert_eq!(
            scheduler.stats().staging_used_bytes,
            0,
            "the transient reservation is released"
        );
        assert!(
            fixture
                .state
                .get_setup(setup.setup_id)
                .await
                .unwrap()
                .unwrap()
                .preview_json
                .is_none()
        );
        assert_eq!(
            crate::sync::capture::retained_staging_bytes(&fixture.account)
                .await
                .unwrap(),
            6
        );

        assert!(
            capture_digest_proof(
                &fixture.account,
                &scheduler,
                &setup,
                &fixture.root,
                &second,
                &staging,
                &cancel,
            )
            .await
            .unwrap()
            .is_none(),
            "the second six bytes cannot fit behind the first"
        );
        let journal = SetupCaptures::load(&fixture.account).await.unwrap();
        assert_eq!(
            journal.entries.len(),
            1,
            "a refusal creates no untracked or empty capture"
        );
        assert_eq!(journal.entries[0].snapshot_id, captured.snapshot_id);
        assert_eq!(journal.entries[0].setup_id, setup.setup_id);
        assert_eq!(journal.entries[0].size, Some(6));
        assert_eq!(journal.entries[0].sha256, Some(Sha256Digest::of(b"first!")));
        assert_eq!(
            *probe.asked.lock().unwrap(),
            vec![staging.clone(), staging.clone()]
        );
        assert_eq!(std::fs::read_dir(&staging).unwrap().count(), 2);
        assert_eq!(
            std::fs::read(fixture.root.join("second.bin")).unwrap(),
            b"second"
        );
        // Replacing the preview must not replace capture ownership.
        fixture
            .state
            .attach_setup_preview(
                setup.setup_id,
                serde_json::json!({}),
                fixture.root.clone(),
                StoredMode::ReadOnly,
            )
            .await
            .unwrap();
        fixture.state.close().await.unwrap();

        let reopened = hfdrive_state::StateStore::open(hfdrive_state::StatePaths::new(
            fixture.directory.path().join("state"),
        ))
        .await
        .unwrap();
        let account = reopened.open_account(setup.account_key).await.unwrap();
        let (scheduler, _) = capture_scheduler(200);
        assert!(
            capture_digest_proof(
                &account,
                &scheduler,
                &setup,
                &fixture.root,
                &second,
                &staging,
                &cancel,
            )
            .await
            .unwrap()
            .is_none(),
            "durable occupancy blocks a fresh scheduler after restart"
        );
        // The same bytes also block ordinary sync capture, not only setup.
        let request = crate::sync::capture::CaptureRequest {
            connection_id: fixture.connection,
            source: fixture.root.join("second.bin"),
            staging_dir: staging.clone(),
            item_id: ItemId::new(),
            operation_id: OperationId::new(),
            snapshot_id: SnapshotId::new(),
            upload_id: hfdrive_core::ids::UploadId::new(),
            expected: Some(second.state.clone()),
            workspace: fixture.workspace,
        };
        let failure = crate::sync::capture::capture_local_change(
            &account,
            &scheduler,
            *fixture.workspace.as_uuid(),
            &request,
            &cancel,
        )
        .await
        .err()
        .expect("sync admission includes retained setup captures");
        assert_eq!(failure.error_code(), "reservation_too_large");
        assert_eq!(
            SetupCaptures::load(&account).await.unwrap().entries.len(),
            1
        );
        assert_eq!(std::fs::read(&captured.staged_path).unwrap(), b"first!");
        assert_eq!(
            std::fs::read(&unrelated).unwrap(),
            b"unrelated bytes exceed the entire budget"
        );
        assert_eq!(std::fs::read_dir(&staging).unwrap().count(), 2);
        reopened.close().await.unwrap();
    }

    #[tokio::test]
    async fn interrupted_setup_capture_accounts_only_its_owned_bytes_after_restart() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        let setup = capture_setup(&fixture).await;
        let staging = fixture.directory.path().join("setup-staging");
        std::fs::create_dir(&staging).unwrap();
        std::fs::write(fixture.root.join("second.bin"), b"second").unwrap();
        let local = capture_local(&fixture.root, "second.bin");
        let cancel = tokio_util::sync::CancellationToken::new();
        let (scheduler, _) = capture_scheduler(200);
        let admission = scheduler
            .staging_admission(
                crate::scheduler::WorkClass::LocalEdit,
                *setup.binding.workspace_id.as_uuid(),
                &staging,
                6,
                crate::sync::capture::retained_staging_bytes(&fixture.account),
                &cancel,
            )
            .await
            .unwrap();
        let partial_id = SnapshotId::new();
        let partial_path = staging.join(format!("{partial_id}.snap"));
        let missing_id = SnapshotId::new();
        let mut journal = SetupCaptures {
            revision: None,
            entries: vec![
                SetupCapture {
                    setup_id: setup.setup_id,
                    snapshot_id: partial_id,
                    relative_path: "partial.bin".to_owned(),
                    staged_path: partial_path.clone(),
                    size: None,
                    sha256: None,
                },
                SetupCapture {
                    setup_id: setup.setup_id,
                    snapshot_id: missing_id,
                    relative_path: "missing.bin".to_owned(),
                    staged_path: staging.join(format!("{missing_id}.snap")),
                    size: None,
                    sha256: None,
                },
            ],
        };
        journal.save(&fixture.account).await.unwrap();
        std::fs::write(&partial_path, b"retain").unwrap();
        drop(admission); // Simulates interruption before completion was journaled.
        fixture.state.close().await.unwrap();
        let reopened = hfdrive_state::StateStore::open(hfdrive_state::StatePaths::new(
            fixture.directory.path().join("state"),
        ))
        .await
        .unwrap();
        let account = reopened.open_account(setup.account_key).await.unwrap();
        assert_eq!(
            crate::sync::capture::retained_staging_bytes(&account)
                .await
                .unwrap(),
            6
        );
        let (scheduler, _) = capture_scheduler(200);
        assert!(
            capture_digest_proof(
                &account,
                &scheduler,
                &setup,
                &fixture.root,
                &local,
                &staging,
                &cancel,
            )
            .await
            .unwrap()
            .is_none()
        );
        assert_eq!(
            SetupCaptures::load(&account).await.unwrap().entries.len(),
            2
        );
        assert_eq!(std::fs::read(&partial_path).unwrap(), b"retain");
        reopened.close().await.unwrap();
    }

    #[tokio::test]
    async fn failed_setup_capture_releases_only_absent_owned_capture() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        let setup = capture_setup(&fixture).await;
        let staging = fixture.directory.path().join("setup-staging");
        std::fs::create_dir(&staging).unwrap();
        let unrelated = staging.join("unrelated.snap");
        std::fs::write(&unrelated, b"do not remove").unwrap();
        std::fs::write(fixture.root.join("changed.bin"), b"before").unwrap();
        let local = capture_local(&fixture.root, "changed.bin");
        let cancel = tokio_util::sync::CancellationToken::new();
        let (no_space, probe) = capture_scheduler(105);
        assert!(
            capture_digest_proof(
                &fixture.account,
                &no_space,
                &setup,
                &fixture.root,
                &local,
                &staging,
                &cancel,
            )
            .await
            .unwrap()
            .is_none(),
            "six new bytes must preserve the 100-byte free-space floor"
        );
        assert_eq!(*probe.asked.lock().unwrap(), vec![staging.clone()]);
        assert!(
            fixture
                .account
                .settings(SETUP_CAPTURES_SCOPE.to_owned())
                .await
                .unwrap()
                .is_none()
        );

        // Capture fails after its durable intent but before creating a file.
        std::fs::write(fixture.root.join("changed.bin"), b"changed").unwrap();
        let (scheduler, _) = capture_scheduler(200);
        assert!(
            capture_digest_proof(
                &fixture.account,
                &scheduler,
                &setup,
                &fixture.root,
                &local,
                &staging,
                &cancel,
            )
            .await
            .unwrap()
            .is_none()
        );
        assert!(
            SetupCaptures::load(&fixture.account)
                .await
                .unwrap()
                .entries
                .is_empty()
        );
        assert_eq!(
            crate::sync::capture::retained_staging_bytes(&fixture.account)
                .await
                .unwrap(),
            0
        );
        assert_eq!(scheduler.stats().staging_used_bytes, 0);
        assert_eq!(std::fs::read(&unrelated).unwrap(), b"do not remove");
        assert_eq!(std::fs::read_dir(&staging).unwrap().count(), 1);
        let refreshed = capture_local(&fixture.root, "changed.bin");
        let captured = capture_digest_proof(
            &fixture.account,
            &scheduler,
            &setup,
            &fixture.root,
            &refreshed,
            &staging,
            &cancel,
        )
        .await
        .unwrap()
        .expect("failed admission and capture retain no phantom reservation");
        assert_eq!(captured.size, 7);
        assert_eq!(std::fs::read(&captured.staged_path).unwrap(), b"changed");
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn writable_preview_needs_no_credentials_or_probe_evidence() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        let setup = capture_setup(&fixture).await;
        assert!(setup.credential_ref.is_none());
        assert!(setup.probe_evidence_json.is_none());
        validate_preview_evidence(&setup, wire::ConnectionMode::Writable).unwrap();
        validate_preview_evidence(&setup, wire::ConnectionMode::ReadOnly).unwrap();
        fixture.state.close().await.unwrap();
    }

    #[test]
    fn any_verified_head_outranks_original_enable_intent_before_applied() {
        let established = serde_json::json!({ "enable": false });
        assert!(reviewed_workspace_was_established(
            true,
            Some(&established),
            true,
        ));
        let interrupted_enable = serde_json::json!({ "enable": true });
        assert!(reviewed_workspace_was_established(
            true,
            Some(&interrupted_enable),
            false,
        ));
        let explicit = serde_json::json!({ "enable": true, "established": true });
        assert!(reviewed_workspace_was_established(
            true,
            Some(&explicit),
            true,
        ));
        let head_only = serde_json::json!({
            "enable": true,
            "established": false,
            "head_generation": hfdrive_core::ids::GenerationId::new().to_string(),
            "head_commit_id": hfdrive_core::ids::CommitId::new().to_string(),
        });
        assert!(reviewed_workspace_was_established(
            false,
            Some(&head_only),
            true,
        ));
        assert!(reviewed_workspace_was_established(
            false,
            Some(&established),
            true,
        ));
        // A fresh enable is different: its prior non-established review may
        // recognize a racing established winner in the next review.
        assert!(reviewed_workspace_was_established(
            false,
            Some(&interrupted_enable),
            false,
        ));
    }

    #[tokio::test]
    async fn established_connection_rejects_an_internally_consistent_new_root() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        let mut setup = capture_setup(&fixture).await;
        let connection = fixture
            .account
            .get_connection(fixture.connection)
            .await
            .unwrap()
            .unwrap();
        let established_root = fixture.root_item;
        setup.preview_json = Some(serde_json::json!({
            "established": true,
            "root_item_id": established_root.to_string(),
        }));
        // SetupStatus is still Active, as in the account-commit before the
        // Connected journal commit. The persisted connection is authoritative.
        assert_eq!(setup.status, SetupStatus::Active);
        assert_eq!(
            durable_established_root(&setup, Some(&connection)).unwrap(),
            Some(established_root)
        );
        assert!(reviewed_workspace_was_established(
            true,
            setup.preview_json.as_ref(),
            true,
        ));

        let replacement_root = ItemId::new();
        let bootstrap = crate::setup_namespace::BootstrapIds::fresh();
        let replacement_binding = crate::setup_namespace::WorkspaceBindingRecord::new(
            &connection.binding,
            replacement_root,
            &bootstrap,
        );
        let replacement = crate::setup_namespace::WorkspaceState::Established {
            head: hfdrive_core::format::HeadV1 {
                format: hfdrive_core::format::FORMAT_NAME.to_owned(),
                schema_version: hfdrive_core::format::SCHEMA_VERSION,
                workspace_id: connection.binding.workspace_id,
                root_item_id: replacement_root,
                commit_id: hfdrive_core::ids::CommitId::new(),
                generation: hfdrive_core::ids::GenerationId::new(),
                required_features: hfdrive_core::format::required_features(),
            },
            binding: Some(replacement_binding),
        };
        let refusal = require_durable_root(established_root, &replacement)
            .expect_err("same bucket/workspace does not authorize a new root identity");
        assert_eq!(refusal.code, wire::ProtocolErrorCode::Conflict);
        fixture.state.close().await.unwrap();
    }

    #[test]
    fn content_adoption_requires_proof() {
        let digest = "ab".repeat(32);
        assert_eq!(
            classify_both_present(false, false, 0, 0, None, None),
            Some((
                wire::CollisionKind::IdenticalContent,
                wire::ProposedAction::AdoptIdentical
            ))
        );
        assert_eq!(
            classify_both_present(false, false, 4, 4, Some(&digest), Some(&digest)),
            Some((
                wire::CollisionKind::IdenticalContent,
                wire::ProposedAction::AdoptIdentical
            ))
        );
        assert_eq!(
            classify_both_present(false, false, 4, 4, Some(&digest), Some(&"cd".repeat(32))),
            Some((
                wire::CollisionKind::DifferentContent,
                wire::ProposedAction::KeepBoth
            ))
        );
        assert_eq!(
            classify_both_present(false, false, 4, 4, None, Some(&digest)),
            Some((
                wire::CollisionKind::DifferentContent,
                wire::ProposedAction::RequiresReview
            ))
        );
        assert_eq!(
            classify_both_present(false, false, 3, 4, Some(&digest), Some(&digest)),
            Some((
                wire::CollisionKind::DifferentContent,
                wire::ProposedAction::KeepBoth
            ))
        );
    }

    /// An observed ordinary object claims stable content only with proof: a
    /// catalog digest is adopted exactly when the observed content identity
    /// equals the committed version's — never on size agreement alone — and
    /// ordinary-only objects carry no content claim at all.
    #[test]
    fn ordinary_merge_claims_content_only_with_proof() {
        let catalog_item = |content: Option<&str>| RemoteView {
            components: vec!["a.txt".to_owned()],
            display: "a.txt".to_owned(),
            invalid_name: false,
            item_id: Some(ItemId::new()),
            is_directory: false,
            size: Some(9),
            sha256: Some(Sha256Digest::of(b"committed")),
            content_id: content.map(str::to_owned),
        };
        let entry = |size: u64, content: &str| crate::setup_namespace::InventoryEntry {
            key: "a.txt".to_owned(),
            is_file: true,
            size,
            content_id: content.to_owned(),
            stamp: "1|".to_owned(),
        };
        let digest = Sha256Digest::of(b"committed");

        // Proof: same size and the very same content identity.
        let merged = merge_ordinary_views(vec![catalog_item(Some("xet-1"))], &[entry(9, "xet-1")]);
        assert_eq!(merged[0].sha256, Some(digest));

        // Same size but no observed identity: the bytes are unproven.
        let merged = merge_ordinary_views(vec![catalog_item(Some("xet-1"))], &[entry(9, "")]);
        assert_eq!(merged[0].sha256, None);

        // A different identity: the observed bytes are not the committed ones.
        let merged = merge_ordinary_views(vec![catalog_item(Some("xet-1"))], &[entry(9, "xet-2")]);
        assert_eq!(merged[0].sha256, None);
        assert_eq!(merged[0].content_id.as_deref(), Some("xet-2"));

        // An ordinary-only object is observed without any content claim.
        let merged = merge_ordinary_views(Vec::new(), &[entry(9, "xet-2")]);
        assert_eq!(merged[0].sha256, None);
        assert_eq!(merged[0].item_id, None);
    }

    /// Preview identities are durable before any remote effect: an equivalent
    /// refresh preserves them verbatim and an observed binding record's
    /// persisted ids are adopted — a racing winner changes the refreshed
    /// review instead of being replaced.
    #[tokio::test]
    async fn bootstrap_ids_are_preserved_by_previews_and_adopted_from_binding_records() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        let setup = capture_setup(&fixture).await;
        let persisted = crate::setup_namespace::BootstrapIds {
            operation_id: Uuid::from_bytes([1; 16]),
            commit_id: Uuid::from_bytes([2; 16]),
            generation_id: Uuid::from_bytes([3; 16]),
            probe_run_id: Uuid::from_bytes([4; 16]),
            author_device_id: Some(Uuid::from_bytes([9; 16])),
            created_at: "2026-12-03T00:00:00Z".to_owned(),
        };
        let root_item_id = ItemId::new();
        fixture
            .state
            .attach_setup_preview(
                setup.setup_id,
                serde_json::json!({
                    "bootstrap": persisted,
                    "root_item_id": root_item_id.to_string(),
                }),
                fixture.root.clone(),
                StoredMode::ReadOnly,
            )
            .await
            .unwrap();
        let refreshed = fixture
            .state
            .get_setup(setup.setup_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            bootstrap_ids(&refreshed, None, hfdrive_core::ids::DeviceId::new()),
            persisted
        );
        assert_eq!(prior_root_item_id(&refreshed), Some(root_item_id));

        let winner = crate::setup_namespace::BootstrapIds {
            operation_id: Uuid::from_bytes([5; 16]),
            commit_id: Uuid::from_bytes([6; 16]),
            generation_id: Uuid::from_bytes([7; 16]),
            probe_run_id: Uuid::from_bytes([8; 16]),
            author_device_id: Some(Uuid::from_bytes([10; 16])),
            created_at: "2026-12-03T00:00:01Z".to_owned(),
        };
        let record = crate::setup_namespace::WorkspaceBindingRecord::new(
            &setup.binding,
            root_item_id,
            &winner,
        );
        assert_eq!(
            bootstrap_ids(
                &refreshed,
                Some(&record),
                hfdrive_core::ids::DeviceId::new()
            ),
            winner
        );
    }

    #[tokio::test]
    async fn credential_replacement_keeps_root_and_device_probe_identity() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        let setup = capture_setup(&fixture).await;
        let root_item_id = ItemId::new();
        let probe_run_id = local_probe_run_id(&setup);
        fixture
            .state
            .attach_setup_preview(
                setup.setup_id,
                serde_json::json!({
                    "probe_run_id": probe_run_id.to_string(),
                    "root_item_id": root_item_id.to_string(),
                    "established": true,
                    "enable": false,
                    "binding_observed": true,
                }),
                fixture.root.clone(),
                StoredMode::Writable,
            )
            .await
            .unwrap();
        fixture
            .state
            .record_setup_credentials(setup.setup_id, CredentialRef("s3-first-denied".to_owned()))
            .await
            .unwrap();
        fixture
            .state
            .record_setup_credentials(setup.setup_id, CredentialRef("s3-corrected".to_owned()))
            .await
            .unwrap();
        let replaced = fixture
            .state
            .get_setup(setup.setup_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(local_probe_run_id(&replaced), probe_run_id);
        assert_eq!(
            durable_established_root(&replaced, None).unwrap(),
            Some(root_item_id)
        );
        assert!(reviewed_workspace_was_established(
            false,
            replaced.preview_json.as_ref(),
            true,
        ));
        let other_root = ItemId::new();
        let record = crate::setup_namespace::WorkspaceBindingRecord::new(
            &replaced.binding,
            other_root,
            &crate::setup_namespace::BootstrapIds::fresh(),
        );
        let different_valid_root =
            crate::setup_namespace::WorkspaceState::ResumableBootstrap(record);
        assert_eq!(
            require_durable_root(root_item_id, &different_valid_root)
                .unwrap_err()
                .code,
            wire::ProtocolErrorCode::Conflict
        );

        let other_device = capture_setup(&fixture).await;
        assert_ne!(local_probe_run_id(&other_device), probe_run_id);
    }

    #[test]
    fn local_fingerprint_is_order_independent_and_identity_sensitive() {
        let a = metadata_entry("a.txt", 4, 10);
        let b = metadata_entry("b.txt", 5, 20);
        assert_eq!(
            local_fingerprint(&[a.clone(), b.clone()], true),
            local_fingerprint(&[b.clone(), a.clone()], true)
        );
        assert_ne!(
            local_fingerprint(std::slice::from_ref(&a), true),
            local_fingerprint(&[b], true)
        );
        assert_ne!(
            local_fingerprint(std::slice::from_ref(&a), true),
            local_fingerprint(&[a], false)
        );
    }

    fn metadata_entry(name: &str, size: u64, mtime: i64) -> MetadataEntry {
        MetadataEntry {
            relative_path: PathBuf::from(name),
            name: name.to_owned(),
            is_directory: false,
            identity: hfdrive_windows::filesystem::volume::FileIdentity {
                volume_serial_number: 7,
                file_id: [2; 16],
                link_count: 1,
                attributes: 0,
                reparse_tag: 0,
            },
            size,
            creation_time_100ns: 0,
            last_write_time_100ns: mtime,
            placeholder: hfdrive_windows::filesystem::volume::PlaceholderState(0),
        }
    }
}
