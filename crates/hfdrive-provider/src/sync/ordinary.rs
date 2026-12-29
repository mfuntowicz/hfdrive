//! Ordinary bucket-tree reconciliation helpers.
//!
//! Ordinary observations are overlaid on the committed catalog before the
//! normal three-way planner runs. This module then coalesces the planner's
//! final claim for each item with the actual committed catalog: one final
//! mutation per item, with the real old revision, while preserving every
//! conflict action and immutable content version.

use std::collections::{BTreeMap, BTreeSet};

use hfdrive_core::format::{ChangeKind, ItemChange, ItemKind, ItemRecord};
use hfdrive_core::ids::{ItemId, OperationId, VersionId, WorkspaceId};
use hfdrive_core::reconcile::{CatalogView, ItemState, PlannedVersion, ReconcilePlan, RemoteOp};
use hfdrive_core::storage::{OrdinaryPath, OrdinaryPathError};

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub(crate) enum OrdinaryPlanError {
    #[error("two final catalog mutations name item {0}")]
    DuplicateItem(ItemId),
    #[error("immutable version {0} has conflicting content evidence")]
    VersionConflict(VersionId),
    #[error("ordinary path is not representable: {0}")]
    InvalidPath(#[from] OrdinaryPathError),
    #[cfg(test)]
    #[error("catalog item {0} has missing or non-root ancestry")]
    MissingAncestor(ItemId),
    #[cfg(test)]
    #[error("catalog item {0} exceeds the namespace depth bound")]
    TooDeep(ItemId),
    #[error("catalog item {0} is not a valid directory record")]
    InvalidDirectory(ItemId),
    #[error("file/directory conflict at {0}")]
    FileDirectoryConflict(OrdinaryPath),
}

/// Stable catalog identity for an as-yet unmanaged ordinary path. Existing
/// catalog paths always win over this derived identity, so tombstones and
/// user-created items keep their original IDs.
pub(crate) fn ordinary_item_id(workspace: WorkspaceId, path: &OrdinaryPath) -> ItemId {
    let mut name = b"ordinary-path\0".to_vec();
    name.extend_from_slice(path.as_str().as_bytes());
    ItemId::from_uuid(uuid::Uuid::new_v5(workspace.as_uuid(), &name))
        .expect("UUIDv5 produces a non-nil item identity")
}

/// Exact paths of every catalog item, including tombstones (which may be
/// undeleted by a later ordinary observation). No upload ID or local alias is
/// used as a bucket path.
#[cfg(test)]
pub(crate) fn catalog_paths(
    view: &CatalogView,
    root_item_id: ItemId,
) -> Result<BTreeMap<OrdinaryPath, ItemState>, OrdinaryPlanError> {
    let mut paths = BTreeMap::new();
    for item in view.iter().filter(|item| item.item_id != root_item_id) {
        let mut components = Vec::new();
        let mut current = item;
        let mut reached_root = false;
        for _ in 0..512 {
            components.push(current.name.as_str());
            let Some(parent) = current.parent_id else {
                return Err(OrdinaryPlanError::MissingAncestor(item.item_id));
            };
            if parent == root_item_id {
                reached_root = true;
                break;
            }
            current = view
                .get(parent)
                .ok_or(OrdinaryPlanError::MissingAncestor(item.item_id))?;
        }
        if !reached_root {
            return Err(OrdinaryPlanError::TooDeep(item.item_id));
        }
        components.reverse();
        let path = OrdinaryPath::new(components.join("/"))?;
        paths.insert(path, item.clone());
    }
    Ok(paths)
}

/// Creates any missing parent directories and one live file record for an
/// ordinary path. Existing path identities and tombstones are reused; a
/// file/directory conflict is reported instead of rewritten.
pub(crate) fn ordinary_file_record(
    workspace: WorkspaceId,
    root_item_id: ItemId,
    path: &OrdinaryPath,
    version_id: VersionId,
    revision: OperationId,
    paths: &mut BTreeMap<OrdinaryPath, ItemState>,
) -> Result<(ItemRecord, Vec<ItemRecord>), OrdinaryPlanError> {
    let mut parents = Vec::new();
    let mut parent_id = root_item_id;
    if let Some(parent) = path.parent() {
        let mut current = String::new();
        for component in parent.as_str().split('/') {
            if !current.is_empty() {
                current.push('/');
            }
            current.push_str(component);
            let directory_path = OrdinaryPath::new(current.clone())?;
            if let Some(existing) = paths.get(&directory_path) {
                if existing.kind != ItemKind::Directory {
                    return Err(OrdinaryPlanError::FileDirectoryConflict(directory_path));
                }
                parent_id = existing.item_id;
                if existing.deleted {
                    let mut undeleted = existing.to_record();
                    undeleted.deleted = false;
                    undeleted.deletion_operation = None;
                    undeleted.item_revision = revision;
                    undeleted.content_operation = revision;
                    undeleted.location_operation = revision;
                    paths.insert(
                        directory_path,
                        ItemState::from_record(&undeleted, None, None)
                            .map_err(|_| OrdinaryPlanError::InvalidDirectory(undeleted.item_id))?,
                    );
                    parents.push(undeleted);
                }
                continue;
            }
            let record = ItemRecord {
                item_id: ordinary_item_id(workspace, &directory_path),
                parent_id: Some(parent_id),
                name: component.to_owned(),
                kind: ItemKind::Directory,
                item_revision: revision,
                content_version_id: None,
                deleted: false,
                content_operation: revision,
                location_operation: revision,
                deletion_operation: None,
            };
            parent_id = record.item_id;
            paths.insert(
                directory_path,
                ItemState::from_record(&record, None, None)
                    .map_err(|_| OrdinaryPlanError::InvalidDirectory(record.item_id))?,
            );
            parents.push(record);
        }
    }
    if paths
        .get(path)
        .is_some_and(|existing| existing.kind != ItemKind::File)
    {
        return Err(OrdinaryPlanError::FileDirectoryConflict(path.clone()));
    }
    let record = ItemRecord {
        item_id: paths
            .get(path)
            .map(|existing| existing.item_id)
            .unwrap_or_else(|| ordinary_item_id(workspace, path)),
        parent_id: Some(parent_id),
        name: path.name().to_owned(),
        kind: ItemKind::File,
        item_revision: revision,
        content_version_id: Some(version_id),
        deleted: false,
        content_operation: revision,
        location_operation: revision,
        deletion_operation: None,
    };
    Ok((record, parents))
}

/// Coalesces verified ordinary deltas with the normal reconciliation plan.
/// `ordinary_ops` are sequentially applicable against the actual committed
/// catalog. The planner may replace any of them with a final local/remote
/// conflict outcome, but its operation is rebased to the actual committed
/// revision instead of the synthetic ordinary overlay.
///
/// `unbound_local` names items whose local content is still being captured.
/// Their ordinary import is deferred: until the local bytes are durable, the
/// planner has no local content intent to merge, and applying the remote
/// version would replace the very file the capture must read.
pub(crate) fn coalesce_plan(
    actual: &CatalogView,
    ordinary_ops: &[RemoteOp],
    ordinary_versions: &[PlannedVersion],
    unbound_local: &BTreeSet<ItemId>,
    planned: &mut ReconcilePlan,
) -> Result<(), OrdinaryPlanError> {
    let mut remaining = std::mem::take(&mut planned.remote_ops);
    let mut final_ops = Vec::with_capacity(ordinary_ops.len() + remaining.len());
    let mut deferred_versions = BTreeSet::new();
    for ordinary in ordinary_ops {
        let planned_index = remaining
            .iter()
            .position(|candidate| candidate.record.item_id == ordinary.record.item_id);
        if planned_index.is_none() && unbound_local.contains(&ordinary.record.item_id) {
            if let Some(version) = ordinary.record.content_version_id {
                deferred_versions.insert(version);
            }
            continue;
        }
        let mut op = if let Some(index) = planned_index {
            remaining.remove(index)
        } else {
            ordinary.clone()
        };
        rebase_on_actual(actual, &mut op);
        final_ops.push(op);
    }
    for mut op in remaining {
        rebase_on_actual(actual, &mut op);
        final_ops.push(op);
    }

    let mut ids = BTreeSet::new();
    for op in &final_ops {
        if !ids.insert(op.record.item_id) {
            return Err(OrdinaryPlanError::DuplicateItem(op.record.item_id));
        }
    }

    let mut versions = BTreeMap::new();
    for version in ordinary_versions.iter().chain(planned.versions.iter()) {
        if deferred_versions.contains(&version.version_id)
            && !final_ops
                .iter()
                .any(|op| op.record.content_version_id == Some(version.version_id))
        {
            continue;
        }
        if let Some(previous) = versions.insert(version.version_id, version.clone())
            && previous != *version
        {
            return Err(OrdinaryPlanError::VersionConflict(version.version_id));
        }
    }

    let mut changes: Vec<ItemChange> = final_ops
        .iter()
        .map(|op| ItemChange {
            change: op.change,
            item_id: op.record.item_id,
            new_revision: op.record.item_revision,
            old_revision: op.old_revision,
        })
        .collect();
    changes.sort_by_key(|change| change.item_id);
    let operation_ids = final_ops
        .iter()
        .flat_map(|op| {
            [
                Some(op.record.item_revision),
                Some(op.record.content_operation),
                Some(op.record.location_operation),
                op.record.deletion_operation,
            ]
            .into_iter()
            .flatten()
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    planned.remote_ops = final_ops;
    planned.versions = versions.into_values().collect();
    planned.changes = changes;
    planned.operation_ids = operation_ids;
    Ok(())
}

fn rebase_on_actual(actual: &CatalogView, op: &mut RemoteOp) {
    let prior = actual.get(op.record.item_id);
    op.old_revision = prior.map(|item| item.item_revision);
    op.change = match prior {
        None => ChangeKind::Create,
        Some(prior) if op.record.deleted && !prior.deleted => ChangeKind::Deletion,
        Some(prior) if !op.record.deleted && prior.deleted => ChangeKind::Undelete,
        Some(prior) if op.record.content_version_id != prior.content_version_id => {
            ChangeKind::Content
        }
        Some(_) => ChangeKind::Location,
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use hfdrive_core::format::{ItemKind, ItemRecord};
    use hfdrive_core::ids::{OperationId, WorkspaceId};
    use hfdrive_core::reconcile::{ItemState, ReconcileMode};

    fn record(
        item_id: ItemId,
        parent_id: Option<ItemId>,
        name: &str,
        version_id: Option<VersionId>,
        revision: OperationId,
    ) -> ItemRecord {
        ItemRecord {
            item_id,
            parent_id,
            name: name.to_owned(),
            kind: if version_id.is_some() {
                ItemKind::File
            } else {
                ItemKind::Directory
            },
            item_revision: revision,
            content_version_id: version_id,
            deleted: false,
            content_operation: revision,
            location_operation: revision,
            deletion_operation: None,
        }
    }

    fn view(records: &[ItemRecord]) -> CatalogView {
        CatalogView::new(
            records
                .iter()
                .map(|record| {
                    ItemState::from_record(
                        record,
                        record
                            .content_version_id
                            .map(|_| hfdrive_core::storage::Sha256Digest::of(b"content")),
                        record.content_version_id.map(|_| 7),
                    )
                    .unwrap()
                })
                .collect(),
        )
        .unwrap()
    }

    fn op(record: ItemRecord, change: ChangeKind, old_revision: Option<OperationId>) -> RemoteOp {
        RemoteOp {
            record,
            change,
            old_revision,
        }
    }

    fn plan(
        workspace: WorkspaceId,
        remote_ops: Vec<RemoteOp>,
        versions: Vec<PlannedVersion>,
    ) -> ReconcilePlan {
        ReconcilePlan {
            workspace_id: workspace,
            mode: ReconcileMode::Writable,
            remote_ops,
            versions,
            changes: Vec::new(),
            operation_ids: Vec::new(),
            local_actions: Vec::new(),
            conflicts: Vec::new(),
            aliases: Vec::new(),
            intents: Vec::new(),
        }
    }

    fn planned_version(id: VersionId) -> PlannedVersion {
        PlannedVersion {
            version_id: id,
            object: hfdrive_core::storage::ObjectRef {
                key: hfdrive_core::storage::PayloadKey::new(hfdrive_core::ids::UploadId::new()),
                sha256: hfdrive_core::storage::Sha256Digest::of(id.as_bytes()),
                size: 7,
                xet_file_id: hfdrive_core::storage::XetFileId::new(
                    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff".to_owned(),
                )
                .unwrap(),
            },
            display: hfdrive_core::format::DisplayMetadata {
                name: "file.bin".to_owned(),
                modified_at: "2026-12-03T00:00:00Z".to_owned(),
            },
        }
    }

    #[test]
    fn ordinary_delta_and_conflict_outcome_share_one_final_item_change() {
        let workspace = WorkspaceId::new();
        let root = ItemId::new();
        let item = ItemId::new();
        let old_revision = OperationId::new();
        let imported_revision = OperationId::new();
        let final_revision = OperationId::new();
        let old_version = VersionId::new();
        let imported_version = VersionId::new();
        let final_version = VersionId::new();
        let actual = view(&[
            record(root, None, "", None, old_revision),
            record(
                item,
                Some(root),
                "file.bin",
                Some(old_version),
                old_revision,
            ),
        ]);
        let imported = op(
            record(
                item,
                Some(root),
                "file.bin",
                Some(imported_version),
                imported_revision,
            ),
            ChangeKind::Content,
            Some(old_revision),
        );
        let final_op = op(
            record(
                item,
                Some(root),
                "file.bin",
                Some(final_version),
                final_revision,
            ),
            ChangeKind::Content,
            Some(imported_revision),
        );
        let mut planned = plan(
            workspace,
            vec![final_op],
            vec![planned_version(final_version)],
        );
        coalesce_plan(
            &actual,
            &[imported],
            &[planned_version(imported_version)],
            &BTreeSet::new(),
            &mut planned,
        )
        .unwrap();

        assert_eq!(planned.remote_ops.len(), 1);
        assert_eq!(planned.remote_ops[0].old_revision, Some(old_revision));
        assert_eq!(
            planned.remote_ops[0].record.content_version_id,
            Some(final_version)
        );
        assert_eq!(planned.changes.len(), 1);
        assert_eq!(planned.changes[0].old_revision, Some(old_revision));
        assert_eq!(
            planned
                .versions
                .iter()
                .map(|version| version.version_id)
                .collect::<Vec<_>>(),
            {
                let mut ids = vec![imported_version, final_version];
                ids.sort();
                ids
            }
        );
        assert!(planned.operation_ids.contains(&final_revision));
        assert!(
            !planned.operation_ids.contains(&imported_revision),
            "the superseded synthetic import is not a second committed operation"
        );
    }

    #[test]
    fn unbound_local_capture_defers_the_ordinary_import() {
        let workspace = WorkspaceId::new();
        let root = ItemId::new();
        let item = ItemId::new();
        let old_revision = OperationId::new();
        let imported_revision = OperationId::new();
        let imported_version = VersionId::new();
        let actual = view(&[
            record(root, None, "", None, old_revision),
            record(
                item,
                Some(root),
                "secret.txt",
                Some(VersionId::new()),
                old_revision,
            ),
        ]);
        let imported = op(
            record(
                item,
                Some(root),
                "secret.txt",
                Some(imported_version),
                imported_revision,
            ),
            ChangeKind::Content,
            Some(old_revision),
        );
        let deferred = BTreeSet::from([item]);

        // No local content intent exists yet (the bytes are still being
        // captured), so the ordinary import must not replace the local file.
        let mut planned = plan(workspace, Vec::new(), Vec::new());
        coalesce_plan(
            &actual,
            std::slice::from_ref(&imported),
            &[planned_version(imported_version)],
            &deferred,
            &mut planned,
        )
        .unwrap();
        assert!(planned.remote_ops.is_empty());
        assert!(planned.versions.is_empty());

        // Once the planner has a real local outcome, that outcome still wins;
        // deferral only suppresses an unopposed ordinary replacement.
        let final_version = VersionId::new();
        let final_op = op(
            record(
                item,
                Some(root),
                "secret.txt",
                Some(final_version),
                OperationId::new(),
            ),
            ChangeKind::Content,
            Some(old_revision),
        );
        let mut planned = plan(workspace, vec![final_op], Vec::new());
        coalesce_plan(
            &actual,
            &[imported],
            &[planned_version(imported_version)],
            &deferred,
            &mut planned,
        )
        .unwrap();
        assert_eq!(planned.remote_ops.len(), 1);
        assert_eq!(
            planned.remote_ops[0].record.content_version_id,
            Some(final_version)
        );
    }

    #[test]
    fn ordinary_create_and_delete_rebase_against_actual_catalog() {
        let workspace = WorkspaceId::new();
        let root = ItemId::new();
        let deleted = ItemId::new();
        let created = ItemId::new();
        let old_revision = OperationId::new();
        let new_revision = OperationId::new();
        let actual = view(&[
            record(root, None, "", None, old_revision),
            record(
                deleted,
                Some(root),
                "old.bin",
                Some(VersionId::new()),
                old_revision,
            ),
        ]);
        let mut tombstone = record(
            deleted,
            Some(root),
            "old.bin",
            actual.get(deleted).unwrap().content_version_id,
            new_revision,
        );
        tombstone.deleted = true;
        tombstone.deletion_operation = Some(new_revision);
        let created_record = record(
            created,
            Some(root),
            "new.bin",
            Some(VersionId::new()),
            new_revision,
        );
        let mut planned = plan(workspace, Vec::new(), Vec::new());
        coalesce_plan(
            &actual,
            &[
                op(tombstone, ChangeKind::Deletion, Some(new_revision)),
                op(created_record, ChangeKind::Create, Some(new_revision)),
            ],
            &[],
            &BTreeSet::new(),
            &mut planned,
        )
        .unwrap();

        assert_eq!(planned.remote_ops[0].old_revision, Some(old_revision));
        assert_eq!(planned.remote_ops[0].change, ChangeKind::Deletion);
        assert_eq!(planned.remote_ops[1].old_revision, None);
        assert_eq!(planned.remote_ops[1].change, ChangeKind::Create);
        assert_eq!(planned.changes.len(), 2);
        assert!(
            planned
                .changes
                .iter()
                .all(|change| change.new_revision == new_revision)
        );
    }

    #[test]
    fn ordinary_paths_preserve_literal_names_and_stable_nested_identities() {
        let workspace = WorkspaceId::new();
        let root = ItemId::new();
        let revision = OperationId::new();
        let version = VersionId::new();
        let path = OrdinaryPath::new("team/.hfdrive/100% #é.txt".to_owned()).unwrap();
        let mut paths = BTreeMap::new();
        let (file, parents) =
            ordinary_file_record(workspace, root, &path, version, revision, &mut paths).unwrap();
        assert_eq!(parents.len(), 2);
        assert_eq!(parents[0].name, "team");
        assert_eq!(parents[1].name, ".hfdrive");
        assert_eq!(file.parent_id, Some(parents[1].item_id));
        assert_eq!(file.item_id, ordinary_item_id(workspace, &path));

        let mut records = vec![record(root, None, "", None, revision)];
        records.extend(parents);
        records.push(file.clone());
        let existing = view(&records);
        let mut paths = catalog_paths(&existing, root).unwrap();
        let (adopted, new_parents) = ordinary_file_record(
            workspace,
            root,
            &path,
            VersionId::new(),
            OperationId::new(),
            &mut paths,
        )
        .unwrap();
        assert!(new_parents.is_empty());
        assert_eq!(adopted.item_id, file.item_id);

        let conflict = ordinary_file_record(
            workspace,
            root,
            &OrdinaryPath::new("team".to_owned()).unwrap(),
            VersionId::new(),
            OperationId::new(),
            &mut paths,
        )
        .unwrap_err();
        assert!(
            matches!(conflict, OrdinaryPlanError::FileDirectoryConflict(path) if path.as_str() == "team")
        );
        let child = OrdinaryPath::new(format!("{path}/child")).unwrap();
        let conflict = ordinary_file_record(
            workspace,
            root,
            &child,
            VersionId::new(),
            OperationId::new(),
            &mut paths,
        )
        .unwrap_err();
        assert!(
            matches!(conflict, OrdinaryPlanError::FileDirectoryConflict(conflicting) if conflicting == path)
        );
    }

    #[test]
    fn nested_adoption_undeletes_a_tombstoned_parent_before_the_file() {
        let workspace = WorkspaceId::new();
        let root = ItemId::new();
        let parent = ItemId::new();
        let old_revision = OperationId::new();
        let revision = OperationId::new();
        let mut tombstone = record(parent, Some(root), "photos", None, old_revision);
        tombstone.deleted = true;
        tombstone.deletion_operation = Some(old_revision);
        let existing = view(&[record(root, None, "", None, old_revision), tombstone]);
        let mut paths = catalog_paths(&existing, root).unwrap();
        let path = OrdinaryPath::new("photos/cat.jpg".to_owned()).unwrap();
        let (file, parents) = ordinary_file_record(
            workspace,
            root,
            &path,
            VersionId::new(),
            revision,
            &mut paths,
        )
        .unwrap();
        assert_eq!(parents.len(), 1);
        assert!(!parents[0].deleted);
        assert_eq!(parents[0].deletion_operation, None);
        assert_eq!(parents[0].item_revision, revision);
        assert_eq!(file.parent_id, Some(parent));
        let records = [
            record(root, None, "", None, old_revision),
            parents[0].clone(),
            file,
        ];
        CatalogView::new(
            records
                .iter()
                .map(|record| {
                    ItemState::from_record(
                        record,
                        record
                            .content_version_id
                            .map(|_| hfdrive_core::storage::Sha256Digest::of(b"cat")),
                        record.content_version_id.map(|_| 3),
                    )
                    .unwrap()
                })
                .collect(),
        )
        .unwrap();
    }

    #[test]
    fn duplicate_final_items_and_conflicting_versions_are_rejected() {
        let workspace = WorkspaceId::new();
        let root = ItemId::new();
        let item = ItemId::new();
        let revision = OperationId::new();
        let actual = view(&[record(root, None, "", None, revision)]);
        let delta = op(
            record(
                item,
                Some(root),
                "file.bin",
                Some(VersionId::new()),
                revision,
            ),
            ChangeKind::Create,
            None,
        );
        let mut planned = plan(workspace, vec![delta.clone(), delta.clone()], Vec::new());
        assert_eq!(
            coalesce_plan(
                &actual,
                std::slice::from_ref(&delta),
                &[],
                &BTreeSet::new(),
                &mut planned,
            ),
            Err(OrdinaryPlanError::DuplicateItem(item))
        );

        let version = VersionId::new();
        let mut conflicting = planned_version(version);
        conflicting.object.size = 8;
        let mut planned = plan(workspace, Vec::new(), vec![conflicting]);
        let result = coalesce_plan(
            &actual,
            &[],
            &[planned_version(version)],
            &BTreeSet::new(),
            &mut planned,
        );
        assert_eq!(result, Err(OrdinaryPlanError::VersionConflict(version)));
    }
}
