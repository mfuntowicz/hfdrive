//! Reconciliation integration: durable state -> pure core plan -> durable
//! plan records.
//!
//! The pure merge lives in `hfdrive_core::reconcile`; this module prepares its
//! complete inputs and persists its outputs before anything executes:
//!
//! * **base** — the remembered common-base namespace (`common_bases` rows),
//!   sealed at the base commit when the base advances;
//! * **remote** — the committed catalog walked from the current `HEAD`
//!   (authoritative; the bucket tree is never the namespace);
//! * **local** — the durable outbox intents (only content-complete ones join
//!   a planning round).
//!
//! Non-conflict identifiers are supplied by this side ([`RandomIds`]) and the
//! produced local actions/conflicts are persisted before their effects (the
//! update half of a rename pair waits for its durable post-move USN).

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hfdrive_core::catalog::{CatalogReader, CatalogRoot, PageSource};
use hfdrive_core::format::{self, ItemRecord};
use hfdrive_core::ids::{
    ActionId, CommitId, ConnectionId, ItemId, OperationId, VersionId, WorkspaceId,
};
use hfdrive_core::reconcile::{
    CatalogView, ConflictOutcome as CoreConflictOutcome, ConflictRecord as CoreConflict, IdSource,
    ItemState, LocalAction as CoreAction, LocalActionKind as CoreActionKind, LocalIntent,
    LocalOrigin, OrdinalIgnoreCase, PlannedVersion, ReconcileError, ReconcileInput, ReconcileMode,
    ReconcilePlan,
};
use hfdrive_core::storage::Sha256Digest;
use hfdrive_state::ItemKind as StateItemKind;
use hfdrive_state::{
    AccountStore, CommonBaseRecord, ConflictResolution, LocalAction, LocalActionState, OutboxEntry,
    OutboxState,
};
use tokio_util::sync::CancellationToken;

use crate::sync::outbox::{SyncIntent, parse_intent};
use crate::sync::remote::{RemoteError, RemoteOps};

/// Random UUIDv4 action identifiers, persisted before their effects.
pub struct RandomIds;

impl IdSource for RandomIds {
    fn action_id(&mut self) -> ActionId {
        ActionId::new()
    }
}

/// Failure while preparing or persisting a plan. `MissingContext` names what
/// the views lack; plans are never guessed from partial input.
#[derive(Debug, thiserror::Error)]
pub enum PlanError {
    #[error("reconciliation input is incomplete: {0}")]
    MissingContext(String),
    #[error("reconciliation refused the input: {0}")]
    Rejected(String),
    #[error("remote read failed: {0}")]
    Remote(#[from] RemoteError),
    #[error("durable state failed: {0}")]
    State(#[from] hfdrive_state::StateError),
    #[error("remote record violated the managed format")]
    UnsupportedFormat,
}

impl From<ReconcileError> for PlanError {
    fn from(error: ReconcileError) -> Self {
        match error {
            ReconcileError::MissingContext(refs) => PlanError::MissingContext(format!("{refs:?}")),
            other => PlanError::Rejected(format!("{other:?}")),
        }
    }
}

// ---------------------------------------------------------------------------
// Catalog sources
// ---------------------------------------------------------------------------
/// One immutable remote namespace. The commit and its verified catalog root
/// both participate, so neither another connection nor another workspace can
/// reuse a view merely because it names the same commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RemoteViewKey {
    pub connection: ConnectionId,
    pub workspace: WorkspaceId,
    pub commit: CommitId,
    pub catalog_root: CatalogRoot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BaseViewKey {
    connection: ConnectionId,
    workspace: WorkspaceId,
    applied_commit: CommitId,
}

#[derive(Default)]
struct CachedViews {
    base: Option<(BaseViewKey, Arc<CatalogView>)>,
    remote: Option<(RemoteViewKey, Arc<CatalogView>)>,
}

/// Runtime-owned, two-slot cache: one full sealed base and one remote view.
/// Replacement evicts the previous slot; no commit history accumulates here.
/// The async lock covers misses as well as hits, so concurrent callers cannot
/// duplicate a load. Only successful complete views enter the cache.
///
/// HEAD/commit verification, local intent loading, materialization evidence
/// and reconciliation remain per-round work. In particular, the K16 planning
/// overlay must never replace the full base retained here.
#[derive(Default)]
pub struct PlanCache {
    views: tokio::sync::Mutex<CachedViews>,
}

impl PlanCache {
    pub(crate) async fn load<R: RemoteOps>(
        &self,
        state: &AccountStore,
        remote: &R,
        key: RemoteViewKey,
        applied_commit: Option<CommitId>,
        cancel: &CancellationToken,
    ) -> Result<(Arc<CatalogView>, Arc<CatalogView>), PlanError> {
        let base_key = applied_commit.map(|applied_commit| BaseViewKey {
            connection: key.connection,
            workspace: key.workspace,
            applied_commit,
        });
        let mut views = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(RemoteError::Cancelled.into()),
            views = self.views.lock() => views,
        };
        let source = RemoteDigests::new(remote, key.workspace);
        let mut digests = DigestResolver::new(&source, cancel);
        let remote = match &views.remote {
            Some((cached_key, view)) if *cached_key == key => Arc::clone(view),
            _ => {
                views.remote = None;
                let view = Arc::new(
                    build_remote_view(remote, key.catalog_root, &mut digests, cancel).await?,
                );
                views.remote = Some((key, Arc::clone(&view)));
                view
            }
        };
        let base = match base_key {
            Some(base_key) => match &views.base {
                Some((cached_key, view)) if *cached_key == base_key => Arc::clone(view),
                _ => {
                    views.base = None;
                    let view = Arc::new(
                        build_base_view(
                            state,
                            key.connection,
                            Some(base_key.applied_commit),
                            &mut digests,
                        )
                        .await?,
                    );
                    views.base = Some((base_key, Arc::clone(&view)));
                    view
                }
            },
            // A first attach has no sealed local base yet. Only the verified
            // remote root is shared; every non-root remote item reconciles as
            // an addition. Finishing this round seals the adopted remote head.
            None => {
                views.base = None;
                let root = remote
                    .iter()
                    .find(|item| item.parent_id.is_none())
                    .expect("a verified remote view has one root")
                    .clone();
                Arc::new(CatalogView::new(vec![root])?)
            }
        };
        Ok((base, remote))
    }

    /// Populates the base slot with a verified complete remote namespace once
    /// a round's unchanged-HEAD sealing succeeded durably: the caller sealed
    /// `common_bases` at exactly `key.commit`, so the verified remote view
    /// **is** that commit's sealed namespace. The next unchanged round then
    /// reuses this base through [`Self::load`] without rereading a single
    /// sealed row or version.
    ///
    /// What is accepted is provenance, not shape: only the exact complete
    /// remote view this cache verified for `key` may be installed. The
    /// synthetic root-only first-attach base and the ordinary planning
    /// overlay are planning inputs built elsewhere and are always refused,
    /// as is any stale or foreign view — an empty bucket's complete remote
    /// view is root-only yet sealable, precisely because it is the verified
    /// one. A seal naming a commit other than the verified head is refused
    /// too: after publication the committed namespace is not the observed
    /// one, and its base must be rebuilt from the sealed rows. Refusal never
    /// touches a slot and is not fatal — the durable rows remain the base
    /// source.
    pub(crate) async fn seal_base(
        &self,
        key: RemoteViewKey,
        sealed_commit: CommitId,
        verified: &Arc<CatalogView>,
    ) -> Result<(), PlanError> {
        if sealed_commit != key.commit {
            return Err(PlanError::Rejected(
                "the base must be sealed at the verified unchanged HEAD".to_owned(),
            ));
        }
        let mut views = self.views.lock().await;
        match &views.remote {
            Some((cached_key, cached)) if *cached_key == key && Arc::ptr_eq(cached, verified) => {}
            Some(_) | None => {
                return Err(PlanError::Rejected(
                    "only the verified complete remote view may be sealed as the base".to_owned(),
                ));
            }
        }
        views.base = Some((
            BaseViewKey {
                connection: key.connection,
                workspace: key.workspace,
                applied_commit: sealed_commit,
            },
            Arc::clone(verified),
        ));
        Ok(())
    }
}

/// Page source backed by bounded remote metadata reads with a per-cycle
/// content-hash cache. A page whose bytes do not hash to their address is
/// storage corruption and is never returned as valid.
pub struct RemotePages<'a, R: RemoteOps> {
    remote: &'a R,
    cache: HashMap<Sha256Digest, Option<hfdrive_core::format::CatalogPage>>,
    cancel: &'a CancellationToken,
}

impl<'a, R: RemoteOps> RemotePages<'a, R> {
    pub fn new(remote: &'a R, cancel: &'a CancellationToken) -> Self {
        Self {
            remote,
            cache: HashMap::new(),
            cancel,
        }
    }
}

impl<R: RemoteOps> PageSource for RemotePages<'_, R> {
    type Error = RemoteError;

    async fn load(
        &mut self,
        page_id: Sha256Digest,
    ) -> Result<Option<hfdrive_core::format::CatalogPage>, Self::Error> {
        if let Some(cached) = self.cache.get(&page_id) {
            return Ok(cached.clone());
        }
        let record = hfdrive_publication::MetadataRecord::Catalog(page_id);
        let body = tokio::select! {
            biased;
            _ = self.cancel.cancelled() => return Err(RemoteError::Cancelled),
            body = self.remote.read_metadata(record, self.cancel) => body,
        };
        let body = match body {
            Ok(body) => body,
            Err(RemoteError::RemoteContentUnavailable) => {
                self.cache.insert(page_id, None);
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let page = format::from_page_bytes(&body).map_err(|_| RemoteError::InvalidResponse)?;
        let (hash, _) = hfdrive_core::catalog::encode_and_hash(&page)
            .map_err(|_| RemoteError::InvalidResponse)?;
        if hash != page_id {
            return Err(RemoteError::InvalidResponse);
        }
        self.cache.insert(page_id, Some(page.clone()));
        Ok(Some(page))
    }
}

/// The prepared merge inputs.
pub struct PlanSources {
    pub base: Arc<CatalogView>,
    pub remote: Arc<CatalogView>,
    pub intents: Vec<LocalIntent>,
}

/// A planning round's result, already persisted where durability matters.
pub struct PlannedRound {
    pub plan: ReconcilePlan,
    /// Per-outbox-operation planning outcome.
    pub outcomes: Vec<(OperationId, IntentOutcomeKind)>,
    /// Items whose committed remote state must not become the applied local
    /// base yet. An unresolved replacement or a deferred peer update keeps
    /// its previous base record (or base absence) while unrelated work seals.
    pub retain_base: HashSet<ItemId>,
}

/// Where each intent landed. Mirrors the core kinds with a local alias so the
/// controller does not import the whole core surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntentOutcomeKind {
    Published,
    Converged,
    Superseded,
    Conflicted,
    Deferred,
}

impl From<hfdrive_core::reconcile::IntentOutcomeKind> for IntentOutcomeKind {
    fn from(value: hfdrive_core::reconcile::IntentOutcomeKind) -> Self {
        match value {
            hfdrive_core::reconcile::IntentOutcomeKind::Published => Self::Published,
            hfdrive_core::reconcile::IntentOutcomeKind::Converged => Self::Converged,
            hfdrive_core::reconcile::IntentOutcomeKind::Superseded => Self::Superseded,
            hfdrive_core::reconcile::IntentOutcomeKind::Conflicted => Self::Conflicted,
            hfdrive_core::reconcile::IntentOutcomeKind::Deferred => Self::Deferred,
        }
    }
}

/// Genuinely uncaptured content generations retired by a later verified local
/// deletion or by a newer uncaptured content observation of the same item.
/// `SnapshotReady` already owns retained bytes and must finish its normal
/// upload transitions, so absence of `object_ref` alone is not enough.
///
/// The second rule keeps one file's repeated observations from minting
/// concurrent capture operations. A plain `Create` is never superseded by
/// `Content`: its create record may still be the only thing that can add the
/// item to the committed namespace.
pub(crate) fn superseded_uncaptured(entries: &[OutboxEntry]) -> HashSet<OperationId> {
    superseded_uncaptured_sets(entries).0
}

/// The subset of [`superseded_uncaptured`] superseded by a newer uncaptured
/// content observation rather than by a verified deletion. Only these rows
/// are skipped by the round's capture loop: deletion-superseded rows still
/// need their normal durable completion path.
pub(crate) fn superseded_content_uncaptured(entries: &[OutboxEntry]) -> HashSet<OperationId> {
    superseded_uncaptured_sets(entries).1
}

fn superseded_uncaptured_sets(
    entries: &[OutboxEntry],
) -> (HashSet<OperationId>, HashSet<OperationId>) {
    let mut deletions: HashMap<ItemId, u64> = HashMap::new();
    let mut newest_content: HashMap<ItemId, (u64, OperationId)> = HashMap::new();
    let mut uncaptured_creates: HashSet<ItemId> = HashSet::new();
    for entry in entries {
        if entry.state != OutboxState::Complete
            && entry.object_ref.is_none()
            && entry.snapshot_id.is_none()
            && let Ok(intent) = parse_intent(entry)
            && matches!(&intent, SyncIntent::Create { .. })
        {
            uncaptured_creates.insert(intent.item_id());
        }
    }
    for entry in entries {
        if entry.state == OutboxState::Complete {
            continue;
        }
        let Ok(intent) = parse_intent(entry) else {
            continue;
        };
        if matches!(&intent, SyncIntent::Delete { .. }) {
            deletions
                .entry(intent.item_id())
                .and_modify(|generation| *generation = (*generation).max(entry.observed_generation))
                .or_insert(entry.observed_generation);
            continue;
        }
        if entry.object_ref.is_some()
            || entry.snapshot_id.is_some()
            || !matches!(
                &intent,
                SyncIntent::Content { .. } | SyncIntent::MoveAndContent { .. }
            )
        {
            continue;
        }
        let candidate = (entry.observed_generation, entry.operation_id);
        newest_content
            .entry(intent.item_id())
            .and_modify(|newest| *newest = (*newest).max(candidate))
            .or_insert(candidate);
    }
    let mut retired = HashSet::new();
    let mut content_superseded = HashSet::new();
    for entry in entries {
        if entry.state == OutboxState::Complete
            || entry.object_ref.is_some()
            || entry.snapshot_id.is_some()
        {
            continue;
        }
        let Some(intent) = intent_of(entry) else {
            continue;
        };
        if !intent.has_content() {
            continue;
        }
        if uncaptured_creates.contains(&intent.item_id())
            && matches!(
                &intent,
                SyncIntent::Content { .. } | SyncIntent::MoveAndContent { .. }
            )
        {
            content_superseded.insert(entry.operation_id);
            continue;
        }
        if deletions
            .get(&intent.item_id())
            .is_some_and(|generation| *generation > entry.observed_generation)
        {
            retired.insert(entry.operation_id);
            continue;
        }
        if matches!(
            &intent,
            SyncIntent::Content { .. } | SyncIntent::MoveAndContent { .. }
        ) && newest_content
            .get(&intent.item_id())
            .is_some_and(|newest| (entry.observed_generation, entry.operation_id) < *newest)
        {
            content_superseded.insert(entry.operation_id);
        }
    }
    retired.extend(content_superseded.iter().copied());
    (retired, content_superseded)
}

/// Builds the local intents of one planning round from durable outbox entries.
/// Content intents join only when their payload is bound (`object_ref`);
/// metadata-only intents always join. Origin is always `LocalEdit`: intents
/// created from provider-applied materialization never exist (echo
/// suppression), and `Materialized` bookkeeping never publishes.
pub fn build_local_intents(
    entries: &[OutboxEntry],
    base: &CatalogView,
    remote: &CatalogView,
) -> Vec<LocalIntent> {
    let superseded = superseded_uncaptured(entries);
    let mut unbound_content = HashSet::new();
    let mut pending_names = HashMap::new();
    for entry in entries {
        if entry.state == OutboxState::Complete || superseded.contains(&entry.operation_id) {
            continue;
        }
        let Ok(intent) = parse_intent(entry) else {
            continue;
        };
        match &intent {
            SyncIntent::Create { name, .. }
            | SyncIntent::Move { name, .. }
            | SyncIntent::MoveAndContent { name, .. } => {
                pending_names.insert(intent.item_id(), name.clone());
            }
            _ => {}
        }
        if entry.object_ref.is_none() && intent.has_content() {
            unbound_content.insert(intent.item_id());
        }
    }
    let mut intents = Vec::new();
    for entry in entries {
        if entry.state == OutboxState::Complete || superseded.contains(&entry.operation_id) {
            continue;
        }
        let Ok(intent) = parse_intent(entry) else {
            continue;
        };
        // No intent for an item reaches core while any captured content for
        // that item is unbound: an older bound create/edit must not bypass
        // the unresolved replacement or clear its newer dirty generation.
        if unbound_content.contains(&intent.item_id()) {
            continue;
        }
        let needs_content = intent.has_content();
        if needs_content && entry.object_ref.is_none() {
            // Payload not bound yet; this entry joins a later round.
            continue;
        }
        let name = pending_names
            .get(&intent.item_id())
            .map(String::as_str)
            .or_else(|| remote.get(intent.item_id()).map(|item| item.name.as_str()))
            .or_else(|| base.get(intent.item_id()).map(|item| item.name.as_str()))
            .unwrap_or_default();
        if let Some(local) = intent.to_local_intent(
            entry.operation_id,
            LocalOrigin::LocalEdit,
            entry.observed_generation,
            name,
            entry.object_ref.as_ref(),
        ) {
            intents.push(local);
        }
    }
    // One item's newest observed generation must apply last: the merged local
    // state is that file's latest content, so a stale capture can never
    // republish over the content that superseded it. Generations order only
    // **within** their own item, and a subtree's intents stay ahead of the
    // deletion that would tombstone them (a child's move out before its
    // former parent's deletion). A stable topological merge over those two
    // constraint families preserves the observed cross-item order as the
    // tiebreak and reverses neither constraint.
    let n = intents.len();
    let mut after: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut degree = vec![0usize; n];
    // Per-item: each generation precedes the next.
    let mut slots: HashMap<ItemId, Vec<usize>> = HashMap::new();
    for (index, intent) in intents.iter().enumerate() {
        slots.entry(intent.item_id).or_default().push(index);
    }
    for indices in slots.values() {
        if indices.len() < 2 {
            continue;
        }
        let mut ordered = indices.clone();
        ordered.sort_by_key(|&index| {
            let create_first = !matches!(
                intents[index].change,
                hfdrive_core::reconcile::LocalChange::Create { .. }
            );
            (create_first, intents[index].observed_generation, index)
        });
        for pair in ordered.windows(2) {
            if !after[pair[0]].contains(&pair[1]) {
                after[pair[0]].push(pair[1]);
                degree[pair[1]] += 1;
            }
        }
    }
    // Namespace: a deletion of an ancestor tombstones its subtree, so every
    // intent of a descendant (a captured child, a child move out) applies
    // before that deletion. Each intent's ancestry is walked exactly once
    // against an index of deleted ancestors — deleting N sibling files never
    // costs N(N-1) repeated walks — and ordinary file deletions can never
    // appear in another intent's ancestor chain at all.
    let mut deleted_ancestors: HashMap<ItemId, Vec<usize>> = HashMap::new();
    for (j, deletion) in intents.iter().enumerate() {
        if matches!(
            deletion.change,
            hfdrive_core::reconcile::LocalChange::Delete
        ) {
            deleted_ancestors
                .entry(deletion.item_id)
                .or_default()
                .push(j);
        }
    }
    if !deleted_ancestors.is_empty() {
        // The latest local parent claim for each item is independent of the
        // ancestry walk. Index it once: looking it up by scanning every intent
        // for every sibling (including the known root) made even a delete-free
        // round quadratic. With no deletions there are no namespace edges to
        // add, so skip the walks entirely.
        let mut local_parents: HashMap<ItemId, Option<ItemId>> = HashMap::new();
        for intent in &intents {
            match &intent.change {
                hfdrive_core::reconcile::LocalChange::Create { parent_id, .. }
                | hfdrive_core::reconcile::LocalChange::Move { parent_id, .. }
                | hfdrive_core::reconcile::LocalChange::MoveAndContent { parent_id, .. } => {
                    local_parents.insert(intent.item_id, Some(*parent_id));
                }
                _ => {}
            }
        }
        let root = base.root_id().or_else(|| remote.root_id());
        for (i, other) in intents.iter().enumerate() {
            let mut seen = std::collections::HashSet::new();
            let mut item = other.item_id;
            while seen.insert(item) {
                if root == Some(item) {
                    break;
                }
                // Core applies local intents to the sealed base: dependencies
                // derive from that local application namespace (the base chain
                // first, then the intents' own parent claims), never from a
                // peer's remote move the local application has not adopted.
                let Some(parent) = base
                    .get(item)
                    .and_then(|state| state.parent_id)
                    .or_else(|| local_parents.get(&item).copied().flatten())
                    .or_else(|| remote.get(item).and_then(|state| state.parent_id))
                else {
                    break;
                };
                item = parent;
                // A deletion of this strict ancestor — never this intent itself —
                // applies after every intent of the subtree beneath it.
                if let Some(deletions) = deleted_ancestors.get(&item) {
                    for &j in deletions {
                        if i != j && !after[i].contains(&j) {
                            after[i].push(j);
                            degree[j] += 1;
                        }
                    }
                }
            }
        }
    }
    // Stable topological merge: the observed order is the tiebreak.
    use std::cmp::Reverse;
    use std::collections::BinaryHeap;
    let mut ready: BinaryHeap<Reverse<usize>> = (0..n)
        .filter(|&index| degree[index] == 0)
        .map(Reverse)
        .collect();
    let mut merged = Vec::with_capacity(n);
    while let Some(Reverse(index)) = ready.pop() {
        merged.push(intents[index].clone());
        for &next in &after[index] {
            degree[next] -= 1;
            if degree[next] == 0 {
                ready.push(Reverse(next));
            }
        }
    }
    if merged.len() != n {
        // These constraint families cannot cycle; never drop work if one
        // ever appears — the observed order is the safe fallback.
        return intents;
    }
    merged
}

/// Assembles only the sealed namespace of the applied base commit.
pub async fn build_base_view<D: DigestSource>(
    state: &AccountStore,
    connection: ConnectionId,
    commit: Option<CommitId>,
    digests: &mut DigestResolver<'_, D>,
) -> Result<CatalogView, PlanError> {
    let commit =
        commit.ok_or_else(|| PlanError::MissingContext("applied common-base commit".to_owned()))?;
    let rows = state.list_common_bases(connection, commit).await?;
    let mut items = Vec::with_capacity(rows.len());
    for row in &rows {
        let record = format::from_item_record_bytes(row.item_json.as_bytes())
            .map_err(|_| PlanError::UnsupportedFormat)?;
        let (sha256, size) = digests.resolve(&record).await?;
        items.push(ItemState::from_record(&record, sha256, size)?);
    }
    Ok(CatalogView::new(items)?)
}

/// Included generation-zero items are materialization candidates only if
/// their registry path is actually missing. Present items retain their
/// base until local discovery can observe them; unreadable paths fail closed.
pub(crate) async fn missing_materializations(
    state: &AccountStore,
    connection: ConnectionId,
    root: &Path,
) -> Result<HashSet<ItemId>, PlanError> {
    let mut missing = HashSet::new();
    for item in state.unmaterialized_items(connection).await? {
        if item.parent_id.is_none()
            || crate::sync::observe::excluded_here(state, connection, item.item_id).await
        {
            continue;
        }
        let path = crate::sync::controller::registry_path(state, connection, item.item_id)
            .await
            .ok_or_else(|| PlanError::MissingContext("materialization item path".to_owned()))?;
        match std::fs::symlink_metadata(root.join(path)) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                missing.insert(item.item_id);
            }
            Err(_) => {
                return Err(PlanError::MissingContext(
                    "materialization path is unreadable".to_owned(),
                ));
            }
        }
    }
    Ok(missing)
}

/// Builds a planning-only base that treats missing selected items as not yet
/// materialized. Removing their descendants preserves parent closure, even if
/// a descendant still has older observation evidence. The sealed common-base
/// rows are untouched; the unchanged remote view then plans guarded creates.
pub(crate) fn materialization_base(
    base: Arc<CatalogView>,
    mut missing: HashSet<ItemId>,
) -> Result<Arc<CatalogView>, PlanError> {
    if missing.is_empty() {
        return Ok(base);
    }
    if let Some(root) = base.root_id() {
        missing.remove(&root);
    }
    missing.retain(|item| base.contains(*item));
    if missing.is_empty() {
        return Ok(base);
    }
    let mut children: HashMap<ItemId, Vec<ItemId>> = HashMap::new();
    for item in base.iter() {
        if let Some(parent) = item.parent_id {
            children.entry(parent).or_default().push(item.item_id);
        }
    }
    let mut pending: Vec<_> = missing.iter().copied().collect();
    while let Some(parent) = pending.pop() {
        if let Some(descendants) = children.get(&parent) {
            for &child in descendants {
                if missing.insert(child) {
                    pending.push(child);
                }
            }
        }
    }
    Ok(Arc::new(CatalogView::new(
        base.iter()
            .filter(|item| !missing.contains(&item.item_id))
            .cloned()
            .collect(),
    )?))
}

/// One committed candidate item together with the components that were not
/// proven by a local operation and must remain at the sealed local base.
pub(crate) struct RecoveredCandidateItem {
    pub state: ItemState,
    pub preserve_base_content: bool,
    pub preserve_base_location: bool,
    /// The observed local parent/name and operation when the committed
    /// conflict name has not been applied in Explorer yet. For an existing
    /// item this is the actual post-move source, not its sealed old path.
    pub observed_location: Option<(Option<ItemId>, String, OperationId)>,
    /// A preserved conflict copy has no previous registry row of its own.
    /// Resolve its physical source through the original item's observed (or
    /// sealed) location instead of pretending the copy was already renamed.
    pub observed_source: Option<(ItemId, OperationId)>,
    /// A locally deleted directory removed its whole previous Explorer
    /// subtree. Peer-surviving children must therefore be materialized anew
    /// at their committed recovery paths, not overlaid beneath the deleted
    /// parent as though they were still physically present.
    pub clear_previous_subtree: bool,
}

/// Overlays only locally proven candidate components onto the previous applied
/// base for this planning round. A metadata-only move recovers its new location
/// but keeps the previous content base; a content-only edit recovers its bound
/// content but keeps the previous location. Peer changes in the same candidate
/// therefore still produce their guarded Explorer actions before the base can
/// apply. When a committed conflict name is not applied yet, the observed
/// intent location supplies the local parent/name: a first-time create has no
/// previous row, while an existing move uses its actual post-move location
/// rather than the sealed old path. Captured content remains bound. This is
/// not a durable seal.
pub(crate) fn recovered_candidate_base(
    base: Arc<CatalogView>,
    recovered: &HashMap<ItemId, RecoveredCandidateItem>,
) -> Result<Arc<CatalogView>, PlanError> {
    if recovered.is_empty() {
        return Ok(base);
    }
    let mut items: HashMap<ItemId, ItemState> = base
        .iter()
        .map(|item| (item.item_id, item.clone()))
        .collect();
    for (item, recovery) in recovered {
        let mut state = recovery.state.clone();
        let preserve_content = recovery.preserve_base_content
            && !state.deleted
            && state.kind == format::ItemKind::File;
        let previous = base.get(*item);
        if preserve_content && previous.is_none() {
            return Err(PlanError::MissingContext(format!(
                "the previous local content base for recovered item {item} is missing"
            )));
        }
        if preserve_content {
            let previous = previous.expect("content preservation has a previous base");
            state.content_version_id = previous.content_version_id;
            state.content_operation = previous.content_operation;
            state.content_sha256 = previous.content_sha256;
            state.content_size = previous.content_size;
        }
        if recovery.preserve_base_location {
            let source_location = recovery.observed_source.and_then(|(source, operation)| {
                let source_recovery = recovered.get(&source);
                source_recovery
                    .and_then(|source| source.observed_location.clone())
                    .or_else(|| {
                        base.get(source)
                            .map(|previous| (previous.parent_id, previous.name.clone(), operation))
                    })
                    .or_else(|| {
                        source_recovery
                            .filter(|source| !source.preserve_base_location)
                            .map(|source| {
                                (source.state.parent_id, source.state.name.clone(), operation)
                            })
                    })
            });
            if let Some((parent, name, operation)) = recovery
                .observed_location
                .as_ref()
                .cloned()
                .or(source_location)
            {
                // A conflict may commit the captured move under another name.
                // Explorer is nevertheless still at the observed move target,
                // not at the sealed pre-move path; bind the guarded conflict
                // rename from that real location for both creates and existing
                // catalogued items.
                state.parent_id = parent;
                state.name = name;
                state.location_operation = operation;
            } else if let Some(previous) = previous {
                state.parent_id = previous.parent_id;
                state.name = previous.name.clone();
                state.location_operation = previous.location_operation;
            } else {
                return Err(PlanError::MissingContext(format!(
                    "the observed local location for recovered create {item} is missing"
                )));
            }
            if preserve_content {
                state.item_revision = previous
                    .expect("content preservation has a base")
                    .item_revision;
            }
        }
        items.insert(*item, state);
    }
    // The physical original file is now represented by its preserved conflict
    // copy at the old path. Remove the original item from this temporary base
    // so the peer winner is created at that path after the copy's guarded
    // rename, rather than forming an impossible duplicate live sibling.
    for recovery in recovered.values() {
        if let Some((source, _)) = recovery.observed_source {
            items.remove(&source);
        }
    }
    // A directory delete is an observation of physical absence for every
    // descendant that remained beneath it after recovery. Build ancestry from
    // the overlaid tree: a child whose committed move carried it out of the
    // deleted directory is still present in Explorer and must keep its item
    // identity rather than being recreated as a foreign occupant.
    let mut children: HashMap<ItemId, Vec<ItemId>> = HashMap::new();
    for item in items.values() {
        if let Some(parent) = item.parent_id {
            children.entry(parent).or_default().push(item.item_id);
        }
    }
    for (root, recovery) in recovered {
        if !recovery.clear_previous_subtree {
            continue;
        }
        let mut pending = children.get(root).cloned().unwrap_or_default();
        while let Some(item) = pending.pop() {
            items.remove(&item);
            if let Some(descendants) = children.get(&item) {
                pending.extend(descendants.iter().copied());
            }
        }
    }
    Ok(Arc::new(CatalogView::new(items.into_values().collect())?))
}

/// Walks the committed remote catalog into a complete namespace view.
pub async fn build_remote_view<R: RemoteOps>(
    remote: &R,
    root: CatalogRoot,
    digests: &mut DigestResolver<'_, RemoteDigests<'_, R>>,
    cancel: &CancellationToken,
) -> Result<CatalogView, PlanError> {
    let mut pages = RemotePages::new(remote, cancel);
    let mut reader = CatalogReader::new(&mut pages, root);
    let mut records: Vec<ItemRecord> = Vec::new();
    {
        let mut collect =
            |key: String, value: format::IndexValue| match format::parse_index_key(&key)
                .map_err(hfdrive_core::catalog::CatalogError::Format)?
            {
                format::IndexKey::Item { item_id } => match value {
                    format::IndexValue::Item(item) if item.item_id == item_id => {
                        records.push(item);
                        Ok(())
                    }
                    _ => Err(hfdrive_core::catalog::CatalogError::Invariant(
                        "item key/value mismatch",
                    )),
                },
                _ => Ok(()),
            };
        reader
            .scan_prefix("i/", &mut collect)
            .await
            .map_err(|error| match error {
                hfdrive_core::catalog::CatalogError::Storage(error) => PlanError::Remote(error),
                _ => PlanError::UnsupportedFormat,
            })?;
    }
    let mut items = Vec::with_capacity(records.len());
    for record in &records {
        let (sha256, size) = digests.resolve(record).await?;
        items.push(ItemState::from_record(record, sha256, size)?);
    }
    Ok(CatalogView::new(items)?)
}

/// Resolves a file record's content digest/size from the remote version
/// records (bounded reads; cached by immutable version for the planning cycle).
/// Tombstones retain their binding; content-less records resolve to `None`.
pub struct DigestResolver<'a, D: DigestSource> {
    remote: &'a D,
    cancel: &'a CancellationToken,
    cache: HashMap<hfdrive_core::ids::VersionId, (Sha256Digest, u64)>,
}

/// Narrow read seam so the resolver works against any remote boundary.
pub trait DigestSource: Send + Sync {
    fn version_digest(
        &self,
        version: hfdrive_core::ids::VersionId,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<(Sha256Digest, u64), RemoteError>> + Send;
}

impl<'a, D: DigestSource> DigestResolver<'a, D> {
    pub fn new(remote: &'a D, cancel: &'a CancellationToken) -> Self {
        Self {
            remote,
            cancel,
            cache: HashMap::new(),
        }
    }

    pub async fn resolve(
        &mut self,
        record: &ItemRecord,
    ) -> Result<(Option<Sha256Digest>, Option<u64>), PlanError> {
        let Some(version) = record.content_version_id else {
            return Ok((None, None));
        };
        let (sha256, size) = match self.cache.get(&version) {
            Some(cached) => *cached,
            None => {
                let binding = self.remote.version_digest(version, self.cancel).await?;
                self.cache.insert(version, binding);
                binding
            }
        };
        Ok((Some(sha256), Some(size)))
    }
}

// ---------------------------------------------------------------------------
// Planning round
// ---------------------------------------------------------------------------

/// Runs one pure reconciliation round. Plan records are persisted separately
/// ([`persist_plan_records`]) once the caller has bound the local file
/// identity/generation/USN expectations.
pub async fn plan_round(
    state: &AccountStore,
    connection: ConnectionId,
    workspace: hfdrive_core::ids::WorkspaceId,
    mode: ReconcileMode,
    sources: &PlanSources,
) -> Result<PlannedRound, PlanError> {
    let _ = (state, connection);
    let input = ReconcileInput {
        workspace_id: workspace,
        mode,
        base: &sources.base,
        local: &sources.intents,
        remote: &sources.remote,
        ntfs: &OrdinalIgnoreCase,
    };
    let mut ids = RandomIds;
    let plan = hfdrive_core::reconcile::reconcile(&input, &mut ids)?;
    let outcomes = plan
        .intents
        .iter()
        .map(|outcome| (outcome.operation_id, outcome.outcome.into()))
        .collect();
    Ok(PlannedRound {
        plan,
        outcomes,
        retain_base: HashSet::new(),
    })
}

/// One local action's expected local file facts, resolved against the live
/// filesystem at persist time. `None` expectations are never faked as
/// matches.
pub struct ActionFacts {
    pub source_path: Option<PathBuf>,
    pub target_path: Option<PathBuf>,
    pub expected_file_id: Option<String>,
    pub expected_generation: Option<u64>,
    pub expected_usn: Option<u64>,
}

/// Startup classifies every interrupted row before the executor runs any of
/// them. A winner create must therefore wait for its unfinished vacating
/// rename here too; classifying it against the still-resident loser would
/// otherwise turn the winner into a fresh local creation.
pub(crate) fn recovery_waits_for_vacating_rename(
    action: &LocalAction,
    actions: &VecDeque<LocalAction>,
) -> bool {
    if action.kind != hfdrive_state::LocalActionKind::CreatePlaceholder {
        return false;
    }
    let Some(target) = action.target_path.as_deref() else {
        return false;
    };
    actions.iter().any(|rename| {
        rename.kind == hfdrive_state::LocalActionKind::Rename
            && matches!(
                rename.state,
                hfdrive_state::LocalActionState::Pending
                    | hfdrive_state::LocalActionState::InProgress
            )
            && rename
                .source_path
                .as_deref()
                .is_some_and(|source| target.starts_with(source))
    })
}

/// Restores the path dependencies that the durable replay sort cannot express.
/// Equal-timestamp rows are grouped creates before renames, but a conflict-copy
/// rename must vacate its source before the peer create claims that exact path.
/// Likewise, an old-path child deletion must run before its parent directory
/// carries the child to a new location. Only the dependent row moves; every
/// unrelated replay position remains stable.
pub(crate) fn order_replay_dependencies(actions: &mut VecDeque<LocalAction>) {
    let mut index = 0;
    while index < actions.len() {
        if actions[index].kind == hfdrive_state::LocalActionKind::CreatePlaceholder {
            let target = actions[index].target_path.as_deref();
            let vacating = target.and_then(|target| {
                actions
                    .iter()
                    .enumerate()
                    .skip(index + 1)
                    .find_map(|(position, action)| {
                        if action.kind != hfdrive_state::LocalActionKind::Rename {
                            return None;
                        }
                        let source = action.source_path.as_deref()?;
                        target.starts_with(source).then_some(position)
                    })
            });
            if let Some(position) = vacating {
                let rename = actions
                    .remove(position)
                    .expect("the discovered vacating rename index is valid");
                actions.insert(index, rename);
            }
        }
        index += 1;
    }

    let mut index = 0;
    while index < actions.len() {
        let directory_rename = actions[index].kind == hfdrive_state::LocalActionKind::Rename
            && actions[index].old_version.is_none()
            && actions[index].new_version.is_none();
        if directory_rename {
            let source = actions[index].source_path.as_deref();
            let child_delete = source.and_then(|rename_source| {
                actions
                    .iter()
                    .enumerate()
                    .skip(index + 1)
                    .find_map(|(position, action)| {
                        if action.kind != hfdrive_state::LocalActionKind::DeletePlaceholder {
                            return None;
                        }
                        let source = action.source_path.as_deref()?;
                        (source != rename_source && source.starts_with(rename_source))
                            .then_some(position)
                    })
            });
            if let Some(position) = child_delete {
                let delete = actions
                    .remove(position)
                    .expect("the discovered child deletion index is valid");
                actions.insert(index, delete);
                index += 1;
                continue;
            }
        }
        index += 1;
    }
}

/// The order one plan's local actions are persisted in. Core emits creates in
/// item-id order, which can put a child placeholder before the parent that
/// must host it, so the create slots are refilled parents-first (bound target
/// path depth, then the plan's own order). Non-create actions keep their exact
/// slots except that a rename moves ahead of a create targeting the path it
/// vacates. Item identity, action identity and conflict semantics are
/// untouched; parents-first insertion also means any interrupted persistence
/// keeps an ancestry-closed prefix and each parent's durable creation
/// timestamp covers its children's.
///
/// The depth is the whole bound target path: `facts` resolves each action's
/// target over the complete reconciled namespace, so a create under an
/// ancestor without an action of its own (an implicitly moved directory)
/// still counts every level instead of stopping at that ancestor. A create
/// whose target path could not be bound cannot prove its depth and sorts
/// after the proven ones.
fn persistence_order<'a>(
    actions: &'a [CoreAction],
    facts: &HashMap<ActionId, ActionFacts>,
) -> Vec<&'a CoreAction> {
    let mut order: Vec<&CoreAction> = actions.iter().collect();
    let slots: Vec<usize> = (0..actions.len())
        .filter(|&index| actions[index].action == CoreActionKind::CreatePlaceholder)
        .collect();
    let mut creates: Vec<(usize, usize)> = slots
        .iter()
        .map(|&index| {
            let depth = facts
                .get(&actions[index].action_id)
                .and_then(|bound| bound.target_path.as_deref())
                .map_or(usize::MAX, |path| path.components().count());
            (depth, index)
        })
        .collect();
    creates.sort();
    for (slot, (_, index)) in slots.into_iter().zip(creates) {
        order[slot] = &actions[index];
    }
    if !order
        .iter()
        .any(|action| action.action == CoreActionKind::Rename)
    {
        return order;
    }
    // A recovered conflict can create the peer at the exact path that the
    // local conflict rename must vacate. Core groups creates before renames,
    // but executing that order would preserve the local occupant as a third
    // item. Pull only the vacating rename ahead of that create; all unrelated
    // actions and the parents-first create order stay stable.
    let mut index = 0;
    while index < order.len() {
        if order[index].action == CoreActionKind::CreatePlaceholder {
            let target = facts
                .get(&order[index].action_id)
                .and_then(|bound| bound.target_path.as_deref());
            let vacating = target.and_then(|target| {
                order
                    .iter()
                    .enumerate()
                    .skip(index + 1)
                    .find_map(|(position, action)| {
                        if action.action != CoreActionKind::Rename {
                            return None;
                        }
                        let source = facts
                            .get(&action.action_id)
                            .and_then(|bound| bound.source_path.as_deref())?;
                        (target.starts_with(source)).then_some(position)
                    })
            });
            if let Some(position) = vacating {
                let rename = order.remove(position);
                order.insert(index, rename);
            }
        }
        index += 1;
    }
    // A peer deletion beneath a directory's old name must run before a
    // directory rename carries that child to the new name. Otherwise the
    // delete's old-source absence looks satisfied and Explorer retains a file
    // whose catalog record is tombstoned. Updates and creates still follow the
    // directory move below; only old-source deletions get this edge.
    let mut index = 0;
    while index < order.len() {
        if order[index].action == CoreActionKind::Rename
            && order[index]
                .target
                .as_ref()
                .is_some_and(|target| target.kind == format::ItemKind::Directory)
        {
            let rename_source = facts
                .get(&order[index].action_id)
                .and_then(|bound| bound.source_path.as_deref());
            let child_delete = rename_source.and_then(|rename_source| {
                order
                    .iter()
                    .enumerate()
                    .skip(index + 1)
                    .find_map(|(position, action)| {
                        if action.action != CoreActionKind::DeletePlaceholder {
                            return None;
                        }
                        let source = facts
                            .get(&action.action_id)
                            .and_then(|bound| bound.source_path.as_deref())?;
                        (source != rename_source && source.starts_with(rename_source))
                            .then_some(position)
                    })
            });
            if let Some(position) = child_delete {
                let delete = order.remove(position);
                order.insert(index, delete);
                // The delete now occupies this slot. Revisit the following
                // directory rename so several deleted children keep their
                // original relative order and all precede the move.
                index += 1;
                continue;
            }
        }
        index += 1;
    }
    // A combined file Resolve is journaled as a rename followed by its
    // content update. Directory command moves have the same explicit edge
    // for every child action: the child is bound in the physical source
    // directory, then executed after the parent carries it to the target.
    // Pull only the later rename that the current action depends on; all
    // unrelated action order remains stable.
    let mut index = 0;
    while index < order.len() {
        if order[index].action == CoreActionKind::Rename {
            index += 1;
            continue;
        }
        if order[index].action == CoreActionKind::DeletePlaceholder {
            // Its source is the pre-move namespace. The pass above scheduled
            // any old-path child deletion before the directory carries it.
            index += 1;
            continue;
        }
        let dependency = order
            .iter()
            .enumerate()
            .skip(index + 1)
            .find_map(|(position, rename)| {
                if rename.action != CoreActionKind::Rename {
                    return None;
                }
                if rename.item_id == order[index].item_id
                    && order[index].action == CoreActionKind::UpdatePlaceholder
                {
                    return Some(position);
                }
                if rename
                    .target
                    .as_ref()
                    .is_none_or(|target| target.kind != format::ItemKind::Directory)
                {
                    return None;
                }
                let rename_facts = facts.get(&rename.action_id)?;
                let action_facts = facts.get(&order[index].action_id)?;
                let beneath_rename = |path: &Path| {
                    rename_facts
                        .source_path
                        .as_deref()
                        .is_some_and(|source| path.starts_with(source))
                        || rename_facts
                            .target_path
                            .as_deref()
                            .is_some_and(|target| path.starts_with(target))
                };
                [&action_facts.source_path, &action_facts.target_path]
                    .into_iter()
                    .flatten()
                    .any(|path| beneath_rename(path))
                    .then_some(position)
            });
        if let Some(position) = dependency {
            let rename = order.remove(position);
            order.insert(index, rename);
        } else {
            index += 1;
        }
    }
    order
}

/// One keep-both content conflict whose losing local capture is transferred
/// physically to its preserved copy. The generated rename's guarded source is
/// the contested item's live file, so its guard binds that item's observation.
pub(crate) struct CaptureTransfer {
    /// The preserved conflict copy that owns the moved capture.
    pub copy: ItemId,
    /// The contested item whose observation guards the physical file.
    pub original: ItemId,
    /// The captured operation whose journaled evidence binds the guarded
    /// move: the physical file must still be exactly that capture.
    pub operation: OperationId,
}

struct CaptureTransferEdit {
    copy: ItemId,
    original: ItemId,
    expected: ItemState,
    copy_target: ItemState,
    winner: ItemState,
    alias: Option<String>,
    pre_transfer_version: Option<VersionId>,
    operation: OperationId,
}

/// Resolves the inline version the captured file carried before its transfer.
/// The sealed capture base remains authoritative after planning overlays the
/// captured content version for recovery; a plain create has no base and its
/// pending conversion already carries the captured version.
pub(crate) fn capture_pre_transfer_version(
    capture: &OutboxEntry,
    original: ItemId,
    captured_version: VersionId,
) -> Result<Option<VersionId>, PlanError> {
    match capture.base_json.as_ref() {
        Some(base_json) => {
            let base = format::from_item_record_bytes(base_json.as_bytes())
                .map_err(|_| PlanError::UnsupportedFormat)?;
            if base.item_id != original {
                return Err(PlanError::UnsupportedFormat);
            }
            Ok(base.content_version_id)
        }
        None => Ok(Some(captured_version)),
    }
}

/// A losing local capture **is** the contested item's resident file. Core's
/// in-place `UpdatePlaceholder` would replace those bytes — and its
/// `VERIFY_IN_SYNC` replacement guard can never pass the capture's deliberate
/// pending not-in-sync stamp, so the action would refuse and loop forever.
/// Replace that pair with the guarded move of the capture to its
/// conflict-copy identity **before** the peer winner is materialized at the
/// vacated path: every user byte travels with the file, the publication mark
/// converts the moved placeholder to the copy owner's identity, and the
/// winner's placeholder is created under the same strict guards.
///
/// The transfer is admitted only for a **captured** local content operation
/// whose bound payload is exactly the resident claim: an enqueue-only command
/// (Restore/Resolve) whose planned state is not the disk content keeps core's
/// normal materialization, and its bytes are never moved without a capture
/// journal. The move's action identity is deterministic and shared with the
/// recovery path (see `stabilize_recovered_action_ids`), so a resumed round
/// reuses the applied receipt instead of binding a second rename.
pub(crate) fn transfer_losing_captures(
    plan: &mut ReconcilePlan,
    captured: &[OutboxEntry],
) -> Result<Vec<CaptureTransfer>, PlanError> {
    let mut transfers = Vec::new();
    let mut removals: Vec<usize> = Vec::new();
    let mut additions: Vec<CoreAction> = Vec::new();
    let mut edits: Vec<CaptureTransferEdit> = Vec::new();
    for conflict in &plan.conflicts {
        if conflict.outcome != CoreConflictOutcome::KeepBoth {
            continue;
        }
        let Some(copy) = conflict.preserved_item_id else {
            continue;
        };
        if copy == conflict.item_id {
            continue;
        }
        let Some(update_index) = plan.local_actions.iter().position(|action| {
            action.item_id == conflict.item_id
                && action.action == CoreActionKind::UpdatePlaceholder
                && action.local_alias.is_none()
        }) else {
            continue;
        };
        let Some(create_index) = plan.local_actions.iter().position(|action| {
            action.item_id == copy
                && action.action == CoreActionKind::CreatePlaceholder
                && action.local_alias.is_none()
        }) else {
            continue;
        };
        let update = &plan.local_actions[update_index];
        let create = &plan.local_actions[create_index];
        let (Some(expected), Some(copy_target), Some(winner)) = (
            update.expected.as_ref(),
            create.target.as_ref(),
            update.target.as_ref(),
        ) else {
            continue;
        };
        // The resident object carries exactly the preserved claim's payload:
        // the local capture is the conflict loser. Anything else keeps core's
        // in-place replacement.
        if expected.content_version_id != copy_target.content_version_id
            || expected.content_sha256 != copy_target.content_sha256
            || expected.content_size != copy_target.content_size
        {
            continue;
        }
        // The preserved claim must be a captured local content operation with
        // that exact bound payload. Planned states are not disk: an
        // enqueue-only command (Restore/Resolve) whose expected state is not
        // the file's captured bytes keeps core's materialization and never
        // moves bytes that carry no capture journal.
        let Some(capture) = captured.iter().find(|entry| {
            entry.object_ref.is_some()
                && entry.item_id == Some(conflict.item_id)
                && parse_intent(entry).is_ok_and(|intent| {
                    intent.pending_content().is_some_and(|content| {
                        VersionId::from_uuid(content.version_id).ok() == expected.content_version_id
                    })
                })
                && entry.object_ref.as_ref().is_some_and(|object| {
                    Some(object.sha256) == expected.content_sha256
                        && Some(object.size) == expected.content_size
                })
        }) else {
            continue;
        };
        let Some(captured_version) = expected.content_version_id else {
            continue;
        };
        removals.push(update_index);
        if let Some(preserve_index) = plan.local_actions.iter().position(|action| {
            action.item_id == conflict.item_id && action.action == CoreActionKind::PreserveDirty
        }) {
            // The guarded move preserves the bytes physically; an in-place
            // replacement's recovery copy is not needed.
            removals.push(preserve_index);
        }
        removals.push(create_index);
        // Startup must compare the moved object's inline identity with the
        // sealed pre-transfer base, not the captured content version overlaid
        // by this plan or a later recovery plan.
        let pre_transfer_version =
            capture_pre_transfer_version(capture, conflict.item_id, captured_version)?;
        edits.push(CaptureTransferEdit {
            copy,
            original: conflict.item_id,
            expected: expected.clone(),
            copy_target: copy_target.clone(),
            winner: winner.clone(),
            alias: create.local_alias.clone(),
            pre_transfer_version,
            operation: capture.operation_id,
        });
        transfers.push(CaptureTransfer {
            copy,
            original: conflict.item_id,
            operation: capture.operation_id,
        });
    }
    for CaptureTransferEdit {
        copy,
        original,
        expected,
        copy_target,
        winner,
        alias,
        pre_transfer_version,
        operation,
    } in edits
    {
        // The physical file becomes the preserved copy at the contested
        // item's current location and moves to the conflict name; the winner
        // is materialized at the vacated path afterwards.
        let mut physical = expected.clone();
        physical.item_id = copy;
        let preserved_version = expected
            .content_version_id
            .map(|version| version.as_bytes().to_vec())
            .unwrap_or_default();
        physical.content_version_id = pre_transfer_version;
        additions.push(CoreAction {
            // The exact identity `stabilize_recovered_action_ids` derives for
            // this transfer's recovery rebuild: one durable rename row, reused
            // across the initial move and any recovery.
            action_id: ActionId::from_uuid(uuid::Uuid::new_v5(
                plan.workspace_id.as_uuid(),
                &[
                    operation.as_bytes().as_slice(),
                    copy.as_bytes().as_slice(),
                    b"rename",
                    preserved_version.as_slice(),
                ]
                .concat(),
            ))
            .map_err(|_| PlanError::UnsupportedFormat)?,
            item_id: copy,
            action: CoreActionKind::Rename,
            expected: Some(physical),
            target: Some(copy_target),
            local_alias: None,
        });
        additions.push(CoreAction {
            action_id: ActionId::new(),
            item_id: original,
            action: CoreActionKind::CreatePlaceholder,
            expected: None,
            target: Some(winner),
            local_alias: alias,
        });
    }
    removals.sort_unstable();
    removals.dedup();
    for index in removals.into_iter().rev() {
        plan.local_actions.remove(index);
    }
    plan.local_actions.extend(additions);
    Ok(transfers)
}

/// Resolves the actual inline identity a physical capture transfer carried
/// before its rename. The durable conflict binds the original item to the
/// preserved copy named by the action; the capture's sealed base supplies its
/// unchanged pre-transfer version. This remains available after the winner's
/// create-target registry row replaces the original item's current version.
pub(crate) async fn capture_transfer_identity(
    state: &AccountStore,
    connection: ConnectionId,
    action: &LocalAction,
) -> Result<Option<(ItemId, VersionId)>, PlanError> {
    if action.kind != hfdrive_state::LocalActionKind::Rename {
        return Ok(None);
    }
    let (Some(old_version), Some(new_version)) = (action.old_version, action.new_version) else {
        return Ok(None);
    };
    let conflicts = state.list_conflicts(connection).await?;
    for entry in state.list_active_outbox(connection, u32::MAX).await? {
        // The durable rename itself proves the capture transfer was admitted;
        // identity recovery does not need to re-prove its object binding.
        let Ok(intent) = parse_intent(&entry) else {
            continue;
        };
        let Some(content) = intent.pending_content() else {
            continue;
        };
        if VersionId::from_uuid(content.version_id).ok() != Some(new_version) {
            continue;
        }
        let original = intent.item_id();
        let base_version = capture_pre_transfer_version(&entry, original, new_version)?;
        if base_version != Some(old_version) {
            continue;
        }
        for conflict in conflicts
            .iter()
            .filter(|conflict| conflict.item_id == original)
        {
            let Some(copy) = conflict
                .revisions_json
                .get("preserved_item_id")
                .and_then(|value| value.as_str())
                .and_then(|value| value.parse::<ItemId>().ok())
            else {
                continue;
            };
            if Some(copy) == action.item_id {
                return Ok(Some((original, old_version)));
            }
        }
    }
    Ok(None)
}

/// The durable update half of a combined rename/content transition. Its ID is
/// derived from the rename so the executor can reconstruct the pair without
/// another planning-only identifier or a second command operation.
pub(crate) fn post_rename_update_id(rename: ActionId) -> Result<ActionId, PlanError> {
    ActionId::from_uuid(uuid::Uuid::new_v5(rename.as_uuid(), b":post-rename-update"))
        .map_err(|_| PlanError::UnsupportedFormat)
}

/// Finds the rename whose destination is the update's entire local path. The
/// update is deliberately not journaled with a pre-move USN: only the rename
/// executor can prove and persist the post-move change evidence.
fn combined_rename_for_update<'a>(
    plan: &'a ReconcilePlan,
    update: &CoreAction,
    facts: &HashMap<ActionId, ActionFacts>,
) -> Option<&'a CoreAction> {
    if update.action != CoreActionKind::UpdatePlaceholder {
        return None;
    }
    plan.local_actions.iter().find(|rename| {
        rename.item_id == update.item_id
            && rename.action == CoreActionKind::Rename
            && facts.get(&rename.action_id).is_some_and(|rename_facts| {
                facts.get(&update.action_id).is_some_and(|update_facts| {
                    rename_facts.source_path != rename_facts.target_path
                        && update_facts.source_path == rename_facts.target_path
                        && update_facts.target_path == rename_facts.target_path
                })
            })
    })
}

/// Persists every independently runnable local action and every conflict
/// record before its effect. `facts` binds each action to the caller-observed
/// local file identity/generation/USN. A combined rename/update journals the
/// rename now; the rename executor journals its update with the proven
/// post-move USN before that update's effect.
pub async fn persist_plan_records(
    state: &AccountStore,
    connection: ConnectionId,
    plan: &ReconcilePlan,
    facts: &HashMap<ActionId, ActionFacts>,
) -> Result<(), PlanError> {
    // Completed command actions are durable evidence too. In particular, a
    // converged command can apply and then fail while adopting HEAD evidence;
    // its retry must reuse the deterministic action ID rather than inserting
    // a second row merely because the first is no longer pending. Resolve
    // those IDs by point query instead of scanning completed action history.
    let mut known = state.pending_local_actions(connection).await?;
    // Parents before children: see `persistence_order`.
    for action in persistence_order(&plan.local_actions, facts) {
        let paired_rename = combined_rename_for_update(plan, action, facts);
        let action_id = match paired_rename {
            Some(rename) => post_rename_update_id(rename.action_id)?,
            None => action.action_id,
        };
        let bound = facts.get(&action.action_id);
        let kind = map_action_kind(action.action);
        let old_version = action
            .expected
            .as_ref()
            .and_then(|item| item.content_version_id);
        let new_version = action
            .target
            .as_ref()
            .and_then(|item| item.content_version_id);
        let row = LocalAction {
            connection_id: connection,
            action_id,
            item_id: Some(action.item_id),
            kind,
            expected_file_id: bound.and_then(|f| f.expected_file_id.clone()),
            expected_generation: bound.and_then(|f| f.expected_generation),
            expected_usn: bound.and_then(|f| f.expected_usn),
            old_version,
            new_version,
            source_path: bound.and_then(|f| f.source_path.clone()),
            target_path: bound.and_then(|f| f.target_path.clone()),
            recovery_path: None,
            state: LocalActionState::Pending,
        };
        let mut existing = known.iter().position(|known| known.action_id == action_id);
        if existing.is_none()
            && let Some(record) = state.local_action(connection, action_id).await?
        {
            known.push(record);
            existing = Some(known.len() - 1);
        }
        if let Some(index) = existing {
            let completed = &known[index];
            if completed.item_id != row.item_id
                || completed.kind != row.kind
                || completed.old_version != row.old_version
                || completed.new_version != row.new_version
                || completed.source_path != row.source_path
                || completed.target_path != row.target_path
            {
                return Err(PlanError::Rejected(format!(
                    "deterministic local action {action_id} names a different transition"
                )));
            }
            // Retain the original guard and completion evidence, never bless
            // newly observed drift with a replacement row under the same ID.
            continue;
        }
        // A retry of a non-deterministic core action must likewise retain an
        // unfinished equivalent guard rather than blessing fresh file facts.
        if known.iter().any(|known| {
            matches!(
                known.state,
                LocalActionState::Pending | LocalActionState::InProgress
            ) && known.item_id == row.item_id
                && known.kind == row.kind
                && known.old_version == row.old_version
                && known.new_version == row.new_version
                && known.source_path == row.source_path
                && known.target_path == row.target_path
        }) {
            continue;
        }
        if paired_rename.is_some() {
            // The rename persists this row with the actual destination USN
            // immediately after its filesystem effect and before the update.
            // Journaling the planning-time `None` USN would either strand
            // startup recovery or tempt the live executor to ignore an edit.
            continue;
        }
        let recorded = state.record_local_action(row).await?;
        known.push(recorded);
    }
    // G04: every create action's target item metadata is durable **before**
    // any effect runs. A `CreatePlaceholder` resolves its registry item (kind
    // and the bound version's size) at execution time, so the verified target
    // view/plan must already carry it — never a lookup that only succeeds
    // after `advance_base` runs later in the round. Rename/update targets are
    // not persisted here: their registry rows must keep the pre-move facts
    // until the guarded local action actually applied.
    persist_target_records(state, connection, plan).await?;
    for conflict in &plan.conflicts {
        state
            .record_conflict(to_state_conflict(connection, conflict))
            .await?;
    }
    Ok(())
}

/// Persists the registry records of every planned `CreatePlaceholder`
/// action's **target** state from the verified plan, before any effect runs.
/// The target states are exactly the reconciled records the plan
/// materializes; the registry row shape is the same one [`registry_item`]
/// builds for a committed record, so a later `advance_base` write of the same
/// record is an identical-row skip in the state layer rather than a second
/// rewrite.
pub async fn persist_target_records(
    state: &AccountStore,
    connection: ConnectionId,
    plan: &ReconcilePlan,
) -> Result<(), PlanError> {
    let mut rows = Vec::new();
    for action in &plan.local_actions {
        if action.action != hfdrive_core::reconcile::LocalActionKind::CreatePlaceholder {
            continue;
        }
        let Some(target) = action.target.as_ref() else {
            continue;
        };
        if rows
            .iter()
            .any(|row: &hfdrive_state::ItemRecord| row.item_id == target.item_id)
        {
            continue;
        }
        rows.push(target_registry_item(connection, target, &plan.versions));
    }
    // One worker command and one transaction; identical rows are not
    // rewritten by the state layer.
    state.upsert_items(rows).await?;
    Ok(())
}

/// The durable registry entry for one planned target state, with the payload
/// identity of its bound version (`modified_at` is display-only and never
/// part of identity).
pub fn target_registry_item(
    connection: ConnectionId,
    target: &ItemState,
    versions: &[PlannedVersion],
) -> hfdrive_state::ItemRecord {
    let record = target.to_record();
    let modified_at = record
        .content_version_id
        .and_then(|version| {
            versions
                .iter()
                .find(|planned| planned.version_id == version)
        })
        .map(|planned| planned.display.modified_at.clone());
    registry_item(
        connection,
        &record,
        target.content_sha256,
        target.content_size,
        modified_at,
    )
}

fn map_action_kind(
    kind: hfdrive_core::reconcile::LocalActionKind,
) -> hfdrive_state::LocalActionKind {
    match kind {
        hfdrive_core::reconcile::LocalActionKind::PreserveDirty => {
            hfdrive_state::LocalActionKind::Other
        }
        hfdrive_core::reconcile::LocalActionKind::CreatePlaceholder => {
            hfdrive_state::LocalActionKind::CreatePlaceholder
        }
        hfdrive_core::reconcile::LocalActionKind::Rename => hfdrive_state::LocalActionKind::Rename,
        hfdrive_core::reconcile::LocalActionKind::UpdatePlaceholder => {
            hfdrive_state::LocalActionKind::UpdatePlaceholder
        }
        hfdrive_core::reconcile::LocalActionKind::DeletePlaceholder => {
            hfdrive_state::LocalActionKind::DeletePlaceholder
        }
    }
}

fn to_state_conflict(
    connection: ConnectionId,
    conflict: &CoreConflict,
) -> hfdrive_state::ConflictRecord {
    hfdrive_state::ConflictRecord {
        connection_id: connection,
        conflict_id: conflict.conflict_id,
        item_id: conflict.item_id,
        competing_ops: conflict.competing_operations.clone(),
        revisions_json: serde_json::json!({
            "kind": conflict.kind.tag(),
            "sides": conflict.sides.iter().map(|side| serde_json::json!({
                "operation_id": side.operation_id.to_string(),
                "parent_id": side.parent_id.map(|id| id.to_string()),
                "name": side.name,
                "content_version_id": side.content_version_id.map(|id| id.to_string()),
            })).collect::<Vec<_>>(),
            "preserved_item_id": conflict.preserved_item_id.map(|id| id.to_string()),
            "preserved_version_id": conflict.preserved_version_id.map(|id| id.to_string()),
        }),
        original_names: conflict
            .sides
            .iter()
            .map(|side| side.name.clone())
            .collect(),
        resolution_state: ConflictResolution::Unresolved,
        detected_at_ms: None,
    }
}

/// Maps the item registry entry to the state model kind.
pub fn state_kind(kind: hfdrive_core::format::ItemKind) -> StateItemKind {
    match kind {
        hfdrive_core::format::ItemKind::File => StateItemKind::File,
        hfdrive_core::format::ItemKind::Directory => StateItemKind::Directory,
    }
}

/// Seeds or advances the remembered common-base namespace with one commit's
/// item records. One worker command and one transaction: every record lands
/// or none does.
pub async fn record_common_bases(
    state: &AccountStore,
    connection: ConnectionId,
    commit: CommitId,
    records: &[ItemRecord],
) -> Result<(), PlanError> {
    let mut rows = Vec::with_capacity(records.len());
    for record in records {
        let item_json = String::from_utf8(
            format::to_item_record_bytes(record).map_err(|_| PlanError::UnsupportedFormat)?,
        )
        .map_err(|_| PlanError::UnsupportedFormat)?;
        rows.push(CommonBaseRecord {
            connection_id: connection,
            item_id: record.item_id,
            commit_id: commit,
            item_json,
        });
    }
    // One worker command and one transaction for the whole sealed namespace;
    // the per-row write flags are a diagnostic only — success is the completed
    // batch command, never a per-row flag.
    let written = state.put_common_bases(rows).await?;
    debug_assert_eq!(
        written.len(),
        records.len(),
        "one flag is reported per requested record"
    );
    Ok(())
}

/// The durable item registry entry for one applied/pending item. `modified_at`
/// is display-only metadata from the bound version record (RFC 3339 UTC, whole
/// seconds); it never participates in identity.
pub fn registry_item(
    connection: ConnectionId,
    record: &ItemRecord,
    digest: Option<Sha256Digest>,
    size: Option<u64>,
    modified_at: Option<String>,
) -> hfdrive_state::ItemRecord {
    hfdrive_state::ItemRecord {
        connection_id: connection,
        item_id: record.item_id,
        parent_id: record.parent_id,
        name: record.name.clone(),
        name_key: String::from_utf8(hfdrive_core::names::collision_key(&record.name))
            .expect("collision keys are UTF-8"),
        kind: state_kind(record.kind),
        revision: record.item_revision,
        content_version_id: record.content_version_id,
        deleted: record.deleted,
        metadata_json: serde_json::json!({
            "sha256": digest.map(|d| d.to_string()),
            "size": size,
            "modified_at": modified_at,
            "content_operation": record.content_operation.to_string(),
            "location_operation": record.location_operation.to_string(),
            "deletion_operation": record.deletion_operation.map(|d| d.to_string()),
        }),
    }
}

/// Parses a registry row back into the canonical item record shape. The
/// revision/operation provenance is reconstructed from `metadata_json`.
pub fn registry_record(item: &hfdrive_state::ItemRecord) -> Option<ItemRecord> {
    let content_operation = item
        .metadata_json
        .get("content_operation")
        .and_then(|v| v.as_str())
        .and_then(|v| v.parse().ok())?;
    let location_operation = item
        .metadata_json
        .get("location_operation")
        .and_then(|v| v.as_str())
        .and_then(|v| v.parse().ok())?;
    let deletion_operation = item
        .metadata_json
        .get("deletion_operation")
        .and_then(|v| v.as_str())
        .and_then(|v| v.parse().ok());
    Some(ItemRecord {
        item_id: item.item_id,
        parent_id: item.parent_id,
        name: item.name.clone(),
        kind: match item.kind {
            StateItemKind::File => hfdrive_core::format::ItemKind::File,
            StateItemKind::Directory => hfdrive_core::format::ItemKind::Directory,
        },
        item_revision: item.revision,
        content_version_id: item.content_version_id,
        deleted: item.deleted,
        content_operation,
        location_operation,
        deletion_operation,
    })
}

/// Parses the cached digest/size of a registry row.
pub fn registry_digest(item: &hfdrive_state::ItemRecord) -> (Option<Sha256Digest>, Option<u64>) {
    let sha256 = item
        .metadata_json
        .get("sha256")
        .and_then(|v| v.as_str())
        .and_then(|v| v.parse().ok());
    let size = item.metadata_json.get("size").and_then(|v| v.as_u64());
    (sha256, size)
}

/// The intent family of one outbox entry, for the controller's dispatch.
pub fn intent_of(entry: &OutboxEntry) -> Option<SyncIntent> {
    parse_intent(entry).ok()
}

/// Every pending entry's item, used to bind planning outcomes back to
/// outbox rows.
pub fn entry_item(entry: &OutboxEntry) -> Option<ItemId> {
    entry
        .item_id
        .or_else(|| intent_of(entry).map(|intent| intent.item_id()))
}

/// Whether an outbox entry is content-complete and eligible for planning.
pub fn ready_to_plan(entry: &OutboxEntry) -> bool {
    if entry.state == OutboxState::Complete {
        return false;
    }
    match intent_of(entry) {
        Some(intent) => !intent.has_content() || entry.object_ref.is_some(),
        None => false,
    }
}

/// A `DigestSource` implementation over the remote boundary, bound to one
/// connection's workspace. The returned record must prove the requested
/// identity itself: a body naming another version or another workspace is a
/// different payload binding (or foreign storage) and never resolves this
/// request.
pub struct RemoteDigests<'a, R: RemoteOps> {
    remote: &'a R,
    workspace: WorkspaceId,
}

impl<'a, R: RemoteOps> RemoteDigests<'a, R> {
    pub fn new(remote: &'a R, workspace: WorkspaceId) -> Self {
        Self { remote, workspace }
    }
}

impl<R: RemoteOps> DigestSource for RemoteDigests<'_, R> {
    async fn version_digest(
        &self,
        version: hfdrive_core::ids::VersionId,
        cancel: &CancellationToken,
    ) -> Result<(Sha256Digest, u64), RemoteError> {
        let record = hfdrive_publication::MetadataRecord::Version(version);
        let body = self.remote.read_metadata(record, cancel).await?;
        let version_record =
            format::from_version_bytes(&body).map_err(|_| RemoteError::InvalidResponse)?;
        if version_record.workspace_id != self.workspace || version_record.version_id != version {
            return Err(RemoteError::InvalidResponse);
        }
        Ok((version_record.sha256, version_record.size))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_intents_wait_for_unbound_create_payload() {
        use crate::sync::outbox::{IntentKind, PendingContent};
        use hfdrive_core::ids::{UploadId, VersionId};
        use hfdrive_core::storage::{ObjectRef, PayloadKey, XetFileId};

        let connection_id = ConnectionId::new();
        let item_id = ItemId::new();
        let pending = PendingContent {
            upload_id: *UploadId::new().as_uuid(),
            version_id: *VersionId::new().as_uuid(),
            modified_at: "2026-12-03T22:10:00Z".to_owned(),
        };
        let object = ObjectRef {
            key: PayloadKey::new(UploadId::new()),
            sha256: Sha256Digest::from_bytes([7; 32]),
            size: 44,
            xet_file_id: XetFileId::new("ab".repeat(32)).unwrap(),
        };
        let entry = |intent: SyncIntent, state, object_ref: Option<ObjectRef>| OutboxEntry {
            connection_id,
            operation_id: OperationId::new(),
            item_id: Some(intent.item_id()),
            base_commit: None,
            base_json: None,
            observed_generation: 1,
            intent_json: serde_json::to_value(&intent).unwrap(),
            state,
            snapshot_id: None,
            object_ref,
            candidate_commit: None,
            candidate_head_json: None,
            expected_etag: None,
            retry_class: hfdrive_state::RetryClass::None,
            next_attempt_at_ms: None,
        };
        let create = SyncIntent::Create {
            item_id: *item_id.as_uuid(),
            parent_id: *ItemId::new().as_uuid(),
            name: "explorer-to-hub.txt".to_owned(),
            kind: IntentKind::File,
            content: Some(pending.clone()),
        };
        let content = SyncIntent::Content {
            item_id: *item_id.as_uuid(),
            content: pending,
        };
        let delete = SyncIntent::Delete {
            item_id: *item_id.as_uuid(),
        };
        let mut entries = vec![
            entry(create, OutboxState::SnapshotReady, None),
            entry(content, OutboxState::PayloadReady, Some(object.clone())),
            entry(delete, OutboxState::Observed, None),
        ];
        let base = CatalogView::default();
        let remote = CatalogView::default();

        assert!(build_local_intents(&entries, &base, &remote).is_empty());

        entries[0].state = OutboxState::PayloadReady;
        entries[0].object_ref = Some(object);
        let intents = build_local_intents(&entries, &base, &remote);
        assert_eq!(intents.len(), 3);
        assert!(intents.iter().any(|intent| matches!(
            &intent.change,
            hfdrive_core::reconcile::LocalChange::Content { content } if content.display.name == "explorer-to-hub.txt"
        )));
    }

    #[test]
    fn later_verified_deletion_supersedes_only_older_uncaptured_content() {
        use crate::sync::outbox::PendingContent;
        use hfdrive_core::ids::{UploadId, VersionId};

        let connection_id = ConnectionId::new();
        let item_id = ItemId::new();
        let entry = |intent: SyncIntent, generation| OutboxEntry {
            connection_id,
            operation_id: OperationId::new(),
            item_id: Some(intent.item_id()),
            base_commit: None,
            base_json: None,
            observed_generation: generation,
            intent_json: serde_json::to_value(&intent).unwrap(),
            state: OutboxState::Observed,
            snapshot_id: None,
            object_ref: None,
            candidate_commit: None,
            candidate_head_json: None,
            expected_etag: None,
            retry_class: hfdrive_state::RetryClass::None,
            next_attempt_at_ms: None,
        };
        let content = SyncIntent::Content {
            item_id: *item_id.as_uuid(),
            content: PendingContent {
                upload_id: *UploadId::new().as_uuid(),
                version_id: *VersionId::new().as_uuid(),
                modified_at: "2026-12-04T00:00:00Z".to_owned(),
            },
        };
        let edited = entry(content.clone(), 1);
        let edit_operation = edited.operation_id;
        let deleted = entry(
            SyncIntent::Delete {
                item_id: *item_id.as_uuid(),
            },
            2,
        );
        let delete_operation = deleted.operation_id;
        let entries = vec![edited, deleted];
        assert_eq!(
            superseded_uncaptured(&entries),
            HashSet::from([edit_operation])
        );
        let intents =
            build_local_intents(&entries, &CatalogView::default(), &CatalogView::default());
        assert_eq!(intents.len(), 1);
        assert_eq!(intents[0].operation_id, delete_operation);
        assert!(matches!(
            &intents[0].change,
            hfdrive_core::reconcile::LocalChange::Delete
        ));

        let mut staged = entry(content.clone(), 1);
        staged.state = OutboxState::SnapshotReady;
        staged.snapshot_id = Some(hfdrive_core::ids::SnapshotId::new());
        let staged_delete = entry(
            SyncIntent::Delete {
                item_id: *item_id.as_uuid(),
            },
            2,
        );
        assert!(
            superseded_uncaptured(&[staged, staged_delete]).is_empty(),
            "a durable staged capture must finish upload before the delete plans"
        );

        let unavailable = vec![entry(content, 1)];
        assert!(superseded_uncaptured(&unavailable).is_empty());
        assert!(
            build_local_intents(
                &unavailable,
                &CatalogView::default(),
                &CatalogView::default(),
            )
            .is_empty(),
            "an unavailable source without verified deletion stays blocked"
        );
    }

    #[test]
    fn uncaptured_create_defers_content_until_the_create_is_captured() {
        use crate::sync::outbox::{IntentKind, PendingContent};
        use hfdrive_core::ids::{UploadId, VersionId};

        let connection_id = ConnectionId::new();
        let item_id = ItemId::new();
        let entry = |intent: SyncIntent, generation| OutboxEntry {
            connection_id,
            operation_id: OperationId::new(),
            item_id: Some(intent.item_id()),
            base_commit: None,
            base_json: None,
            observed_generation: generation,
            intent_json: serde_json::to_value(&intent).unwrap(),
            state: OutboxState::Observed,
            snapshot_id: None,
            object_ref: None,
            candidate_commit: None,
            candidate_head_json: None,
            expected_etag: None,
            retry_class: hfdrive_state::RetryClass::None,
            next_attempt_at_ms: None,
        };
        let pending = || PendingContent {
            upload_id: *UploadId::new().as_uuid(),
            version_id: *VersionId::new().as_uuid(),
            modified_at: "2026-12-04T00:00:00Z".to_owned(),
        };
        let older = entry(
            SyncIntent::Content {
                item_id: *item_id.as_uuid(),
                content: pending(),
            },
            1,
        );
        let newer = entry(
            SyncIntent::Content {
                item_id: *item_id.as_uuid(),
                content: pending(),
            },
            2,
        );
        let create = entry(
            SyncIntent::Create {
                item_id: *item_id.as_uuid(),
                parent_id: *ItemId::new().as_uuid(),
                name: "new.txt".to_owned(),
                kind: IntentKind::File,
                content: Some(pending()),
            },
            1,
        );
        let superseded = superseded_uncaptured(&[older.clone(), newer.clone(), create.clone()]);
        assert_eq!(
            superseded,
            HashSet::from([older.operation_id, newer.operation_id]),
            "content waits for the create that must enter the namespace first"
        );
        assert!(
            !superseded.contains(&create.operation_id),
            "a plain create is not replaced by later content observations"
        );

        let mut staged = older;
        staged.snapshot_id = Some(hfdrive_core::ids::SnapshotId::new());
        assert!(
            superseded_uncaptured(&[staged, newer]).is_empty(),
            "a durable staged capture still owns its exact bytes"
        );
    }

    #[test]
    fn local_child_capture_and_move_precede_former_parent_deletion() {
        use crate::sync::outbox::PendingContent;
        use hfdrive_core::ids::{UploadId, VersionId};
        use hfdrive_core::storage::{ObjectRef, PayloadKey, XetFileId};

        let connection_id = ConnectionId::new();
        let root_id = ItemId::new();
        let former_parent = ItemId::new();
        let child = ItemId::new();
        let revision = OperationId::new();
        let root = dir_state(root_id, None, "");
        let former = dir_state(former_parent, Some(root_id), "former");
        let base_child = ItemState::from_record(
            &ItemRecord {
                item_id: child,
                parent_id: Some(former_parent),
                name: "child.txt".to_owned(),
                kind: format::ItemKind::File,
                item_revision: revision,
                content_version_id: Some(VersionId::new()),
                deleted: false,
                content_operation: revision,
                location_operation: revision,
                deletion_operation: None,
            },
            Some(Sha256Digest::of(b"before")),
            Some(6),
        )
        .unwrap();
        // The peer moved the child out remotely. Local dependency ordering
        // must still use the sealed base, where the delete's target is its
        // former parent, rather than losing that dependency to the peer move.
        let peer_moved = ItemState {
            parent_id: Some(root_id),
            name: "peer-moved.txt".to_owned(),
            ..base_child.clone()
        };
        let base = CatalogView::new(vec![root.clone(), former.clone(), base_child]).unwrap();
        let remote = CatalogView::new(vec![root, former, peer_moved]).unwrap();
        let entry = |intent: SyncIntent, generation, object_ref| OutboxEntry {
            connection_id,
            operation_id: OperationId::new(),
            item_id: Some(intent.item_id()),
            base_commit: None,
            base_json: None,
            observed_generation: generation,
            intent_json: serde_json::to_value(&intent).unwrap(),
            state: OutboxState::PayloadReady,
            snapshot_id: None,
            object_ref,
            candidate_commit: None,
            candidate_head_json: None,
            expected_etag: None,
            retry_class: hfdrive_state::RetryClass::None,
            next_attempt_at_ms: None,
        };
        let object = ObjectRef {
            key: PayloadKey::new(UploadId::new()),
            sha256: Sha256Digest::of(b"parked"),
            size: 6,
            xet_file_id: XetFileId::new("cd".repeat(32)).unwrap(),
        };
        // Deliberately present the most dangerous observed order: the child
        // move, then its former parent's deletion, then the older capture.
        let moved = entry(
            SyncIntent::Move {
                item_id: *child.as_uuid(),
                parent_id: *root_id.as_uuid(),
                name: "local-moved.txt".to_owned(),
            },
            3,
            None,
        );
        let move_operation = moved.operation_id;
        let deleted = entry(
            SyncIntent::Delete {
                item_id: *former_parent.as_uuid(),
            },
            2,
            None,
        );
        let delete_operation = deleted.operation_id;
        let captured = entry(
            SyncIntent::Content {
                item_id: *child.as_uuid(),
                content: PendingContent {
                    upload_id: *UploadId::new().as_uuid(),
                    version_id: *VersionId::new().as_uuid(),
                    modified_at: "2026-12-07T00:00:00Z".to_owned(),
                },
            },
            1,
            Some(object),
        );
        let capture_operation = captured.operation_id;

        let intents = build_local_intents(&[moved, deleted, captured], &base, &remote);
        let position = |operation| {
            intents
                .iter()
                .position(|intent| intent.operation_id == operation)
                .unwrap()
        };
        let capture = position(capture_operation);
        let relocation = position(move_operation);
        let deletion = position(delete_operation);
        assert!(
            capture < relocation,
            "the older capture applies before the child's newer move"
        );
        assert!(
            relocation < deletion,
            "the child moves out before its former parent is deleted"
        );
        assert!(
            capture < deletion,
            "the parked child capture is not tombstoned before it applies"
        );
    }

    #[test]
    fn recovered_move_keeps_previous_content_at_its_new_location() {
        let root_id = ItemId::new();
        let item_id = ItemId::new();
        let old_version = hfdrive_core::ids::VersionId::new();
        let peer_version = hfdrive_core::ids::VersionId::new();
        let old_content = OperationId::new();
        let peer_content = OperationId::new();
        let local_move = OperationId::new();
        let root = dir_state(root_id, None, "");
        let previous = ItemState::from_record(
            &ItemRecord {
                item_id,
                parent_id: Some(root_id),
                name: "before.txt".to_owned(),
                kind: format::ItemKind::File,
                item_revision: old_content,
                content_version_id: Some(old_version),
                deleted: false,
                content_operation: old_content,
                location_operation: old_content,
                deletion_operation: None,
            },
            Some(Sha256Digest::of(b"before")),
            Some(6),
        )
        .unwrap();
        let candidate = ItemState {
            name: "after.txt".to_owned(),
            item_revision: local_move,
            content_version_id: Some(peer_version),
            content_operation: peer_content,
            location_operation: local_move,
            content_sha256: Some(Sha256Digest::of(b"peer")),
            content_size: Some(4),
            ..previous.clone()
        };
        let base = Arc::new(CatalogView::new(vec![root, previous.clone()]).unwrap());
        let recovered = HashMap::from([(
            item_id,
            RecoveredCandidateItem {
                state: candidate,
                preserve_base_content: true,
                preserve_base_location: false,
                observed_location: None,
                observed_source: None,
                clear_previous_subtree: false,
            },
        )]);
        let overlaid = recovered_candidate_base(base, &recovered).unwrap();
        let state = overlaid.get(item_id).unwrap();
        assert_eq!(state.name, "after.txt");
        assert_eq!(state.location_operation, local_move);
        assert_eq!(state.content_version_id, Some(old_version));
        assert_eq!(state.content_operation, old_content);
        assert_eq!(state.content_sha256, previous.content_sha256);
        assert_eq!(state.content_size, previous.content_size);
    }

    #[test]
    fn recovered_content_edit_keeps_sealed_location_for_peer_rename() {
        let root_id = ItemId::new();
        let item_id = ItemId::new();
        let old_revision = OperationId::new();
        let local_content = OperationId::new();
        let peer_location = OperationId::new();
        let old_version = hfdrive_core::ids::VersionId::new();
        let local_version = hfdrive_core::ids::VersionId::new();
        let previous = ItemState::from_record(
            &ItemRecord {
                item_id,
                parent_id: Some(root_id),
                name: "before.txt".to_owned(),
                kind: format::ItemKind::File,
                item_revision: old_revision,
                content_version_id: Some(old_version),
                deleted: false,
                content_operation: old_revision,
                location_operation: old_revision,
                deletion_operation: None,
            },
            Some(Sha256Digest::of(b"before")),
            Some(6),
        )
        .unwrap();
        let candidate = ItemState {
            parent_id: previous.parent_id,
            name: "peer-name.txt".to_owned(),
            item_revision: local_content,
            content_version_id: Some(local_version),
            content_operation: local_content,
            location_operation: peer_location,
            content_sha256: Some(Sha256Digest::of(b"local edit")),
            content_size: Some(10),
            ..previous.clone()
        };
        let base = Arc::new(
            CatalogView::new(vec![dir_state(root_id, None, ""), previous.clone()]).unwrap(),
        );
        let recovered = HashMap::from([(
            item_id,
            RecoveredCandidateItem {
                state: candidate,
                preserve_base_content: false,
                preserve_base_location: true,
                observed_location: None,
                observed_source: None,
                clear_previous_subtree: false,
            },
        )]);

        let overlaid = recovered_candidate_base(base, &recovered).unwrap();
        let state = overlaid.get(item_id).unwrap();
        assert_eq!(state.name, "before.txt");
        assert_eq!(state.location_operation, old_revision);
        assert_eq!(state.content_version_id, Some(local_version));
        assert_eq!(state.content_operation, local_content);
        assert_eq!(state.content_sha256, Some(Sha256Digest::of(b"local edit")));
    }

    #[test]
    fn recovered_losing_content_edit_transfers_physical_file_to_conflict_copy() {
        let root_id = ItemId::new();
        let original = ItemId::new();
        let copy = ItemId::new();
        let old_operation = OperationId::new();
        let local_operation = OperationId::new();
        let peer_operation = OperationId::new();
        let old_version = hfdrive_core::ids::VersionId::new();
        let local_version = hfdrive_core::ids::VersionId::new();
        let peer_version = hfdrive_core::ids::VersionId::new();
        let previous = ItemState::from_record(
            &ItemRecord {
                item_id: original,
                parent_id: Some(root_id),
                name: "same.txt".to_owned(),
                kind: format::ItemKind::File,
                item_revision: old_operation,
                content_version_id: Some(old_version),
                deleted: false,
                content_operation: old_operation,
                location_operation: old_operation,
                deletion_operation: None,
            },
            Some(Sha256Digest::of(b"old")),
            Some(3),
        )
        .unwrap();
        let winner = ItemState {
            item_revision: peer_operation,
            content_version_id: Some(peer_version),
            content_operation: peer_operation,
            content_sha256: Some(Sha256Digest::of(b"peer")),
            content_size: Some(4),
            ..previous.clone()
        };
        let preserved = ItemState {
            item_id: copy,
            name: "same (conflict 01234567).txt".to_owned(),
            item_revision: local_operation,
            content_version_id: Some(local_version),
            content_operation: local_operation,
            location_operation: local_operation,
            content_sha256: Some(Sha256Digest::of(b"local")),
            content_size: Some(5),
            ..previous.clone()
        };
        let base =
            Arc::new(CatalogView::new(vec![dir_state(root_id, None, ""), previous]).unwrap());
        let recovered = HashMap::from([
            (
                original,
                RecoveredCandidateItem {
                    state: winner,
                    preserve_base_content: true,
                    preserve_base_location: true,
                    observed_location: None,
                    observed_source: None,
                    clear_previous_subtree: false,
                },
            ),
            (
                copy,
                RecoveredCandidateItem {
                    state: preserved,
                    preserve_base_content: false,
                    preserve_base_location: true,
                    observed_location: None,
                    observed_source: Some((original, local_operation)),
                    clear_previous_subtree: false,
                },
            ),
        ]);
        let overlaid = recovered_candidate_base(base, &recovered).unwrap();
        assert!(overlaid.get(original).is_none());
        let copy_state = overlaid.get(copy).unwrap();
        assert_eq!(copy_state.name, "same.txt");
        assert_eq!(copy_state.content_version_id, Some(local_version));
    }

    #[test]
    fn recovered_directory_delete_removes_previous_subtree_for_peer_survivors() {
        let root_id = ItemId::new();
        let directory = ItemId::new();
        let child = ItemId::new();
        let revision = OperationId::new();
        let delete = OperationId::new();
        let root = dir_state(root_id, None, "");
        let parent = dir_state(directory, Some(root_id), "folder");
        let child_state = ItemState::from_record(
            &ItemRecord {
                item_id: child,
                parent_id: Some(directory),
                name: "child.txt".to_owned(),
                kind: format::ItemKind::File,
                item_revision: revision,
                content_version_id: Some(hfdrive_core::ids::VersionId::new()),
                deleted: false,
                content_operation: revision,
                location_operation: revision,
                deletion_operation: None,
            },
            Some(Sha256Digest::of(b"child")),
            Some(5),
        )
        .unwrap();
        let base = Arc::new(CatalogView::new(vec![root, parent.clone(), child_state]).unwrap());
        let mut deleted = parent;
        deleted.deleted = true;
        deleted.deletion_operation = Some(delete);
        deleted.item_revision = delete;
        let recovered = HashMap::from([(
            directory,
            RecoveredCandidateItem {
                state: deleted,
                preserve_base_content: false,
                preserve_base_location: false,
                observed_location: None,
                observed_source: None,
                clear_previous_subtree: true,
            },
        )]);
        let overlaid = recovered_candidate_base(base, &recovered).unwrap();
        assert!(overlaid.get(directory).unwrap().deleted);
        assert!(overlaid.get(child).is_none());
    }

    #[test]
    fn recovered_directory_delete_keeps_child_proven_to_have_moved_out() {
        let root_id = ItemId::new();
        let directory = ItemId::new();
        let child = ItemId::new();
        let revision = OperationId::new();
        let delete = OperationId::new();
        let moved = OperationId::new();
        let old_version = hfdrive_core::ids::VersionId::new();
        let peer_version = hfdrive_core::ids::VersionId::new();
        let root = dir_state(root_id, None, "");
        let parent = dir_state(directory, Some(root_id), "folder");
        let previous_child = ItemState::from_record(
            &ItemRecord {
                item_id: child,
                parent_id: Some(directory),
                name: "child.txt".to_owned(),
                kind: format::ItemKind::File,
                item_revision: revision,
                content_version_id: Some(old_version),
                deleted: false,
                content_operation: revision,
                location_operation: revision,
                deletion_operation: None,
            },
            Some(Sha256Digest::of(b"old child")),
            Some(9),
        )
        .unwrap();
        let base =
            Arc::new(CatalogView::new(vec![root, parent.clone(), previous_child.clone()]).unwrap());
        let mut deleted = parent;
        deleted.deleted = true;
        deleted.deletion_operation = Some(delete);
        deleted.item_revision = delete;
        let peer_child = ItemState {
            parent_id: Some(root_id),
            item_revision: moved,
            location_operation: moved,
            content_version_id: Some(peer_version),
            content_operation: moved,
            content_sha256: Some(Sha256Digest::of(b"peer edit")),
            content_size: Some(9),
            ..previous_child.clone()
        };
        let recovered = HashMap::from([
            (
                directory,
                RecoveredCandidateItem {
                    state: deleted.clone(),
                    preserve_base_content: false,
                    preserve_base_location: false,
                    observed_location: None,
                    observed_source: None,
                    clear_previous_subtree: true,
                },
            ),
            (
                child,
                RecoveredCandidateItem {
                    state: peer_child.clone(),
                    preserve_base_content: true,
                    preserve_base_location: false,
                    observed_location: None,
                    observed_source: None,
                    clear_previous_subtree: false,
                },
            ),
        ]);

        let overlaid = recovered_candidate_base(base, &recovered).unwrap();
        assert!(overlaid.get(directory).unwrap().deleted);
        let surviving = overlaid.get(child).expect("the moved child is not pruned");
        assert_eq!(surviving.parent_id, Some(root_id));
        assert_eq!(surviving.content_version_id, Some(old_version));
        assert_eq!(surviving.location_operation, moved);

        let remote = Arc::new(
            CatalogView::new(vec![dir_state(root_id, None, ""), deleted, peer_child]).unwrap(),
        );
        let intents = Vec::new();
        let input = hfdrive_core::reconcile::ReconcileInput {
            workspace_id: WorkspaceId::new(),
            mode: ReconcileMode::Writable,
            base: &overlaid,
            local: &intents,
            remote: &remote,
            ntfs: &hfdrive_core::reconcile::OrdinalIgnoreCase,
        };
        let workspace = input.workspace_id;
        let plan = hfdrive_core::reconcile::reconcile(
            &input,
            &mut hfdrive_core::reconcile::DeterministicIds::new(*workspace.as_uuid()),
        )
        .unwrap();
        assert!(!plan.local_actions.iter().any(|action| {
            action.item_id == child && action.action == CoreActionKind::CreatePlaceholder
        }));
        assert!(plan.local_actions.iter().any(|action| {
            action.item_id == child && action.action == CoreActionKind::UpdatePlaceholder
        }));
    }

    #[test]
    fn recovered_conflict_renamed_create_uses_its_observed_location_without_a_base_row() {
        let root_id = ItemId::new();
        let item_id = ItemId::new();
        let create_operation = OperationId::new();
        let conflict_operation = OperationId::new();
        let version = hfdrive_core::ids::VersionId::new();
        let candidate = ItemState::from_record(
            &ItemRecord {
                item_id,
                parent_id: Some(root_id),
                name: "same (conflict 01234567).txt".to_owned(),
                kind: format::ItemKind::File,
                item_revision: conflict_operation,
                content_version_id: Some(version),
                deleted: false,
                content_operation: create_operation,
                location_operation: conflict_operation,
                deletion_operation: None,
            },
            Some(Sha256Digest::of(b"local bytes")),
            Some(11),
        )
        .unwrap();
        let base = Arc::new(CatalogView::new(vec![dir_state(root_id, None, "")]).unwrap());
        let recovered = HashMap::from([(
            item_id,
            RecoveredCandidateItem {
                state: candidate,
                preserve_base_content: false,
                preserve_base_location: true,
                observed_location: Some((Some(root_id), "same.txt".to_owned(), create_operation)),
                observed_source: None,
                clear_previous_subtree: false,
            },
        )]);

        let overlaid = recovered_candidate_base(base, &recovered).unwrap();
        let state = overlaid.get(item_id).unwrap();
        assert_eq!(state.parent_id, Some(root_id));
        assert_eq!(state.name, "same.txt");
        assert_eq!(state.location_operation, create_operation);
        assert_eq!(state.content_operation, create_operation);
        assert_eq!(state.content_version_id, Some(version));
        assert_eq!(state.content_sha256, Some(Sha256Digest::of(b"local bytes")));
    }

    #[test]
    fn recovered_conflict_renamed_existing_move_uses_observed_not_sealed_location() {
        let root_id = ItemId::new();
        let item_id = ItemId::new();
        let old_operation = OperationId::new();
        let move_operation = OperationId::new();
        let conflict_operation = OperationId::new();
        let version = hfdrive_core::ids::VersionId::new();
        let previous = ItemState::from_record(
            &ItemRecord {
                item_id,
                parent_id: Some(root_id),
                name: "old.txt".to_owned(),
                kind: format::ItemKind::File,
                item_revision: old_operation,
                content_version_id: Some(version),
                deleted: false,
                content_operation: old_operation,
                location_operation: old_operation,
                deletion_operation: None,
            },
            Some(Sha256Digest::of(b"local bytes")),
            Some(11),
        )
        .unwrap();
        let candidate = ItemState {
            name: "same (conflict 01234567).txt".to_owned(),
            item_revision: conflict_operation,
            location_operation: conflict_operation,
            ..previous.clone()
        };
        let base =
            Arc::new(CatalogView::new(vec![dir_state(root_id, None, ""), previous]).unwrap());
        let recovered = HashMap::from([(
            item_id,
            RecoveredCandidateItem {
                state: candidate,
                preserve_base_content: false,
                preserve_base_location: true,
                observed_location: Some((Some(root_id), "same.txt".to_owned(), move_operation)),
                observed_source: None,
                clear_previous_subtree: false,
            },
        )]);

        let overlaid = recovered_candidate_base(base, &recovered).unwrap();
        let state = overlaid.get(item_id).unwrap();
        assert_eq!(state.name, "same.txt");
        assert_eq!(state.location_operation, move_operation);
        assert_eq!(state.content_version_id, Some(version));
    }

    #[tokio::test]
    async fn cancelled_catalog_page_get_preserves_typed_cancellation() {
        let workspace = WorkspaceId::new();
        let commit = CommitId::new();
        let revision = OperationId::new();
        let root = ItemRecord {
            item_id: ItemId::new(),
            parent_id: None,
            name: String::new(),
            kind: format::ItemKind::Directory,
            item_revision: revision,
            content_version_id: None,
            deleted: false,
            content_operation: revision,
            location_operation: revision,
            deletion_operation: None,
        };
        let (remote, catalog_root) =
            crate::sync::test_support::HeadOnlyRemote::catalog(workspace, commit, &[root]).await;
        let source = RemoteDigests::new(&remote, workspace);
        let cancel = CancellationToken::new();
        let mut digests = DigestResolver::new(&source, &cancel);
        cancel.cancel();

        let error = build_remote_view(&remote, catalog_root, &mut digests, &cancel)
            .await
            .unwrap_err();
        assert!(matches!(&error, PlanError::Remote(RemoteError::Cancelled)));
        assert!(crate::sync::work_errors::publish_is_cancellation(
            &crate::sync::publish::PublishError::Plan(error)
        ));
    }

    /// One reconciled directory state in the plan's target namespace.
    fn dir_state(item_id: ItemId, parent_id: Option<ItemId>, name: &str) -> ItemState {
        let revision = OperationId::new();
        ItemState::from_record(
            &ItemRecord {
                item_id,
                parent_id,
                name: name.to_owned(),
                kind: format::ItemKind::Directory,
                item_revision: revision,
                content_version_id: None,
                deleted: false,
                content_operation: revision,
                location_operation: revision,
                deletion_operation: None,
            },
            None,
            None,
        )
        .unwrap()
    }

    /// One planned placeholder create with a reconciled target state.
    fn planned_create(
        action_id: ActionId,
        item_id: ItemId,
        parent_id: ItemId,
        name: &str,
        version: Option<hfdrive_core::ids::VersionId>,
    ) -> CoreAction {
        let target = match version {
            None => dir_state(item_id, Some(parent_id), name),
            Some(version) => {
                let revision = OperationId::new();
                ItemState::from_record(
                    &ItemRecord {
                        item_id,
                        parent_id: Some(parent_id),
                        name: name.to_owned(),
                        kind: format::ItemKind::File,
                        item_revision: revision,
                        content_version_id: Some(version),
                        deleted: false,
                        content_operation: revision,
                        location_operation: revision,
                        deletion_operation: None,
                    },
                    Some(Sha256Digest::of(b"planned")),
                    Some(7),
                )
                .unwrap()
            }
        };
        CoreAction {
            action_id,
            item_id,
            action: CoreActionKind::CreatePlaceholder,
            expected: None,
            target: Some(target),
            local_alias: None,
        }
    }

    /// One planned rename of the moved `A` directory between its old and new
    /// reconciled locations.
    fn planned_rename(
        action_id: ActionId,
        item_id: ItemId,
        old_parent: ItemId,
        new_parent: ItemId,
    ) -> CoreAction {
        CoreAction {
            action_id,
            item_id,
            action: CoreActionKind::Rename,
            expected: Some(dir_state(item_id, Some(old_parent), "A")),
            target: Some(dir_state(item_id, Some(new_parent), "A")),
            local_alias: None,
        }
    }

    /// A parent directory create and its child file create whose fixed item
    /// and action ids are all smaller on the child: core's item-id create
    /// order — and any action-id order — names the child first.
    fn fixed_parent_child_creates(root: ItemId) -> (ActionId, CoreAction, ActionId, CoreAction) {
        let child_item: ItemId = "00000000-0000-4000-8000-000000000002".parse().unwrap();
        let parent_item: ItemId = "00000000-0000-4000-8000-000000000003".parse().unwrap();
        let child_action: ActionId = "00000000-0000-4000-8000-000000000002".parse().unwrap();
        let parent_action: ActionId = "00000000-0000-4000-8000-000000000003".parse().unwrap();
        (
            parent_action,
            planned_create(parent_action, parent_item, root, "docs", None),
            child_action,
            planned_create(
                child_action,
                child_item,
                parent_item,
                "leaf.txt",
                Some(hfdrive_core::ids::VersionId::new()),
            ),
        )
    }

    /// The bound target paths of the fixed parent/child pair.
    fn fixed_parent_child_facts(
        parent_action: ActionId,
        child_action: ActionId,
    ) -> HashMap<ActionId, ActionFacts> {
        HashMap::from([
            (
                parent_action,
                ActionFacts {
                    source_path: None,
                    target_path: Some(std::path::PathBuf::from("docs")),
                    expected_file_id: None,
                    expected_generation: None,
                    expected_usn: None,
                },
            ),
            (
                child_action,
                ActionFacts {
                    source_path: None,
                    target_path: Some(std::path::PathBuf::from("docs").join("leaf.txt")),
                    expected_file_id: None,
                    expected_generation: None,
                    expected_usn: None,
                },
            ),
        ])
    }

    #[test]
    fn persistence_order_beats_child_before_parent_fixed_ids() {
        let root: ItemId = "00000000-0000-4000-8000-000000000001".parse().unwrap();
        let (parent_action, parent_create, child_action, child_create) =
            fixed_parent_child_creates(root);
        // The plan arrives in core's item-id create order: child first.
        let actions = vec![child_create, parent_create];
        let facts = fixed_parent_child_facts(parent_action, child_action);
        let order = persistence_order(&actions, &facts);
        assert_eq!(order[0].action_id, parent_action);
        assert_eq!(order[1].action_id, child_action);
    }

    #[test]
    fn persistence_order_vacates_a_conflict_name_before_creating_the_peer() {
        let root = ItemId::new();
        let create_action = ActionId::new();
        let rename_action = ActionId::new();
        let create = planned_create(
            create_action,
            ItemId::new(),
            root,
            "same.txt",
            Some(hfdrive_core::ids::VersionId::new()),
        );
        let mut rename = planned_rename(rename_action, ItemId::new(), root, root);
        rename.expected.as_mut().unwrap().name = "same.txt".to_owned();
        rename.target.as_mut().unwrap().name = "same (conflict).txt".to_owned();
        let actions = vec![create, rename];
        let facts = HashMap::from([
            (
                create_action,
                ActionFacts {
                    source_path: None,
                    target_path: Some(std::path::PathBuf::from("same.txt")),
                    expected_file_id: None,
                    expected_generation: None,
                    expected_usn: None,
                },
            ),
            (
                rename_action,
                ActionFacts {
                    source_path: Some(std::path::PathBuf::from("same.txt")),
                    target_path: Some(std::path::PathBuf::from("same (conflict).txt")),
                    expected_file_id: None,
                    expected_generation: None,
                    expected_usn: None,
                },
            ),
        ]);

        let order = persistence_order(&actions, &facts);
        assert_eq!(order[0].action_id, rename_action);
        assert_eq!(order[1].action_id, create_action);
    }

    #[test]
    fn replay_order_vacates_a_conflict_name_before_creating_the_peer() {
        let connection = ConnectionId::new();
        let create_id = ActionId::new();
        let rename_id = ActionId::new();
        let row = |action_id, kind, source: Option<&str>, target: Option<&str>| LocalAction {
            connection_id: connection,
            action_id,
            item_id: Some(ItemId::new()),
            kind,
            expected_file_id: None,
            expected_generation: None,
            expected_usn: None,
            old_version: None,
            new_version: None,
            source_path: source.map(PathBuf::from),
            target_path: target.map(PathBuf::from),
            recovery_path: None,
            state: LocalActionState::Pending,
        };
        // This is the state store's equal-timestamp block order: the peer
        // create replays before the conflict copy's rename without the
        // explicit dependency restoration.
        let mut actions = VecDeque::from([
            row(
                create_id,
                hfdrive_state::LocalActionKind::CreatePlaceholder,
                None,
                Some("same.txt"),
            ),
            row(
                rename_id,
                hfdrive_state::LocalActionKind::Rename,
                Some("same.txt"),
                Some("same (conflict).txt"),
            ),
        ]);

        order_replay_dependencies(&mut actions);

        assert_eq!(actions[0].action_id, rename_id);
        assert_eq!(actions[1].action_id, create_id);
    }

    #[test]
    fn persistence_order_deletes_old_path_child_before_directory_rename() {
        let root = ItemId::new();
        let directory = ItemId::new();
        let child = ItemId::new();
        let rename_id = ActionId::new();
        let update_id = ActionId::new();
        let delete_id = ActionId::new();
        let old_version = hfdrive_core::ids::VersionId::new();
        let new_version = hfdrive_core::ids::VersionId::new();
        let revision = OperationId::new();
        let mut rename = planned_rename(rename_id, directory, root, root);
        rename.expected.as_mut().unwrap().name = "old".to_owned();
        rename.target.as_mut().unwrap().name = "new".to_owned();
        let child_record = ItemRecord {
            item_id: child,
            parent_id: Some(directory),
            name: "child.txt".to_owned(),
            kind: format::ItemKind::File,
            item_revision: revision,
            content_version_id: Some(old_version),
            deleted: false,
            content_operation: revision,
            location_operation: revision,
            deletion_operation: None,
        };
        let old_child =
            ItemState::from_record(&child_record, Some(Sha256Digest::of(b"old")), Some(3)).unwrap();
        let new_child = ItemState {
            content_version_id: Some(new_version),
            content_sha256: Some(Sha256Digest::of(b"new")),
            ..old_child.clone()
        };
        let update = CoreAction {
            action_id: update_id,
            item_id: child,
            action: CoreActionKind::UpdatePlaceholder,
            expected: Some(old_child.clone()),
            target: Some(new_child),
            local_alias: None,
        };
        let delete = CoreAction {
            action_id: delete_id,
            item_id: child,
            action: CoreActionKind::DeletePlaceholder,
            expected: Some(old_child),
            target: None,
            local_alias: None,
        };
        let facts = HashMap::from([
            (
                rename_id,
                ActionFacts {
                    source_path: Some(PathBuf::from("old")),
                    target_path: Some(PathBuf::from("new")),
                    expected_file_id: None,
                    expected_generation: None,
                    expected_usn: None,
                },
            ),
            (
                update_id,
                ActionFacts {
                    source_path: Some(PathBuf::from("old").join("child.txt")),
                    target_path: Some(PathBuf::from("new").join("child.txt")),
                    expected_file_id: None,
                    expected_generation: None,
                    expected_usn: None,
                },
            ),
            (
                delete_id,
                ActionFacts {
                    source_path: Some(PathBuf::from("old").join("child.txt")),
                    target_path: None,
                    expected_file_id: None,
                    expected_generation: None,
                    expected_usn: None,
                },
            ),
        ]);

        let actions = [rename, update, delete];
        let order = persistence_order(&actions, &facts);
        assert_eq!(
            order
                .iter()
                .map(|action| action.action_id)
                .collect::<Vec<_>>(),
            vec![delete_id, rename_id, update_id]
        );
    }

    #[tokio::test]
    async fn persisted_parent_child_creates_replay_parents_first_with_fixed_ids() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        let (parent_action, parent_create, child_action, child_create) =
            fixed_parent_child_creates(fixture.root_item);
        // The plan arrives in core's item-id create order: child first.
        let plan = ReconcilePlan {
            workspace_id: fixture.workspace,
            mode: ReconcileMode::Writable,
            remote_ops: Vec::new(),
            versions: Vec::new(),
            changes: Vec::new(),
            operation_ids: Vec::new(),
            local_actions: vec![child_create, parent_create],
            conflicts: Vec::new(),
            aliases: Vec::new(),
            intents: Vec::new(),
        };
        let facts = fixed_parent_child_facts(parent_action, child_action);
        persist_plan_records(&fixture.account, fixture.connection, &plan, &facts)
            .await
            .unwrap();
        // The executor's pending read, the recovery read and the unfiltered
        // durable read all settle on the parent first, regardless of the
        // fixed child-first ids.
        for actions in [
            fixture
                .account
                .list_local_actions(fixture.connection, Some(LocalActionState::Pending))
                .await
                .unwrap(),
            fixture
                .account
                .pending_local_actions(fixture.connection)
                .await
                .unwrap(),
            fixture
                .account
                .list_local_actions(fixture.connection, None)
                .await
                .unwrap(),
        ] {
            assert_eq!(actions.len(), 2);
            assert_eq!(actions[0].action_id, parent_action);
            assert_eq!(actions[1].action_id, child_action);
            assert!(
                actions
                    .iter()
                    .all(|action| action.kind == hfdrive_state::LocalActionKind::CreatePlaceholder)
            );
        }
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn completed_command_action_ids_survive_bookkeeping_retries() {
        for completion in [
            LocalActionState::Applied,
            LocalActionState::Recovered,
            LocalActionState::Requeued,
        ] {
            let fixture = crate::sync::test_support::connection_fixture().await;
            let action_id = ActionId::new();
            let item = ItemId::new();
            let old_version = hfdrive_core::ids::VersionId::new();
            let mut update = planned_create(
                action_id,
                item,
                fixture.root_item,
                "history.txt",
                Some(hfdrive_core::ids::VersionId::new()),
            );
            update.action = CoreActionKind::UpdatePlaceholder;
            let mut old = update.target.clone().unwrap();
            old.content_version_id = Some(old_version);
            update.expected = Some(old);
            let plan = ReconcilePlan {
                workspace_id: fixture.workspace,
                mode: ReconcileMode::Writable,
                remote_ops: Vec::new(),
                versions: Vec::new(),
                changes: Vec::new(),
                operation_ids: Vec::new(),
                local_actions: vec![update],
                conflicts: Vec::new(),
                aliases: Vec::new(),
                intents: Vec::new(),
            };
            let facts = HashMap::from([(
                action_id,
                ActionFacts {
                    source_path: Some(std::path::PathBuf::from("history.txt")),
                    target_path: Some(std::path::PathBuf::from("history.txt")),
                    expected_file_id: Some("00".repeat(16)),
                    expected_generation: Some(1),
                    expected_usn: Some(10),
                },
            )]);
            persist_plan_records(&fixture.account, fixture.connection, &plan, &facts)
                .await
                .unwrap();
            fixture
                .account
                .set_local_action_state(fixture.connection, action_id, completion)
                .await
                .unwrap();

            // This is the exact retry after the local update succeeded but
            // close_bookkeeping/HEAD evidence failed. The deterministic row
            // is reused in every state instead of hitting its primary key.
            persist_plan_records(&fixture.account, fixture.connection, &plan, &facts)
                .await
                .unwrap();
            let rows = fixture
                .account
                .list_local_actions(fixture.connection, None)
                .await
                .unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].action_id, action_id);
            assert_eq!(rows[0].state, completion);
            fixture.state.close().await.unwrap();
        }
    }

    /// Moving the existing `A/B` subtree under a new `P` while adding
    /// `P/A/B/leaf`: `B` moves implicitly with `A`'s rename and has no action
    /// of its own, so the persistence depth must come from the complete bound
    /// target path rather than stopping at the first ancestor without an
    /// action. `A`'s rename keeps its exact slot and `P` reaches the journal
    /// before the leaf in the actual insertion order.
    #[tokio::test]
    async fn persistence_depth_covers_ancestors_without_their_own_actions() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        let root = fixture.root_item;
        let item_a: ItemId = "00000000-0000-4000-8000-000000000002".parse().unwrap();
        let item_b: ItemId = "00000000-0000-4000-8000-000000000003".parse().unwrap();
        let item_p: ItemId = "00000000-0000-4000-8000-000000000004".parse().unwrap();
        let item_leaf: ItemId = "00000000-0000-4000-8000-000000000005".parse().unwrap();
        let rename_action: ActionId = "00000000-0000-4000-8000-000000000006".parse().unwrap();
        let create_p_action: ActionId = "00000000-0000-4000-8000-000000000007".parse().unwrap();
        let create_leaf_action: ActionId = "00000000-0000-4000-8000-000000000008".parse().unwrap();
        // The plan arrives in core's item-id create order: the leaf's create
        // first, with `A`'s rename in the middle slot.
        let plan = ReconcilePlan {
            workspace_id: fixture.workspace,
            mode: ReconcileMode::Writable,
            remote_ops: Vec::new(),
            versions: Vec::new(),
            changes: Vec::new(),
            operation_ids: Vec::new(),
            local_actions: vec![
                planned_create(
                    create_leaf_action,
                    item_leaf,
                    item_b,
                    "leaf.txt",
                    Some(hfdrive_core::ids::VersionId::new()),
                ),
                planned_rename(rename_action, item_a, root, item_p),
                planned_create(create_p_action, item_p, root, "P", None),
            ],
            conflicts: Vec::new(),
            aliases: Vec::new(),
            intents: Vec::new(),
        };
        let facts = HashMap::from([
            (
                create_leaf_action,
                ActionFacts {
                    source_path: None,
                    target_path: Some(std::path::PathBuf::from("P/A/B/leaf.txt")),
                    expected_file_id: None,
                    expected_generation: None,
                    expected_usn: None,
                },
            ),
            (
                rename_action,
                ActionFacts {
                    source_path: Some(std::path::PathBuf::from("A")),
                    target_path: Some(std::path::PathBuf::from("P/A")),
                    expected_file_id: None,
                    expected_generation: None,
                    expected_usn: None,
                },
            ),
            (
                create_p_action,
                ActionFacts {
                    source_path: None,
                    target_path: Some(std::path::PathBuf::from("P")),
                    expected_file_id: None,
                    expected_generation: None,
                    expected_usn: None,
                },
            ),
        ]);
        // The rename keeps its exact middle slot and `P` (depth 1) precedes
        // the leaf (depth 4: `B`, the implicitly moved child of `A`, has no
        // action of its own).
        let order = persistence_order(&plan.local_actions, &facts);
        assert_eq!(
            order
                .iter()
                .map(|action| action.action_id)
                .collect::<Vec<_>>(),
            vec![create_p_action, rename_action, create_leaf_action],
        );
        persist_plan_records(&fixture.account, fixture.connection, &plan, &facts)
            .await
            .unwrap();
        // The journal's actual insertion order is the persistence order.
        let journal = rusqlite::Connection::open(
            hfdrive_state::StatePaths::new(fixture.directory.path().join("state"))
                .account(fixture.account.account_key())
                .database(),
        )
        .unwrap();
        let mut statement = journal
            .prepare("SELECT action_id FROM local_actions WHERE connection_id = ?1 ORDER BY rowid")
            .unwrap();
        let inserted: Vec<Vec<u8>> = statement
            .query_map(
                rusqlite::params![fixture.connection.as_bytes().as_slice()],
                |row| row.get(0),
            )
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            inserted,
            vec![
                create_p_action.as_bytes().to_vec(),
                rename_action.as_bytes().to_vec(),
                create_leaf_action.as_bytes().to_vec(),
            ],
        );
        drop(statement);
        drop(journal);
        fixture.state.close().await.unwrap();
    }

    fn cache_records(root_item: ItemId) -> [ItemRecord; 2] {
        let revision = OperationId::new();
        let root = ItemRecord {
            item_id: root_item,
            parent_id: None,
            name: String::new(),
            kind: format::ItemKind::Directory,
            item_revision: revision,
            content_version_id: None,
            deleted: false,
            content_operation: revision,
            location_operation: revision,
            deletion_operation: None,
        };
        let file = ItemRecord {
            item_id: ItemId::new(),
            parent_id: Some(root_item),
            name: "file.bin".to_owned(),
            kind: format::ItemKind::File,
            content_version_id: Some(hfdrive_core::ids::VersionId::new()),
            ..root.clone()
        };
        [root, file]
    }

    #[tokio::test]
    async fn plan_cache_coalesces_loads_and_shares_complete_views() {
        use crate::sync::test_support::{HeadOnlyRemote, connection_fixture, version_metadata};
        use hfdrive_publication::MetadataRecord;
        let fixture = connection_fixture().await;
        let base_records = cache_records(fixture.root_item);
        let applied = CommitId::new();
        record_common_bases(&fixture.account, fixture.connection, applied, &base_records)
            .await
            .unwrap();
        let mut current = base_records.clone();
        current[1].content_version_id = Some(hfdrive_core::ids::VersionId::new());
        current[1].content_operation = OperationId::new();
        current[1].item_revision = current[1].content_operation;
        let commit = CommitId::new();
        let (mut remote, catalog_root) =
            HeadOnlyRemote::catalog(fixture.workspace, commit, &current).await;
        let base_version = base_records[1].content_version_id.unwrap();
        let remote_version = current[1].content_version_id.unwrap();
        remote.records.push((
            MetadataRecord::Version(base_version),
            version_metadata(fixture.workspace, base_version),
        ));
        let key = RemoteViewKey {
            connection: fixture.connection,
            workspace: fixture.workspace,
            commit,
            catalog_root,
        };
        let cancel = CancellationToken::new();
        let cache = &fixture.plan_cache;
        let (first, second) = tokio::join!(
            cache.load(&fixture.account, &remote, key, Some(applied), &cancel),
            cache.load(&fixture.account, &remote, key, Some(applied), &cancel),
        );
        let first = first.unwrap();
        let second = second.unwrap();
        assert!(Arc::ptr_eq(&first.0, &second.0));
        assert!(Arc::ptr_eq(&first.1, &second.1));
        assert_eq!(
            first
                .0
                .get(base_records[1].item_id)
                .unwrap()
                .content_version_id,
            Some(base_version)
        );
        assert_eq!(
            first
                .1
                .get(base_records[1].item_id)
                .unwrap()
                .content_version_id,
            Some(remote_version)
        );
        assert_eq!(
            remote.metadata_read_count(MetadataRecord::Version(base_version)),
            1,
            "one base load"
        );
        assert_eq!(
            remote.metadata_read_count(MetadataRecord::Version(remote_version)),
            1,
            "one remote load"
        );
        assert_eq!(
            remote.metadata_read_count(MetadataRecord::Catalog(catalog_root.digest())),
            1
        );

        // A hit needs neither a SQL namespace read nor any immutable metadata:
        // closing the real worker makes an accidental base reload fail.
        fixture.state.close().await.unwrap();
        let hit = cache
            .load(&fixture.account, &remote, key, Some(applied), &cancel)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&hit.0, &first.0));
        assert!(Arc::ptr_eq(&hit.1, &first.1));
        assert_eq!(remote.metadata_reads.lock().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn plan_cache_seals_the_verified_remote_for_unchanged_head_reuse() {
        use crate::sync::test_support::{HeadOnlyRemote, connection_fixture};
        let fixture = connection_fixture().await;
        let records = cache_records(fixture.root_item);
        let commit = CommitId::new();
        let (remote, catalog_root) =
            HeadOnlyRemote::catalog(fixture.workspace, commit, &records).await;
        let key = RemoteViewKey {
            connection: fixture.connection,
            workspace: fixture.workspace,
            commit,
            catalog_root,
        };
        let cancel = CancellationToken::new();
        let cache = &fixture.plan_cache;

        // First attach: nothing is sealed yet, and the root-only base is only
        // ever a planning input.
        let (first_attach_base, verified) = cache
            .load(&fixture.account, &remote, key, None, &cancel)
            .await
            .unwrap();
        assert_eq!(first_attach_base.iter().count(), 1);

        // The round's unchanged-HEAD sealing succeeded at `key.commit`, so the
        // verified complete remote is that commit's sealed namespace.
        cache.seal_base(key, key.commit, &verified).await.unwrap();

        // The next unchanged round reuses the sealed base without rereading
        // one sealed row or version: the SQL worker is gone, so a base reload
        // would fail outright and any digest reload would add metadata reads.
        fixture.state.close().await.unwrap();
        let reads_before = remote.metadata_reads.lock().unwrap().len();
        let (base, reused) = cache
            .load(&fixture.account, &remote, key, Some(key.commit), &cancel)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&base, &verified), "the sealed base is reused");
        assert!(
            Arc::ptr_eq(&reused, &verified),
            "the unchanged remote view is reused"
        );
        assert_eq!(remote.metadata_reads.lock().unwrap().len(), reads_before);
    }

    #[tokio::test]
    async fn plan_cache_seal_rejects_the_first_attach_base_and_planning_overlay() {
        use crate::sync::ordinary_work::{self, OrdinaryOverlay};
        use crate::sync::test_support::{HeadOnlyRemote, connection_fixture};
        use hfdrive_core::format::ChangeKind;
        use hfdrive_core::reconcile::RemoteOp;
        let fixture = connection_fixture().await;
        let records = cache_records(fixture.root_item);
        let commit = CommitId::new();
        let (remote, catalog_root) =
            HeadOnlyRemote::catalog(fixture.workspace, commit, &records).await;
        let key = RemoteViewKey {
            connection: fixture.connection,
            workspace: fixture.workspace,
            commit,
            catalog_root,
        };
        let cancel = CancellationToken::new();
        let cache = &fixture.plan_cache;
        let (first_attach_base, verified) = cache
            .load(&fixture.account, &remote, key, None, &cancel)
            .await
            .unwrap();

        // The ordinary planning overlay is a planning input, never the
        // verified committed namespace.
        let operation = OperationId::new();
        let overlay = OrdinaryOverlay {
            ops: vec![RemoteOp {
                record: ItemRecord {
                    item_id: ItemId::new(),
                    parent_id: Some(fixture.root_item),
                    name: "ordinary-drift".to_owned(),
                    kind: format::ItemKind::Directory,
                    item_revision: operation,
                    content_version_id: None,
                    deleted: false,
                    content_operation: operation,
                    location_operation: operation,
                    deletion_operation: None,
                },
                change: ChangeKind::Create,
                old_revision: None,
            }],
            ..Default::default()
        };
        let overlay = Arc::new(ordinary_work::overlay_view(&verified, &overlay).unwrap());

        for refused in [&first_attach_base, &overlay] {
            let rejection = cache.seal_base(key, key.commit, refused).await;
            assert!(matches!(rejection, Err(PlanError::Rejected(_))));
        }
        // A seal that did not land at the verified unchanged head is refused.
        let rejection = cache.seal_base(key, CommitId::new(), &verified).await;
        assert!(matches!(rejection, Err(PlanError::Rejected(_))));

        // No refusal populated the base slot: the sealed rows remain the only
        // base source.
        record_common_bases(&fixture.account, fixture.connection, commit, &records)
            .await
            .unwrap();
        let (base, _) = cache
            .load(&fixture.account, &remote, key, Some(commit), &cancel)
            .await
            .unwrap();
        assert!(!Arc::ptr_eq(&base, &verified));
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn plan_cache_rebuilds_changed_keys_and_evicts_previous_views() {
        use crate::sync::test_support::{HeadOnlyRemote, connection_fixture};
        use hfdrive_publication::MetadataRecord;
        let fixture = connection_fixture().await;
        let records = cache_records(fixture.root_item);
        let applied = CommitId::new();
        record_common_bases(&fixture.account, fixture.connection, applied, &records)
            .await
            .unwrap();
        let (remote, catalog_root) =
            HeadOnlyRemote::catalog(fixture.workspace, applied, &records).await;
        let key = RemoteViewKey {
            connection: fixture.connection,
            workspace: fixture.workspace,
            commit: applied,
            catalog_root,
        };
        let cache = PlanCache::default();
        let cancel = CancellationToken::new();
        let first = cache
            .load(&fixture.account, &remote, key, Some(applied), &cancel)
            .await
            .unwrap();
        let old_base = Arc::downgrade(&first.0);
        let old_remote = Arc::downgrade(&first.1);

        // A new HEAD commit misses even if its tree is byte-identical.
        let new_commit = CommitId::new();
        let (same_tree, same_root) =
            HeadOnlyRemote::catalog(fixture.workspace, new_commit, &records).await;
        assert_eq!(catalog_root, same_root);
        let changed_head = RemoteViewKey {
            commit: new_commit,
            ..key
        };
        let second = cache
            .load(
                &fixture.account,
                &same_tree,
                changed_head,
                Some(applied),
                &cancel,
            )
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&first.0, &second.0));
        assert!(!Arc::ptr_eq(&first.1, &second.1));
        assert_eq!(
            same_tree.metadata_read_count(MetadataRecord::Catalog(catalog_root.digest())),
            1
        );

        // The root is independently load-bearing in the key.
        let mut renamed = records.clone();
        renamed[1].name = "remote-name.bin".to_owned();
        let (changed_tree, new_root) =
            HeadOnlyRemote::catalog(fixture.workspace, new_commit, &renamed).await;
        assert_ne!(catalog_root, new_root);
        let changed_root = RemoteViewKey {
            catalog_root: new_root,
            ..changed_head
        };
        let third = cache
            .load(
                &fixture.account,
                &changed_tree,
                changed_root,
                Some(applied),
                &cancel,
            )
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&second.0, &third.0));
        assert!(!Arc::ptr_eq(&second.1, &third.1));
        assert_eq!(
            third.1.get(records[1].item_id).unwrap().name,
            "remote-name.bin"
        );
        assert_eq!(
            changed_tree.metadata_read_count(MetadataRecord::Catalog(new_root.digest())),
            1
        );

        let next_applied = CommitId::new();
        let mut next_base = records.clone();
        next_base[1].name = "applied-name.bin".to_owned();
        record_common_bases(
            &fixture.account,
            fixture.connection,
            next_applied,
            &next_base,
        )
        .await
        .unwrap();
        fixture
            .account
            .set_baseline(
                fixture.connection,
                hfdrive_state::BaselineKind::Applied,
                Some(next_applied),
            )
            .await
            .unwrap();
        let baseline = fixture.account.baseline(fixture.connection).await.unwrap();
        let fourth = cache
            .load(
                &fixture.account,
                &changed_tree,
                changed_root,
                baseline.applied_commit,
                &cancel,
            )
            .await
            .unwrap();
        assert!(!Arc::ptr_eq(&third.0, &fourth.0));
        assert!(Arc::ptr_eq(&third.1, &fourth.1));
        assert_eq!(
            fourth.0.get(records[1].item_id).unwrap().name,
            "applied-name.bin"
        );
        assert_eq!(
            changed_tree.metadata_read_count(MetadataRecord::Version(
                records[1].content_version_id.unwrap()
            )),
            2
        );
        assert_eq!(
            changed_tree.metadata_read_count(MetadataRecord::Catalog(new_root.digest())),
            1
        );

        drop((first, second, third));
        assert!(
            old_base.upgrade().is_none(),
            "only the current base is retained"
        );
        assert!(
            old_remote.upgrade().is_none(),
            "only the current remote is retained"
        );
        let current_base = Arc::downgrade(&fourth.0);
        let current_remote = Arc::downgrade(&fourth.1);
        drop(fourth);
        drop(cache);
        assert!(current_base.upgrade().is_none());
        assert!(
            current_remote.upgrade().is_none(),
            "runtime cache disposal retains no namespace"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn plan_cache_never_shares_across_connection_or_workspace() {
        use crate::sync::test_support::{HeadOnlyRemote, connection_fixture};
        use hfdrive_publication::MetadataRecord;
        let first_fixture = connection_fixture().await;
        let second_fixture = connection_fixture().await;
        let records = cache_records(first_fixture.root_item);
        let applied = CommitId::new();
        for fixture in [&first_fixture, &second_fixture] {
            record_common_bases(&fixture.account, fixture.connection, applied, &records)
                .await
                .unwrap();
        }
        let (remote, catalog_root) =
            HeadOnlyRemote::catalog(first_fixture.workspace, applied, &records).await;
        let key = RemoteViewKey {
            connection: first_fixture.connection,
            workspace: first_fixture.workspace,
            commit: applied,
            catalog_root,
        };
        let cache = PlanCache::default();
        let cancel = CancellationToken::new();
        let first = cache
            .load(&first_fixture.account, &remote, key, Some(applied), &cancel)
            .await
            .unwrap();
        let other_connection = RemoteViewKey {
            connection: second_fixture.connection,
            ..key
        };
        let second = cache
            .load(
                &second_fixture.account,
                &remote,
                other_connection,
                Some(applied),
                &cancel,
            )
            .await
            .unwrap();
        assert!(!Arc::ptr_eq(&first.0, &second.0));
        assert!(!Arc::ptr_eq(&first.1, &second.1));
        assert_eq!(
            remote.metadata_read_count(MetadataRecord::Catalog(catalog_root.digest())),
            2
        );
        assert_eq!(
            remote.metadata_read_count(MetadataRecord::Version(
                records[1].content_version_id.unwrap()
            )),
            2
        );

        let (foreign_remote, foreign_root) =
            HeadOnlyRemote::catalog(second_fixture.workspace, applied, &records).await;
        assert_eq!(
            catalog_root, foreign_root,
            "catalog bytes deliberately coincide"
        );
        let other_workspace = RemoteViewKey {
            workspace: second_fixture.workspace,
            ..other_connection
        };
        let third = cache
            .load(
                &second_fixture.account,
                &foreign_remote,
                other_workspace,
                Some(applied),
                &cancel,
            )
            .await
            .unwrap();
        assert!(!Arc::ptr_eq(&second.0, &third.0));
        assert!(!Arc::ptr_eq(&second.1, &third.1));
        assert_eq!(
            foreign_remote.metadata_read_count(MetadataRecord::Catalog(catalog_root.digest())),
            1
        );
        assert_eq!(
            foreign_remote.metadata_read_count(MetadataRecord::Version(
                records[1].content_version_id.unwrap()
            )),
            1
        );
        first_fixture.state.close().await.unwrap();
        second_fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn cached_base_rechecks_generation_zero_materialization() {
        use crate::sync::test_support::{HeadOnlyRemote, connection_fixture};
        use hfdrive_publication::MetadataRecord;
        let fixture = connection_fixture().await;
        let records = cache_records(fixture.root_item);
        let child = &records[1];
        let version = child.content_version_id.unwrap();
        let applied = CommitId::new();
        record_common_bases(&fixture.account, fixture.connection, applied, &records)
            .await
            .unwrap();
        fixture
            .account
            .upsert_item(registry_item(
                fixture.connection,
                child,
                Some(Sha256Digest::of(version.as_bytes())),
                Some(4),
                None,
            ))
            .await
            .unwrap();
        fixture
            .account
            .set_subtree_excluded(fixture.connection, child.item_id, true)
            .await
            .unwrap();
        fixture
            .account
            .set_subtree_excluded(fixture.connection, child.item_id, false)
            .await
            .unwrap();
        assert_eq!(
            fixture
                .account
                .observation(fixture.connection, child.item_id)
                .await
                .unwrap()
                .unwrap()
                .generation,
            0
        );
        let (remote, catalog_root) =
            HeadOnlyRemote::catalog(fixture.workspace, applied, &records).await;
        let key = RemoteViewKey {
            connection: fixture.connection,
            workspace: fixture.workspace,
            commit: applied,
            catalog_root,
        };
        let cancel = CancellationToken::new();
        let path = fixture.root.join(&child.name);
        std::fs::write(&path, b"data").unwrap();
        let (full_base, remote_view) = fixture
            .plan_cache
            .load(&fixture.account, &remote, key, Some(applied), &cancel)
            .await
            .unwrap();
        let missing = missing_materializations(&fixture.account, fixture.connection, &fixture.root)
            .await
            .unwrap();
        assert!(missing.is_empty());
        assert!(Arc::ptr_eq(
            &materialization_base(Arc::clone(&full_base), missing).unwrap(),
            &full_base
        ));

        std::fs::remove_file(&path).unwrap();
        let (hit, hit_remote) = fixture
            .plan_cache
            .load(&fixture.account, &remote, key, Some(applied), &cancel)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&hit, &full_base));
        assert!(Arc::ptr_eq(&hit_remote, &remote_view));
        let missing = missing_materializations(&fixture.account, fixture.connection, &fixture.root)
            .await
            .unwrap();
        assert_eq!(missing, HashSet::from([child.item_id]));
        let sources = PlanSources {
            base: materialization_base(hit, missing).unwrap(),
            remote: hit_remote,
            intents: Vec::new(),
        };
        assert!(!sources.base.contains(child.item_id));
        assert!(
            full_base.contains(child.item_id),
            "the cached base must remain complete"
        );
        let planned = plan_round(
            &fixture.account,
            fixture.connection,
            fixture.workspace,
            ReconcileMode::Writable,
            &sources,
        )
        .await
        .unwrap();
        assert!(planned.plan.remote_ops.is_empty());
        assert_eq!(planned.plan.local_actions.len(), 1);
        assert_eq!(
            planned.plan.local_actions[0].action,
            hfdrive_core::reconcile::LocalActionKind::CreatePlaceholder
        );
        assert!(planned.plan.local_actions[0].expected.is_none());
        assert_eq!(
            planned.plan.local_actions[0]
                .target
                .as_ref()
                .unwrap()
                .content_version_id,
            Some(version)
        );

        // Presence changes again with no HEAD or base change. An overlay
        // accidentally stored in the cache would keep proposing a create.
        std::fs::write(&path, b"data").unwrap();
        let (base, remote_view) = fixture
            .plan_cache
            .load(&fixture.account, &remote, key, Some(applied), &cancel)
            .await
            .unwrap();
        let missing = missing_materializations(&fixture.account, fixture.connection, &fixture.root)
            .await
            .unwrap();
        let base = materialization_base(base, missing).unwrap();
        assert!(Arc::ptr_eq(&base, &full_base));
        let sources = PlanSources {
            base,
            remote: remote_view,
            intents: Vec::new(),
        };
        let planned = plan_round(
            &fixture.account,
            fixture.connection,
            fixture.workspace,
            ReconcileMode::Writable,
            &sources,
        )
        .await
        .unwrap();
        assert!(planned.plan.local_actions.is_empty());
        assert!(planned.plan.remote_ops.is_empty());
        assert_eq!(
            fixture
                .account
                .list_common_bases(fixture.connection, applied)
                .await
                .unwrap()
                .len(),
            records.len()
        );
        assert_eq!(
            remote.metadata_read_count(MetadataRecord::Catalog(catalog_root.digest())),
            1
        );
        assert_eq!(
            remote.metadata_read_count(MetadataRecord::Version(version)),
            1
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn materialization_base_keeps_present_items_and_removes_missing_parent_descendants() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        let missing_parent = ItemId::new();
        let descendant = ItemId::new();
        let present = ItemId::new();
        let revision = OperationId::new();
        let root = ItemRecord {
            item_id: fixture.root_item,
            parent_id: None,
            name: String::new(),
            kind: format::ItemKind::Directory,
            item_revision: revision,
            content_version_id: None,
            deleted: false,
            content_operation: revision,
            location_operation: revision,
            deletion_operation: None,
        };
        let records = vec![
            root.clone(),
            ItemRecord {
                item_id: missing_parent,
                parent_id: Some(fixture.root_item),
                name: "missing".to_owned(),
                ..root.clone()
            },
            ItemRecord {
                item_id: descendant,
                parent_id: Some(missing_parent),
                name: "child".to_owned(),
                ..root.clone()
            },
            ItemRecord {
                item_id: present,
                parent_id: Some(fixture.root_item),
                name: "present".to_owned(),
                ..root
            },
        ];
        for record in &records {
            fixture
                .account
                .upsert_item(registry_item(fixture.connection, record, None, None, None))
                .await
                .unwrap();
        }
        let commit = CommitId::new();
        record_common_bases(&fixture.account, fixture.connection, commit, &records)
            .await
            .unwrap();
        let sealed = fixture
            .account
            .list_common_bases(fixture.connection, commit)
            .await
            .unwrap();
        fixture
            .account
            .set_subtree_excluded(fixture.connection, fixture.root_item, true)
            .await
            .unwrap();
        fixture
            .account
            .set_subtree_excluded(fixture.connection, fixture.root_item, false)
            .await
            .unwrap();
        fixture
            .account
            .bump_observation(fixture.connection, descendant, Some(13))
            .await
            .unwrap();
        fixture
            .account
            .set_observation_flags(
                fixture.connection,
                descendant,
                hfdrive_state::ObservationFlags {
                    dirty: Some(false),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        std::fs::create_dir(fixture.root.join("present")).unwrap();

        let missing = missing_materializations(&fixture.account, fixture.connection, &fixture.root)
            .await
            .unwrap();
        assert_eq!(missing, HashSet::from([missing_parent]));
        let remote = Arc::new(
            CatalogView::new(
                records
                    .iter()
                    .map(|record| ItemState::from_record(record, None, None).unwrap())
                    .collect(),
            )
            .unwrap(),
        );
        let base = materialization_base(Arc::clone(&remote), missing).unwrap();
        assert!(
            base.contains(present),
            "a present generation-zero item must retain its base"
        );
        assert!(!base.contains(missing_parent));
        assert!(
            !base.contains(descendant),
            "omission must preserve parent closure"
        );
        let sources = PlanSources {
            base,
            remote,
            intents: Vec::new(),
        };
        let planned = plan_round(
            &fixture.account,
            fixture.connection,
            fixture.workspace,
            ReconcileMode::Writable,
            &sources,
        )
        .await
        .unwrap();
        assert!(planned.plan.remote_ops.is_empty());
        assert_eq!(planned.plan.local_actions.len(), 2);
        assert!(planned.plan.local_actions.iter().all(|action| {
            action.action == hfdrive_core::reconcile::LocalActionKind::CreatePlaceholder
                && action.expected.is_none()
        }));
        assert_eq!(
            fixture
                .account
                .list_common_bases(fixture.connection, commit)
                .await
                .unwrap(),
            sealed
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn common_base_view_selects_only_the_applied_commit() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        let child_id = ItemId::new();
        let revision = OperationId::new();
        let root = ItemRecord {
            item_id: fixture.root_item,
            parent_id: None,
            name: String::new(),
            kind: format::ItemKind::Directory,
            item_revision: revision,
            content_version_id: None,
            deleted: false,
            content_operation: revision,
            location_operation: revision,
            deletion_operation: None,
        };
        let child = ItemRecord {
            item_id: child_id,
            parent_id: Some(fixture.root_item),
            name: "old-name".to_owned(),
            ..root.clone()
        };
        let old = CommitId::new();
        let applied = CommitId::new();
        let observed = CommitId::new();
        record_common_bases(
            &fixture.account,
            fixture.connection,
            old,
            &[root.clone(), child.clone()],
        )
        .await
        .unwrap();
        let current_child = ItemRecord {
            name: "applied-name".to_owned(),
            ..child.clone()
        };
        record_common_bases(
            &fixture.account,
            fixture.connection,
            applied,
            &[root.clone(), current_child],
        )
        .await
        .unwrap();
        let future_child = ItemRecord {
            name: "not-applied-name".to_owned(),
            ..child
        };
        record_common_bases(
            &fixture.account,
            fixture.connection,
            observed,
            &[root.clone(), future_child],
        )
        .await
        .unwrap();
        fixture
            .account
            .set_baseline(
                fixture.connection,
                hfdrive_state::BaselineKind::Applied,
                Some(applied),
            )
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(
                fixture.connection,
                hfdrive_state::BaselineKind::Observed,
                Some(observed),
            )
            .await
            .unwrap();
        let remote = crate::sync::test_support::HeadOnlyRemote::default();
        let source = RemoteDigests::new(&remote, fixture.workspace);
        let cancel = CancellationToken::new();
        let mut digests = DigestResolver::new(&source, &cancel);
        let baseline = fixture.account.baseline(fixture.connection).await.unwrap();
        let view = build_base_view(
            &fixture.account,
            fixture.connection,
            baseline.applied_commit,
            &mut digests,
        )
        .await
        .unwrap();
        let names: HashMap<_, _> = view
            .iter()
            .map(|item| (item.item_id, item.name.as_str()))
            .collect();
        assert_eq!(
            names,
            HashMap::from([(fixture.root_item, ""), (child_id, "applied-name")])
        );
        let older = build_base_view(
            &fixture.account,
            fixture.connection,
            Some(old),
            &mut digests,
        )
        .await
        .unwrap();
        assert_eq!(
            older
                .iter()
                .find(|item| item.item_id == child_id)
                .unwrap()
                .name,
            "old-name"
        );
        let absent =
            build_base_view(&fixture.account, fixture.connection, None, &mut digests).await;
        assert!(matches!(absent, Err(PlanError::MissingContext(_))));
        fixture.state.close().await.unwrap();
    }

    // -- K07/G13: one batch command seals the whole namespace --------------

    /// One record per requested item, verbatim, in one transaction: a failure
    /// at the third row leaves no partial namespace behind, and an identical
    /// replay rewrites nothing.
    #[tokio::test]
    async fn common_base_batch_is_complete_and_skips_identical_rows() {
        use hfdrive_core::ids::VersionId;
        let fixture = crate::sync::test_support::connection_fixture().await;
        let revision = OperationId::new();
        let root = ItemRecord {
            item_id: fixture.root_item,
            parent_id: None,
            name: String::new(),
            kind: format::ItemKind::Directory,
            item_revision: revision,
            content_version_id: None,
            deleted: false,
            content_operation: revision,
            location_operation: revision,
            deletion_operation: None,
        };
        let children: Vec<ItemRecord> = (0..4)
            .map(|index| ItemRecord {
                item_id: ItemId::new(),
                parent_id: Some(fixture.root_item),
                name: format!("file-{index}.bin"),
                kind: format::ItemKind::File,
                content_version_id: Some(VersionId::new()),
                ..root.clone()
            })
            .collect();
        let mut records = vec![root.clone()];
        records.extend(children.iter().cloned());
        let commit = CommitId::new();
        let database = hfdrive_state::StatePaths::new(fixture.directory.path().join("state"))
            .account(fixture.account.account_key())
            .database();

        // A failure at the third row of the batch rolls the whole batch back:
        // one transaction, one durable step. Per-row writes would leave the
        // first two rows behind, so a partial namespace is impossible.
        {
            let raw = rusqlite::Connection::open(&database).unwrap();
            raw.execute_batch(&format!(
                "CREATE TRIGGER abort_third_base BEFORE INSERT ON common_bases
                   WHEN NEW.item_id = X'{:032x}'
                   BEGIN SELECT RAISE(ABORT, 'injected batch failure'); END;",
                records[2].item_id.as_uuid().as_u128()
            ))
            .unwrap();
        }
        assert!(matches!(
            record_common_bases(&fixture.account, fixture.connection, commit, &records).await,
            Err(PlanError::State(_))
        ));
        assert!(
            fixture
                .account
                .list_common_bases(fixture.connection, commit)
                .await
                .unwrap()
                .is_empty(),
            "an aborted batch leaves no partial namespace behind"
        );
        {
            let raw = rusqlite::Connection::open(&database).unwrap();
            raw.execute_batch("DROP TRIGGER abort_third_base").unwrap();
        }

        // The retry lands the complete namespace: every requested item has a
        // row, stored verbatim.
        record_common_bases(&fixture.account, fixture.connection, commit, &records)
            .await
            .unwrap();
        let stored = fixture
            .account
            .list_common_bases(fixture.connection, commit)
            .await
            .unwrap();
        assert_eq!(stored.len(), records.len(), "every requested record lands");
        let sealed: HashMap<ItemId, ItemRecord> = stored
            .iter()
            .map(|row| {
                let record = format::from_item_record_bytes(row.item_json.as_bytes()).unwrap();
                (record.item_id, record)
            })
            .collect();
        for expected in &records {
            assert_eq!(
                sealed.get(&expected.item_id),
                Some(expected),
                "the record is stored verbatim"
            );
        }

        // An identical replay rewrites nothing: a trigger aborting any UPDATE
        // of the table stays silent only if the batch truly writes no row.
        {
            let raw = rusqlite::Connection::open(&database).unwrap();
            raw.execute_batch(
                "CREATE TRIGGER refuse_base_rewrite BEFORE UPDATE ON common_bases
                 BEGIN SELECT RAISE(ABORT, 'identical row rewritten'); END;",
            )
            .unwrap();
        }
        record_common_bases(&fixture.account, fixture.connection, commit, &records)
            .await
            .unwrap();
        {
            let raw = rusqlite::Connection::open(&database).unwrap();
            raw.execute_batch("DROP TRIGGER refuse_base_rewrite")
                .unwrap();
        }

        // A later commit's namespace is added, never replacing an earlier one,
        // and a subset batch removes nothing.
        let later = CommitId::new();
        let mut renamed = children[0].clone();
        renamed.name = "renamed.bin".to_owned();
        record_common_bases(
            &fixture.account,
            fixture.connection,
            later,
            &[root.clone(), renamed],
        )
        .await
        .unwrap();
        assert_eq!(
            fixture
                .account
                .list_common_bases(fixture.connection, later)
                .await
                .unwrap()
                .len(),
            2,
            "the later namespace is complete"
        );
        assert_eq!(
            fixture
                .account
                .list_common_bases(fixture.connection, commit)
                .await
                .unwrap()
                .len(),
            records.len(),
            "the earlier sealed namespace is untouched"
        );
        record_common_bases(&fixture.account, fixture.connection, commit, &records[..1])
            .await
            .unwrap();
        assert_eq!(
            fixture
                .account
                .list_common_bases(fixture.connection, commit)
                .await
                .unwrap()
                .len(),
            records.len(),
            "a subset batch never removes remembered rows"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn digest_resolution_preserves_tombstones_and_distinct_content_versions() {
        use hfdrive_core::ids::VersionId;
        struct Versions(HashMap<VersionId, (Sha256Digest, u64)>);
        impl DigestSource for Versions {
            async fn version_digest(
                &self,
                version: VersionId,
                _: &CancellationToken,
            ) -> Result<(Sha256Digest, u64), RemoteError> {
                self.0
                    .get(&version)
                    .copied()
                    .ok_or(RemoteError::RemoteContentUnavailable)
            }
        }
        let first = VersionId::new();
        let second = VersionId::new();
        let first_digest = Sha256Digest::of(b"first");
        let second_digest = Sha256Digest::of(b"second");
        let versions = Versions(HashMap::from([
            (first, (first_digest, 5)),
            (second, (second_digest, 6)),
        ]));
        let operation = OperationId::new();
        let deletion = OperationId::new();
        let deleted = ItemRecord {
            item_id: ItemId::new(),
            parent_id: Some(ItemId::new()),
            name: "file.bin".to_owned(),
            kind: format::ItemKind::File,
            item_revision: deletion,
            content_version_id: Some(first),
            deleted: true,
            content_operation: operation,
            location_operation: operation,
            deletion_operation: Some(deletion),
        };
        let cancel = CancellationToken::new();
        let mut resolver = DigestResolver::new(&versions, &cancel);
        let (sha256, size) = resolver.resolve(&deleted).await.unwrap();
        let tombstone = ItemState::from_record(&deleted, sha256, size).unwrap();
        assert!(tombstone.deleted);
        assert_eq!(tombstone.content_version_id, Some(first));
        assert_eq!(tombstone.content_sha256, Some(first_digest));
        assert_eq!(tombstone.content_size, Some(5));
        let current = ItemRecord {
            content_version_id: Some(second),
            deleted: false,
            deletion_operation: None,
            item_revision: OperationId::new(),
            ..deleted
        };
        let (sha256, size) = resolver.resolve(&current).await.unwrap();
        let changed = ItemState::from_record(&current, sha256, size).unwrap();
        assert_eq!(changed.content_sha256, Some(second_digest));
        assert_eq!(changed.content_size, Some(6));
        assert_eq!(
            resolver.resolve(&tombstone.to_record()).await.unwrap(),
            (Some(first_digest), Some(5))
        );
    }

    /// Resolves one version digest against a fresh remote serving `body`, so
    /// no test case mutates storage under a live borrow.
    async fn resolve_version_body(
        workspace: WorkspaceId,
        version: hfdrive_core::ids::VersionId,
        body: Vec<u8>,
    ) -> Result<(Sha256Digest, u64), RemoteError> {
        use bytes::Bytes;
        let remote = crate::sync::test_support::HeadOnlyRemote {
            metadata: Some(Bytes::from(body)),
            ..Default::default()
        };
        let cancel = CancellationToken::new();
        RemoteDigests::new(&remote, workspace)
            .version_digest(version, &cancel)
            .await
    }

    /// A resolved version record must name the exact requested version and the
    /// connection's workspace; anything else is a foreign binding and never
    /// resolves a digest.
    #[tokio::test]
    async fn remote_digests_reject_wrong_version_id_or_workspace() {
        use hfdrive_core::ids::{UploadId, VersionId};
        use hfdrive_core::storage::{PayloadKey, XetFileId};
        let requested = VersionId::new();
        let workspace = WorkspaceId::new();
        let mut record = format::VersionV1 {
            format: format::FORMAT_NAME.to_owned(),
            schema_version: format::SCHEMA_VERSION,
            workspace_id: workspace,
            version_id: requested,
            object_key: PayloadKey::new(UploadId::new()),
            size: 7,
            sha256: Sha256Digest::of(b"seven"),
            xet_file_id: Some(
                XetFileId::new(
                    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff".to_owned(),
                )
                .unwrap(),
            ),
            display: format::DisplayMetadata {
                name: "file.bin".to_owned(),
                modified_at: "2026-11-17T00:00:00Z".to_owned(),
            },
        };

        // The exact record resolves.
        let exact = format::to_version_bytes(&record).unwrap();
        assert_eq!(
            resolve_version_body(workspace, requested, exact)
                .await
                .unwrap(),
            (Sha256Digest::of(b"seven"), 7)
        );

        // A body naming a different version never resolves the request.
        record.version_id = VersionId::new();
        let wrong_version = format::to_version_bytes(&record).unwrap();
        assert!(matches!(
            resolve_version_body(workspace, requested, wrong_version).await,
            Err(RemoteError::InvalidResponse)
        ));

        // A body from another workspace never resolves the request either.
        record.version_id = requested;
        record.workspace_id = WorkspaceId::new();
        let wrong_workspace = format::to_version_bytes(&record).unwrap();
        assert!(matches!(
            resolve_version_body(workspace, requested, wrong_workspace).await,
            Err(RemoteError::InvalidResponse)
        ));
    }

    /// A mixed batch can list a stale capture after the current one (equal
    /// timestamps fall back to the operation id). The merged local state must
    /// still carry the newer capture's payload: an older capture can never
    /// republish over the content that superseded it.
    #[test]
    fn stale_generation_capture_never_applies_over_the_newer_one() {
        use crate::sync::outbox::PendingContent;
        use hfdrive_core::ids::{UploadId, VersionId};
        use hfdrive_core::storage::{ObjectRef, PayloadKey, XetFileId};

        let connection_id = ConnectionId::new();
        let root_id = ItemId::new();
        let item_id = ItemId::new();
        let revision = OperationId::new();
        let base_version = VersionId::new();
        let record =
            |item: ItemId, parent: Option<ItemId>, name: &str, version: Option<VersionId>| {
                ItemState::from_record(
                    &ItemRecord {
                        item_id: item,
                        parent_id: parent,
                        name: name.to_owned(),
                        kind: format::ItemKind::File,
                        item_revision: revision,
                        content_version_id: version,
                        deleted: false,
                        content_operation: revision,
                        location_operation: revision,
                        deletion_operation: None,
                    },
                    version.map(|_| Sha256Digest::of(b"base")),
                    version.map(|_| 4),
                )
                .unwrap()
            };
        let root = ItemState::from_record(
            &ItemRecord {
                item_id: root_id,
                parent_id: None,
                name: String::new(),
                kind: format::ItemKind::Directory,
                item_revision: revision,
                content_version_id: None,
                deleted: false,
                content_operation: revision,
                location_operation: revision,
                deletion_operation: None,
            },
            None,
            None,
        )
        .unwrap();
        let base = CatalogView::new(vec![
            root,
            record(item_id, Some(root_id), "same.txt", Some(base_version)),
        ])
        .unwrap();
        let capture = |generation: u64, operation: OperationId, bytes: &'static [u8]| {
            let pending = PendingContent {
                upload_id: *UploadId::new().as_uuid(),
                version_id: *VersionId::new().as_uuid(),
                modified_at: "2026-12-03T22:10:00Z".to_owned(),
            };
            OutboxEntry {
                connection_id,
                operation_id: operation,
                item_id: Some(item_id),
                base_commit: None,
                base_json: None,
                observed_generation: generation,
                intent_json: serde_json::to_value(&SyncIntent::Content {
                    item_id: *item_id.as_uuid(),
                    content: pending,
                })
                .unwrap(),
                state: OutboxState::PayloadReady,
                snapshot_id: None,
                object_ref: Some(ObjectRef {
                    key: PayloadKey::new(UploadId::new()),
                    sha256: Sha256Digest::of(bytes),
                    size: bytes.len() as u64,
                    xet_file_id: XetFileId::new("ab".repeat(32)).unwrap(),
                }),
                candidate_commit: None,
                candidate_head_json: None,
                expected_etag: None,
                retry_class: hfdrive_state::RetryClass::None,
                next_attempt_at_ms: None,
            }
        };
        let stale_operation = OperationId::new();
        let fresh_operation = OperationId::new();
        // The mixed batch lists the stale capture last.
        let entries = vec![
            capture(2, fresh_operation, b"fresh"),
            capture(1, stale_operation, b"stale"),
        ];
        let intents = build_local_intents(&entries, &base, &base);
        assert_eq!(
            intents
                .iter()
                .map(|intent| (intent.operation_id, intent.observed_generation))
                .collect::<Vec<_>>(),
            vec![(stale_operation, 1), (fresh_operation, 2)],
            "the newer generation always applies last"
        );
    }

    #[test]
    fn delete_free_sibling_order_skips_ancestry_walks() {
        let root_id = ItemId::new();
        let connection_id = ConnectionId::new();
        let mut records = vec![dir_state(root_id, None, "")];
        let mut entries = Vec::new();
        // This scale used to force every sibling's walk to rescan the whole
        // intent list once more at the root. With no deletes there are no
        // namespace dependencies to discover, so the pass is linear in the
        // actual intents and retains their stable order.
        for index in 0..4096 {
            let item = ItemId::new();
            let revision = OperationId::new();
            records.push(
                ItemState::from_record(
                    &ItemRecord {
                        item_id: item,
                        parent_id: Some(root_id),
                        name: format!("before-{index}.txt"),
                        kind: format::ItemKind::File,
                        item_revision: revision,
                        content_version_id: Some(VersionId::new()),
                        deleted: false,
                        content_operation: revision,
                        location_operation: revision,
                        deletion_operation: None,
                    },
                    Some(Sha256Digest::of(index.to_string().as_bytes())),
                    Some(1),
                )
                .unwrap(),
            );
            entries.push(OutboxEntry {
                connection_id,
                operation_id: revision,
                item_id: Some(item),
                base_commit: None,
                base_json: None,
                observed_generation: 1,
                intent_json: serde_json::to_value(&SyncIntent::Move {
                    item_id: *item.as_uuid(),
                    parent_id: *root_id.as_uuid(),
                    name: format!("after-{index}.txt"),
                })
                .unwrap(),
                state: OutboxState::PayloadReady,
                snapshot_id: None,
                object_ref: None,
                candidate_commit: None,
                candidate_head_json: None,
                expected_etag: None,
                retry_class: hfdrive_state::RetryClass::None,
                next_attempt_at_ms: None,
            });
        }
        let view = CatalogView::new(records).unwrap();
        let ordered = build_local_intents(&entries, &view, &view);
        assert_eq!(ordered.len(), entries.len());
        assert!(
            ordered
                .iter()
                .zip(&entries)
                .all(|(intent, entry)| intent.operation_id == entry.operation_id),
            "skipping deletion-only walks never changes sibling ordering"
        );
    }

    /// The capture transfer is admitted only for a **captured** local content
    /// operation whose bound payload is exactly the resident claim — planned
    /// states are not disk, so an enqueue-only command keeps core's normal
    /// materialization — and its move keeps the deterministic identity the
    /// recovery path derives, so both paths share one durable rename row.
    #[test]
    fn capture_transfer_requires_a_captured_operation_and_a_deterministic_id() {
        use crate::sync::outbox::PendingContent;
        use hfdrive_core::ids::{ConflictId, UploadId};
        use hfdrive_core::storage::{ObjectRef, PayloadKey, XetFileId};

        let workspace = WorkspaceId::new();
        let connection_id = ConnectionId::new();
        let root_id = ItemId::new();
        let item = ItemId::new();
        let copy = ItemId::new();
        let revision = OperationId::new();
        let capture_operation = OperationId::new();
        let version = VersionId::new();
        let base_version = VersionId::new();
        let bytes: &'static [u8] = b"capture";
        let state = |item_id: ItemId,
                     name: &str,
                     version: Option<VersionId>,
                     bytes: Option<&'static [u8]>| {
            ItemState::from_record(
                &ItemRecord {
                    item_id,
                    parent_id: Some(root_id),
                    name: name.to_owned(),
                    kind: format::ItemKind::File,
                    item_revision: revision,
                    content_version_id: version,
                    deleted: false,
                    content_operation: revision,
                    location_operation: revision,
                    deletion_operation: None,
                },
                bytes.map(Sha256Digest::of),
                bytes.map(|payload| payload.len() as u64),
            )
            .unwrap()
        };
        let expected = state(item, "same.txt", Some(version), Some(bytes));
        let copy_target = state(
            copy,
            "same (conflict 01234567).txt",
            Some(version),
            Some(bytes),
        );
        let winner = state(item, "same.txt", Some(VersionId::new()), Some(b"peer"));
        let mut plan = ReconcilePlan {
            workspace_id: workspace,
            mode: ReconcileMode::Writable,
            remote_ops: Vec::new(),
            versions: Vec::new(),
            changes: Vec::new(),
            operation_ids: Vec::new(),
            local_actions: vec![
                CoreAction {
                    action_id: ActionId::new(),
                    item_id: item,
                    action: CoreActionKind::UpdatePlaceholder,
                    expected: Some(expected.clone()),
                    target: Some(winner),
                    local_alias: None,
                },
                CoreAction {
                    action_id: ActionId::new(),
                    item_id: copy,
                    action: CoreActionKind::CreatePlaceholder,
                    expected: None,
                    target: Some(copy_target),
                    local_alias: None,
                },
            ],
            conflicts: vec![CoreConflict {
                conflict_id: ConflictId::new(),
                kind: hfdrive_core::reconcile::ConflictKind::ContentDivergence,
                item_id: item,
                competing_operations: vec![capture_operation],
                sides: Vec::new(),
                outcome: CoreConflictOutcome::KeepBoth,
                preserved_item_id: Some(copy),
                preserved_version_id: Some(version),
                preserved_name: None,
                preserved_parent_id: None,
            }],
            aliases: Vec::new(),
            intents: Vec::new(),
        };
        // Without a captured operation (an enqueue-only Restore/Resolve whose
        // planned state is not disk) the pair keeps core's materialization.
        assert!(transfer_losing_captures(&mut plan, &[]).unwrap().is_empty());
        assert!(
            plan.local_actions
                .iter()
                .any(|action| action.action == CoreActionKind::UpdatePlaceholder)
        );
        // The captured content operation with exactly the resident payload
        // transfers, and its move is the deterministic recovery identity.
        let capture = OutboxEntry {
            connection_id,
            operation_id: capture_operation,
            item_id: Some(item),
            base_commit: None,
            base_json: Some(
                String::from_utf8(
                    format::to_item_record_bytes(&ItemRecord {
                        item_id: item,
                        parent_id: Some(root_id),
                        name: "same.txt".to_owned(),
                        kind: format::ItemKind::File,
                        item_revision: revision,
                        content_version_id: Some(base_version),
                        deleted: false,
                        content_operation: revision,
                        location_operation: revision,
                        deletion_operation: None,
                    })
                    .unwrap(),
                )
                .unwrap(),
            ),
            observed_generation: 1,
            intent_json: serde_json::to_value(&SyncIntent::Content {
                item_id: *item.as_uuid(),
                content: PendingContent {
                    upload_id: *UploadId::new().as_uuid(),
                    version_id: *version.as_uuid(),
                    modified_at: "2026-12-03T22:10:00Z".to_owned(),
                },
            })
            .unwrap(),
            state: OutboxState::PayloadReady,
            snapshot_id: None,
            object_ref: Some(ObjectRef {
                key: PayloadKey::new(UploadId::new()),
                sha256: Sha256Digest::of(bytes),
                size: bytes.len() as u64,
                xet_file_id: XetFileId::new("ab".repeat(32)).unwrap(),
            }),
            candidate_commit: None,
            candidate_head_json: None,
            expected_etag: None,
            retry_class: hfdrive_state::RetryClass::None,
            next_attempt_at_ms: None,
        };
        let transfers = transfer_losing_captures(&mut plan, &[capture]).unwrap();
        assert_eq!(transfers.len(), 1);
        assert!(
            !plan
                .local_actions
                .iter()
                .any(|action| action.action == CoreActionKind::UpdatePlaceholder)
        );
        let rename = plan
            .local_actions
            .iter()
            .find(|action| action.action == CoreActionKind::Rename)
            .unwrap();
        let expected_id = ActionId::from_uuid(uuid::Uuid::new_v5(
            workspace.as_uuid(),
            &[
                capture_operation.as_bytes().as_slice(),
                copy.as_bytes().as_slice(),
                b"rename",
                version.as_bytes().as_slice(),
            ]
            .concat(),
        ))
        .unwrap();
        assert_eq!(
            rename.action_id, expected_id,
            "the initial transfer and the recovery rebuild share one durable rename row"
        );
        assert_eq!(
            rename
                .expected
                .as_ref()
                .and_then(|expected| expected.content_version_id),
            Some(base_version),
            "the durable old identity is the edited placeholder's actual inline base version"
        );
        assert_eq!(
            rename
                .target
                .as_ref()
                .and_then(|target| target.content_version_id),
            Some(version),
            "only the post-transfer target advances to the captured copy version"
        );
    }
}
