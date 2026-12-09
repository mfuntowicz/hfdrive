# Vendored `xet-client` 1.8.1 — HF Drive transport-budget and API compatibility patch

## What this is

`xet-client/` is the **published crates.io `xet-client` 1.8.1 source, unmodified
except for the minimal patch recorded in `xet-client.patch`** (unified diff
against the pristine registry source). The transport-budget changes are
authorized by the HF Drive plan ("if absent, add a narrowly pinned source patch
exposing body-stream token-bucket hooks and wire counters at the actual transport
boundary"). Three behavior-preserving API renames also avoid deprecation warnings.

The pinned official Xet SDK (hf-xet 1.8.1 → xet-client 1.8.1) has **no public
hook** at its HTTP body transport boundary. Its `XetConfig` exposes only
concurrency/retry/timeout knobs (`client.*`, `data.*`, `reconstruction.*`, all
inspected); `reqwest-middleware` middlewares cannot see body bytes; response
bodies are consumed as opaque `reqwest::Response` streams. Therefore HF Drive
cannot pace or count the encoded CAS/dedup/range wire bytes from outside the
crate. The transport-budget portion of the patch adds that hook.

## What the patch changes (and what it does not)

Added (one new file):
- `src/common/transport_budget.rs` — `TransportBudgetHook` (a gate future per
  encoded body chunk), the process-global hook registry, a zero-copy
  `GatedStream` adapter, `collect_gated` (the gated form of
  `Response::bytes()`), `gated_static_body`, and deterministic unit tests.

Wired into the **existing** body streams (six call sites, no logic changes):
- `src/cas_client/progress_tracked_streams.rs` — `UploadProgressStream::wrap_bytes_as_stream`
  and `DownloadProgressStream::wrap_stream` now return their streams gated at
  the encoded upload/download boundary. This covers every xorb upload, grant
  upload, shard upload and xorb/multipart download body: all CAS payload
  transfers funnel through these two constructors.
- `src/cas_client/remote_client.rs` — the xorb-upload-grant JSON request body
  (`gated_static_body`), the multipart/byteranges response collection, and the
  global-dedup shard download (`collect_gated`).
- `src/cas_client/shard_upload_v2.rs` — the `/v2/shards` NDJSON response stream.
- `src/cas_client/retry_wrapper.rs` — `run_and_extract_bytes`, the generic
  bounded response collector.

API compatibility (no policy or ordering changes):
- `src/cas_client/retry_wrapper.rs` — `RetryIf::spawn` → `RetryIf::start`.
- `src/cas_client/adaptive_concurrency/controller.rs` — `AtomicU64::fetch_update`
  → `try_update`, preserving the throttling closure and both memory orderings.
- `src/cas_client/telemetry/sink.rs` — `AtomicUsize::fetch_update` → `try_update`,
  preserving the in-flight limit, closure, and both memory orderings.
- `src/cas_client/simulation/local_client.rs` — fixed-size hash decoding uses
  `as_chunks::<8>()`, preserving the decoded bytes.
- `Cargo.toml` — the redundant `homepage` field is omitted because it is
  identical to `repository`.

**Untouched:** Xet chunking, CAS protocol, deduplication, reconstruction,
authentication, retry policy, adaptive concurrency, telemetry accounting, and
all request shapes. The transport edits wrap existing body streams; the API
compatibility edits only replace deprecated entry-point names and equivalent
chunk iteration; the manifest cleanup removes metadata redundant with
`repository`.

Deliberately not metered by this patch (documented in `docs/transfers.md`):
small JSON control bodies of hub/token-refresh calls and telemetry POSTs —
they are not CAS/dedup/range payload paths.

## Provenance

| Item | Value |
| --- | --- |
| Package | `xet-client` 1.8.1 (crates.io) |
| License | Apache-2.0 (declared in `Cargo.toml`, upstream repository) |
| Upstream | https://github.com/huggingface/xet-core |
| Upstream commit | `0b04d7e9a4989808a05799a5f9bc3d66947d5aef` |
| `.crate` archive SHA-256 | `5d2ecf14e1f7ef15b721bd0eaf79116360c2bad6a81edc7ce52b78a17439186a` |
| `Cargo.lock` checksum | `5d2ecf14e1f7ef15b721bd0eaf79116360c2bad6a81edc7ce52b78a17439186a` (identical) |

Verification performed at vendoring time (2026-11-13):
- Registry `.crate` archive SHA-256 equals the workspace `Cargo.lock`
  checksum entry for `xet-client` (the exact artifact the build pinned).
- Byte-level equality of vendored files against upstream at the recorded
  commit: `src/cas_client/progress_tracked_streams.rs` SHA-256
  `0ede157475cc8c291a07c11f8a70986481f5305470765d432da0af859e0be5aa` and
  `src/common/http_client.rs` SHA-256
  `13164dbd03e888a16d6f4063eb087c2462a6b178409c5f15ff856127c402e2b7`
  match both the registry source and `raw.githubusercontent.com` at
  `0b04d7e9…`.

`xet-client.patch` is the complete delta (pristine registry source → this
directory); regenerate with:

```
diff -ruN -x '.cargo-ok' <archive-src>/xet-client-1.8.1 vendor/xet-core/xet-client > vendor/xet-core/xet-client.patch
```

`<archive-src>` is extracted from the checksum-pinned `.crate` archive, never
from cargo's extracted registry tree: that tree carries a local `.cargo-ok`
extraction marker which published archives do not, and a patch referencing it
fails its first hunk on a strict application. The `-x '.cargo-ok'` exclusion
keeps the marker out of the delta even if a local tree is used.

## Integration (exact manifest changes; applied by the parent)

In the workspace root `Cargo.toml`:

```toml
[workspace]
members = ["crates/*"]
exclude = ["vendor"]          # vendored patch target is not a workspace member

[workspace.dependencies]
xet-client = { version = "=1.8.1", default-features = false, features = ["rustls-tls"] }

[patch.crates-io]
xet-client = { path = "vendor/xet-core/xet-client" }
```

In `crates/hfdrive-hf/Cargo.toml` `[dependencies]`:

```toml
xet-client.workspace = true
```

(`hfdrive-hf` names the hook trait to adapt its shared `WireBudget`; the
feature set matches the one `hf-xet` forwards into `xet-client`, so no TLS
feature graph changes.)

Then regenerate `Cargo.lock` once (`cargo update -p xet-client` or a plain
build) and re-run the resolved-feature inspection (rustls-only, no
native-tls/OpenSSL).

## Checks for this tree (named for the parent's acceptance run)

```
cargo test --manifest-path vendor/xet-core/xet-client/Cargo.toml transport_budget
cargo test -p hfdrive-hf --locked --target x86_64-pc-windows-msvc
```

The first runs the vendored module's deterministic hook/stream tests (its
dev-dependencies resolve standalone); the second runs HF Drive's
transport-level gating scenario (`tests/wire_budget.rs`) against the installed
hook, proving bytes/rate/cancellation with no SDK-path bypass.

---

# Vendored `xet-data` 1.8.1 + `hf-xet` 1.8.1 — HF Drive abort/drain patch

## What this is

`xet-data/` and `hf-xet/` are the **published crates.io `xet-data` 1.8.1 and
`hf-xet` 1.8.1 sources, unmodified except for the minimal patches recorded in
`xet-data.patch` and `hf-xet.patch`** (unified diffs against the pristine
registry sources). This is the second pinned source patch: the upload path
must cancel a payload upload's **block (xorb) uploads** and **wait for them to
stop** before it releases its upload permit, and the pinned SDK has no seam
for either.

## Why a patch is truly required

- `FileUploadSession` (`xet-data`) spawns block (xorb) uploads into a session
  level `JoinSet` (`xorb_upload_tasks`) **independently of the file task**.
  `XetUploadCommit::abort` cancels the file-task subtree only; the block
  uploads keep writing.
- The `JoinSet` is joined **only** inside `finalize_impl` — the `commit()`
  path. An abandoned session's `Drop` merely emits telemetry: its block
  uploads are never cancelled and never joined.
- Neither `xet-data` nor `hf-xet` exposes any abort/quiescence API for those
  tasks (`FileUploadSession`'s public surface ends at the finalize variants;
  `XetUploadCommit`'s `abort` is synchronous and subtree-scoped). There is no
  existing SDK cancellation/session API that reaches them.

## What the patch changes (and what it does not)

`xet-data.patch`:
- `src/processing/file_upload_session.rs` — the `XorbUploadSet` coordinator
  (the session's block (xorb) upload task set) plus the HF Drive session
  seam:
  - **Admission gate**: once closed, new block uploads are refused under the
    same lock that spawns them — a refusal is a cancellation error, never the
    "already present" answer — and dedup-producer registration is gated the
    same way (refused once closed, so no worker joins a drained set).
  - **Persistent cancellation**: one `watch` signal — stored with
    `send_replace` even when no receiver exists yet, so a worker that passed
    admission but has not subscribed still sees it — observed with `wait_for`
    (not `changed`) by every block-upload body, dedup producer and the
    finalizer's shard step. Each wait drops its watch read guard before it
    completes, so a cancellation branch that drops its sibling work can never
    deadlock the destructor signalling the same watch. A drop-only teardown
    stops throttled uploads even when a contended `try_lock` skips
    `abort_all`.
  - **Completion barrier + result joins**: a guard counts spawned-and-unfinished
    block uploads and producers; finalization/checkpoint join every task's
    **actual** result *as results appear* — never waiting on the barrier
    first, so a published error is observed while stalled siblings still run,
    and on the first error the siblings are cancelled and drained before the
    error returns (a permit is never held on an impossible commit). The first
    failure is signalled at task *completion* — before any waiter reaps the
    handle — so a pending admission is interrupted immediately; a failure is
    recorded while the task lock that removed the handle is still held; and
    the set **retains** it as a transparent `DataError::Retained` wrapper
    (identical display and classification for every waiter, whichever one
    reaped the handles), so a concurrent checkpoint can never join an
    already-drained set and report success for uploads that failed or were
    cancelled.
  - `abort_block_uploads()` / `abort_and_drain()` / `block_uploads_inflight()`
    — the cancellation/quiescence seam HF Drive drives from its upload path,
    covering block **and shard** uploads; `Drop` calls the abort.
  - one deterministic test (`abort_and_drain_cancels_and_joins_block_uploads`)
    driving the real task set (admission close, producer cancellation, and
    completed-but-unreaped quiescence).
- `src/processing/file_cleaner.rs` — the dedup worker registers as a producer
  (counted against the barrier, refused once the session is closed) and
  observes the persistent cancellation, so a drain cancels and joins it
  instead of letting a detached worker spawn a block upload after the drain.
- `src/processing/shard_interface/native.rs` — shard uploads run in their own
  reachable `XorbUploadSet` (the same admission gate, persistent cancellation
  and result joins), so the session's drain reaches them and awaits their
  termination before any upload permit is released; a published failure also
  interrupts the spawn loop's pending permit admission instead of letting a
  stalled sibling hold it while an error waits. The wasm variant
  (`shard_interface/wasm.rs`) uploads shards inline inside its own
  `upload_and_register_session_shards` and tracks that inline phase with a
  guard the drain awaits (no task set, no `Send` bound): the shared session
  code goes through the platform-neutral inflight/drain seam.
- `src/error.rs` — `DataError::Retained(Arc<DataError>)`, a transparent
  wrapper classifying exactly like the original it carries (see
  `hf-xet`'s `from_data_error_ref`): the same CAS response is classified
  identically by whichever waiter observes it.
- `src/progress_tracking/progress_types.rs` — `AtomicU64::fetch_update` →
  `try_update`, preserving both progress closures and memory orderings.
- `Cargo.toml` — the redundant `homepage` field is omitted because it is
  identical to `repository`.

`hf-xet.patch` (`src/xet_session/upload_commit.rs`, `src/error.rs`,
`Cargo.toml`, `Cargo.lock`):
- `XetUploadCommitInner::abort` also cancels the session's block uploads.
- `XetUploadCommit::abort_and_drain()` — the abort plus the awaited drain.
- `XetUploadCommit::block_uploads_inflight()` — the quiescence check.
- `XetUploadCommitInner` arms a detached watcher that bridges the TaskRuntime
  cancellation token into the session sets' abort (weak session reference,
  aborted when the commit is dropped), and its destructor synchronously
  aborts the session's uploads **before** tearing the bridge down: the sets
  live outside the task tree, so without both, a parent `XetSession::abort`
  (or abort-then-drop before the bridge ever polls) would keep block/shard
  uploads writing after the session reports cancellation.
- `src/error.rs` — the recursive `DataError::Retained` classification arm.
- `Cargo.toml` — the redundant `homepage` field is omitted because it is
  identical to `repository`; a `[patch.crates-io]` table points
  `xet-client`/`xet-data` at the sibling patched crates, so standalone builds
  of this vendored crate never resolve the registry originals (whose APIs lack
  the session seam). The table is ignored when the parent workspace builds
  this crate as a patched dependency (its root patch redirects the same pair).
- `Cargo.lock` — the intentional companion of the table: the two patched
  crates resolve as path entries (no registry source/checksum) and
  `tokio-retry` is pinned at `0.3.2` (the vendored `xet-client` uses
  `RetryIf::start`).

**Untouched:** chunking, CAS protocol, deduplication, reconstruction,
authentication, retry policy, upload scheduling, progress reporting, and all
request shapes. The patch adds cancellation/quiescence entry points and wires
the existing abort to them; no upload path performs any different work.

## Provenance

| Item | `xet-data` | `hf-xet` |
| --- | --- | --- |
| Package (crates.io) | `xet-data` 1.8.1 | `hf-xet` 1.8.1 |
| `.crate` archive SHA-256 | `4bee6a38a72ce254d6e9c952e6a1cc559258dbeee7af02c07e85fc09f2f99653` | `bdb202f8910aade02b4e235a24007b24645bac466607023588fde19aba0fe062` |

`xet-data.patch` / `hf-xet.patch` are the complete deltas (pristine registry
source → this directory); regenerate with:

```
diff -ruN -x '.cargo-ok' <archive-src>/xet-data-1.8.1 vendor/xet-core/xet-data > vendor/xet-core/xet-data.patch
diff -ruN -x '.cargo-ok' <archive-src>/hf-xet-1.8.1 vendor/xet-core/hf-xet > vendor/xet-core/hf-xet.patch
```

(`-x '.cargo-ok'` for the same reason as above: the extraction marker is not
part of the published archives and must not appear in the deltas. Verify by
applying the patches to archive extracts of the checksum-pinned `.crate`
files above and comparing the result — including `Cargo.lock` — against this
directory: the trees must match byte for byte. The comparison target is the
**canonical Git blob** (LF) content pinned by `.gitattributes`, not a
Windows checkout that may have normalized line endings.)

## Integration (exact manifest changes; applied by the parent)

In the workspace root `Cargo.toml`, alongside the `xet-client` patch:

```toml
[patch.crates-io]
xet-client = { path = "vendor/xet-core/xet-client" }
xet-data = { path = "vendor/xet-core/xet-data" }
hf-xet = { path = "vendor/xet-core/hf-xet" }
```

(`hfdrive-hf` needs no new direct dependency: it drives the seam through
`hf-xet`'s `XetUploadCommit`.)

## Checks for this tree

```
cargo test --manifest-path vendor/xet-core/xet-data/Cargo.toml --lib abort_and_drain
cargo test -p hfdrive-provider --locked --offline a_failed_journal_write
```

(`--lib` keeps to the patched unit tests: `xet-data` 1.8.1's own `tests/`
integration targets do not compile against the published `xet-runtime`
1.8.1 — they import `xet_runtime::test_set_constants`, which that crate has
never exported. Pre-existing upstream breakage, untouched by this patch.)

The first proves cancellation and join on the session's real block-upload
task set; the second proves the HF Drive upload path cancels a live stage and
waits for its block uploads to stop before a failed journal write surfaces —
block-task cancellation, not an outer-future drop.
