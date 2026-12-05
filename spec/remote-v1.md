# HF Drive remote format v1

Normative specification of the managed remote format stored under the managed
namespace `.hfdrive/` of an HF Bucket. The Rust model and canonical codec live
in `crates/hfdrive-core/src/format.rs`; the catalog tree lives in
`crates/hfdrive-core/src/catalog.rs`; portable names live in
`crates/hfdrive-core/src/names.rs`. Golden bytes are frozen in
`spec/fixtures/remote-v1/`. Any disagreement is resolved in favour of this
document and its frozen fixtures.

The remote format is byte-addressed: every record has exactly one accepted
spelling, and every immutable record is addressed by the SHA-256 of those exact
bytes. A decoder MUST accept only canonical bytes; an unknown required feature
or a newer schema MUST be rejected as unsupported, never reinterpreted, and a
managed prefix MUST NOT be initialized over an unsupported or foreign layout.

## Managed namespace layout

HF Drive owns exactly one top-level bucket name, `.hfdrive` (the workspace
prefix). Every full managed key begins `.hfdrive/`; the relative record
references spelled inside records (`objects/<id>`, `HEAD`, …) are the
suffixes below that prefix. Relative to `.hfdrive/` the application owns
exactly:

| Key | Object | Mutability |
| --- | --- | --- |
| `HEAD` | head record | replaced by conditional write |
| `commits/<commit-uuid>.json` | commit record | immutable |
| `catalog/<sha256>.json` | catalog page | immutable |
| `versions/<version-uuid>.json` | version record | immutable |
| `objects/<upload-uuid>` | payload bytes | immutable |
| `sync/…` | setup and sync bookkeeping records | conditional, CAS-updated |
| `probes/<run-uuid>/…` | one capability-probe run's fixtures | run-owned records |

UUID segments are lowercase hyphenated; `<sha256>` is 64 lowercase hex
characters. `HEAD` is never an immutable upload.

A managed prefix is not freely configurable: exactly two spellings are valid,
the workspace `.hfdrive` and one probe run namespace
`.hfdrive/probes/<run-uuid>` with a non-nil lowercase hyphenated run UUID. No
other spelling — an empty or bucket-root prefix, `hfdrive/…`,
`hfdrive-probe/…`, or any arbitrary path — is a valid managed prefix. There is
no legacy discovery, migration or recovery: a noncanonical connection is never
dispatched as this layout. Objects under `.hfdrive/` outside the set above are
not v1 records and are never interpreted.

Only the first path component `.hfdrive` is reserved from user files. Root
`HEAD`, root `objects/…` keys, `.hfdrive-notes`, nested `team/.hfdrive/readme`
and every other ordinary name are user paths. A root file named `.hfdrive`, or
a root name Windows would collide with it (any spelling with the same
collision key), is never created, deleted, overwritten or hidden by HF Drive;
such a root is reported by its exact path and is not managed over.

## Ordinary bucket paths

Every object outside `.hfdrive/` is an ordinary user object at its ordinary
bucket path, and the Hub tree of ordinary objects is a peer of the committed
catalog. An ordinary path is validated, never rewritten:

- It is a nonempty `/`-separated sequence of components; every component is a
  portable file name under the name rules below. Unicode spelling, spaces,
  `%` and `#` are preserved literally; nothing is normalized, case-folded,
  re-cased or otherwise rewritten.
- Empty components (leading, doubled or trailing `/`) and the traversal
  components `.` and `..` are rejected. An object key never ends in `/`; a
  directory is addressed as its own name.
- The first component must not be `.hfdrive` or any Windows case/collision
  equivalent of it (equal collision key). Only that first component is
  reserved: nested names such as `team/.hfdrive/readme` are ordinary, and
  sibling-name collisions are resolved by the catalog uniqueness rules, not
  by path validation.
- The whole path fits in 1024 UTF-8 bytes and every component in 255 UTF-16
  code units.
- Every rejection surfaces the exact candidate path; case, file/directory,
  length and Windows representability conflicts are reported by exact path
  rather than silently rewritten.

Ordinary paths use this grammar only. The relative references inside records
use the separate canonical key grammar of `RelativeKey` (additionally free of
`%`, `#`, `:`, `?`, `\` and control characters) and never carry ordinary
paths.

## Canonical JSON encoding

All managed records are UTF-8 JSON objects with exactly one accepted spelling:

1. Members are strictly ascending by their UTF-8 key bytes. Duplicate,
   missing, or unknown members are rejected.
2. Exactly one value per document; no trailing bytes.
3. Compact separators: `{"a":1,"b":[2]}`. Whitespace is never emitted and
   never accepted.
4. String escapes are minimal: `\"` `\\` `\b` `\t` `\n` `\f` `\r`, and
   `\u00xx` with lowercase hex for the remaining C0 controls
   (U+0000..U+0007, U+000B, U+000E..U+001F) and DEL (U+007F). Every other
   character, including all non-ASCII text and astral characters, is literal
   UTF-8. `\/`, surrogate escapes, non-minimal escapes, raw control bytes and
   raw DEL are rejected.
5. Numbers are nonnegative integers in canonical decimal: no sign, no leading
   zeros, no fraction, no exponent. Floats are rejected everywhere.
6. Every field of a record is present exactly once; an absent optional value
   is spelled `null`. Array order is part of the canonical spelling where this
   document defines one.
7. Nesting depth is at most 64.

## Common value rules

- Identifiers are non-nil UUIDs in lowercase hyphenated spelling. UUIDv4
  (OS CSPRNG) generates workspace, item, device, operation, upload, version,
  commit and generation identifiers; only deterministic conflict identities
  use UUIDv5. Item revisions are operation UUIDs.
- Digests are 64 lowercase hex characters (SHA-256 of exact bytes).
- Sizes and counts are nonnegative JSON integers within `u64`.
- Timestamps are RFC 3339 UTC with whole seconds, exactly
  `YYYY-MM-DDTHH:MM:SSZ`, with `Z` literal. Timestamps are display-only:
  devices and operations are never ordered by comparing them.

## Records

### Workspace binding and per-path agreement

`sync/binding.json` is a bounded canonical JSON record with schema
`hfdrive-binding-v1`. It binds stable owner/bucket identities to one workspace
and root item and carries the initial operation, commit, generation, probe-run
and canonical creation-time identities. A new initializer persists those same
identities in its local reviewed setup record before any remote effect and
creates the binding once with `If-None-Match: *`. It is never unconditionally
replaced. A racing initializer reads and verifies the winner but must obtain a
fresh review before joining it.

A valid binding without HEAD is an incomplete recognized bootstrap and resumes
with the same identities. A valid HEAD is an established workspace; a missing
binding does not authorize reinitialization and may be completed only after
review. Neither binding nor HEAD plus any other control content is foreign or
incomplete data, not an empty workspace. Only neither binding nor HEAD plus no
other control content is a new Enable; ordinary objects may be present and are
left unchanged. Read-only clients attach only to a valid committed HEAD and
never create the binding or run probes.

`sync/entries/<path-hash>.json` records are bounded canonical JSON documents.
The key hash is SHA-256 of the exact ordinary path's UTF-8 bytes. Each record
repeats that path and its stable bucket/workspace binding, a last-agreed base
and an optional pending transition; readers reject any mismatch. Updates use
strong-ETag CAS. Pending transitions reuse their operation identity across
interruption and are settled only after direct destination and committed
ancestry evidence agrees. Records and retained history follow bucket
visibility; neither contains credentials or local absolute roots.

### HEAD

Size bound 16 KiB. Members: `commit_id`, `format`, `generation`,
`required_features`, `root_item_id`, `schema_version`, `workspace_id`.

- `format` is the string `hfdrive`; anything else is not an HF Drive record.
- `schema_version` is the integer `1` for this document. Any other value is an
  unsupported schema.
- `required_features` is exactly the one-element array
  `["bucket-tree-v1"]`, the required format feature of the ordinary-bucket
  workspace layout: the managed namespace shares the bucket with ordinary
  user objects at their exact bucket paths. The canonical list is produced by
  the constructor helper (`format::required_features` in `format.rs`). An
  empty list (an older writer), an unknown feature, duplicates or any
  additional entry are all rejected as unsupported: a writer without
  `bucket-tree-v1` cannot publish a valid HEAD.
- `workspace_id` identifies the managed workspace; `root_item_id` identifies
  the single live root directory of the catalog.
- `commit_id` is the current committed publication; `generation` is a fresh
  UUID per successful publication (per successful HEAD replacement).

HEAD is the only authoritative mutable record. Publication replaces it with a
conditional write; that protocol is specified by the publication layer.

### Commit

Size bound 1 MiB; at most 1000 `operation_ids` and 1000 `changes`. Members:
`catalog_root`, `changes`, `commit_id`, `created_at`, `device_id`, `format`,
`operation_ids`, `parent_commit_id`, `schema_version`, `workspace_id`.

- `format`/`schema_version` carry the same values as HEAD.
- `parent_commit_id` is `null` only for the initial commit; otherwise the
  previous commit's ID. Commits are never rewritten.
- `catalog_root` is the hash of the catalog root page produced by this commit.
- `operation_ids` is the strictly ascending list of operation UUIDs included
  in this publication. Idempotent recovery searches this list in the
  committed ancestry.
- `changes` is an array of change entries in strictly ascending `item_id`
  order with at most one entry per item. Each entry has members `change`,
  `item_id`, `new_revision`, `old_revision` (in canonical member order
  `change`, `item_id`, `new_revision`, `old_revision`):
  - `change` is one of `create`, `content`, `location`, `deletion`,
    `undelete`.
  - `old_revision` is `null` exactly for `create`; every other change carries
    the item's previous revision and no change keeps the same revision.
  - `new_revision` is the item's revision after this commit.
- `device_id` records the publishing device. `created_at` is display-only.

### Version

Size bound 16 KiB. Members: `display`, `format`, `object_key`,
`schema_version`, `sha256`, `size`, `version_id`, `workspace_id`,
`xet_file_id`.

- `object_key` is exactly `objects/<upload-uuid>`; the payload is immutable.
- `size` is the payload length in bytes; `sha256` is the digest of the exact
  payload bytes. Digests, Xet identifiers and S3 ETags are distinct types and
  are never substituted for one another.
- `xet_file_id` is the opaque native Xet file identifier (64 lowercase hex in
  SDK spelling) and is required for managed file payloads; `None` is only
  valid for directory versions. An object without a required Xet identifier
  fails the native capability gate; managed payloads are never silently a
  generic HTTP/S3 format.
- `display` holds `modified_at` and `name`: the original client spelling and
  modification time for presentation only.

### Item record

The value of `i/` catalog entries. Members: `content_operation`,
`content_version_id`, `deleted`, `deletion_operation`, `item_id`,
`item_revision`, `kind`, `location_operation`, `name`, `parent_id`.

- `kind` is `file` or `directory`.
- `parent_id` is `null` only for the single live root directory. A non-root
  record has a nonempty name validated by the portable name rules.
- The root record is a live directory with an empty name and no content.
- Directories have `content_version_id: null`; files always carry a content
  version (empty files are valid: their version has `size: 0`).
- `deleted` is `true` exactly when `deletion_operation` is present. A deleted
  item stays in the tree as a tombstone forever (v1 has no garbage
  collection) and retains its identity, location and kind.
- `content_operation`, `location_operation` and `deletion_operation` are the
  operation UUIDs responsible for the current content, location/name and
  deletion state (`deletion_operation` is `null` while the deletion state was
  never changed). `item_revision` is one of these operations.

## Catalog pages and keys

One B+tree stores three index kinds in one key space:

| Key | Value | Purpose |
| --- | --- | --- |
| `i/<item-id>` | item record | the authoritative item entry |
| `c/<parent-id>/<name-hex>/<item-id>` | `{"item_id":<item-id>}` | live-child index |
| `n/<parent-id>/<collision-key-hex>` | `{"item_id":<item-id>}` | name-uniqueness index |

- `<name-hex>` is the lowercase hex of the name's exact UTF-8 spelling.
- `<collision-key-hex>` is the lowercase hex of the name's collision key
  (below). Both are nonempty.
- A live item has exactly one `i/` entry and, when it has a parent, exactly
  one `c/` and one `n/` entry naming it. Deleting (tombstoning) removes
  exactly the item's `c/` and `n/` entries and keeps `i/`. A name slot is
  never overwritten: the uniqueness index rejects a second live occupant.
- Keys compare by raw bytes. Global key order is strictly ascending.

Pages are `{"entries":[...],"format":"hfdrive","kind":"leaf",
"schema_version":1}` (leaf) or `{"children":[...],...,"kind":"branch"}`
(branch). A leaf entry is `{"key":...,"value":...}`; a branch child is
`{"first_key":...,"page_id":...}`. Entries are strictly ascending by key;
children are strictly ascending by `first_key`. A page holds at most 128
entries/children and encodes to at most 256 KiB. A branch child covers the key
range `[first_key, next child's first_key)`; the last child covers everything
at or above its `first_key` within the parent's range. `first_key` is the
inclusive lower bound of the child's subtree and equals its smallest key when
the child is created; it is retained as a lower bound as keys are deleted (v1
never merges or rebalances pages). An emptied leaf is dropped instead of
rebalanced.

A page's identity is the SHA-256 of its canonical encoding. A reader MUST
verify the hash of every loaded page, global key order, member/entry shapes
and child ranges against the parent's bounds. Tree nesting is bounded in
depth; a corrupt remote tree is an invariant error, never a silent rewrite.

The tree mutates copy-on-write: a mutation rewrites only the affected
root-to-leaf paths, splits overflow pages at the median, and shares every
unchanged subtree by hash. A save therefore rewrites `O(paths)` pages, not the
manifest. Exactly one live root, unique portable sibling names, live directory
parents and acyclic parent links are enforced before publication; the tree
never compares timestamps.

## Names and the portable collision key

Name spellings are preserved exactly (case and Unicode form included). A name
is accepted only if it is portable as a Windows final path component: at most
255 UTF-16 code units, no control characters or NUL, none of `< > : " / \ | ?
*`, no trailing dot or space, and not a reserved DOS device name (`CON`,
`PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `COM`/`LPT` followed by one digit,
including the superscript digit spellings `¹ ² ³ ⁰ ⁴ ⁵ ⁶ ⁷ ⁸ ⁹`, with or
without an extension). Remote names are validated with the same rules, so a
remote name can never be unrepresentable locally.

The collision key of a name is the UTF-8 bytes of the name after Unicode NFC
normalization followed by Unicode default (non-Turkic) full case folding. Two
names with equal collision keys must never share one parent; the winning item
keeps its original spelling.

The resolved data versions are frozen format inputs, pinned by
`spec/fixtures/remote-v1/name-collisions.json`:

- NFC: `unicode-normalization 0.1.26`, Unicode Character Database 18.0.0.
- Default full case folding: `unicode-casefold 0.2.0`, Unicode Character
  Database 9.0.0.

Changing either dependency's data version changes collision identities for
existing workspaces and requires a remote format migration.

## Retention

There is no remote garbage collection in v1. Every committed version, commit
and catalog page is retained for history and restore; retained history can
incur storage costs independently of Xet bandwidth deduplication. Diagnostics
can report a computed `RetentionSnapshot { epoch: 0, retained_commits,
pending_upload_reservations }`; the type is descriptive and has no deletion
method. Unknown usage is reported as unknown.

## Bounds summary

| Record | Bound |
| --- | --- |
| HEAD | 16 KiB |
| Commit | 1 MiB, 1000 operations, 1000 changes |
| Version | 16 KiB |
| Catalog page | 256 KiB, 128 entries/children |
| JSON nesting | 64 |
| Name | 255 UTF-16 code units |
| Ordinary path | 1024 UTF-8 bytes |

## Versioning and migration

`schema_version` is `1`. A reader that meets a newer schema or a
`required_features` list other than exactly `["bucket-tree-v1"]` rejects the
record as unsupported and never initializes over it. Canonical spelling,
index grammar, name rules and the frozen collision data versions are part of
the format: changing any of them is a schema migration with new golden
fixtures, not an in-place edit.
