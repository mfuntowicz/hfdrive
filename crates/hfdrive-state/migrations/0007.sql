-- The local mirror of the shared per-path agreement records at
-- `.hfdrive/sync/entries/<path-hash>.json`: one row per exact ordinary path
-- of a connection, keyed by (connection, SHA-256 of the exact path).
--
-- * `record_json` holds the exact canonical remote record bytes
--   (`hfdrive_core::path_agreement::to_bytes`), stored verbatim and never
--   re-serialized by the state layer.
-- * `revision` mirrors the record's shared CAS revision (>= 1; revision 0 is
--   reserved for "row absent") and is the local insert/update CAS token.
-- * `remote_etag` is the strong validator the remote record object was last
--   observed with; `staging_json` is provider-owned durable staging/work
--   evidence that never enters the shared record.
-- * `pending_operation_id` is projected from the record's pending transition
--   (its durable operation identity) so pending-only health and scheduling
--   queries never parse or scan settled history.
--
-- A missing row is never read as a deletion: a path whose deletion both sides
-- agreed on has a row whose record carries the agreed-deleted state, while a
-- never-uploaded path has no row at all.
CREATE TABLE path_agreements (
    connection_id BLOB NOT NULL REFERENCES connections(connection_id) ON DELETE CASCADE,
    path_hash BLOB NOT NULL CHECK (length(path_hash) = 32),
    path TEXT NOT NULL,
    record_json TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision >= 1),
    remote_etag TEXT,
    staging_json TEXT,
    pending_operation_id BLOB CHECK (pending_operation_id IS NULL OR length(pending_operation_id) = 16),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= 0),
    PRIMARY KEY (connection_id, path_hash)
);

-- Pending-only scheduling reads one connection's unfinished path transitions
-- in durable oldest-first (created_at_ms, path_hash) order without walking
-- settled rows.
CREATE INDEX path_agreements_pending
    ON path_agreements (connection_id, created_at_ms, path_hash)
    WHERE pending_operation_id IS NOT NULL;

-- The bounded user-action view (`list_pending_manual_path_agreements`) is a
-- subset of the pending transitions: only rows whose record carries an exact
-- pending manual action. This partial index holds exactly those rows
-- (settled and automatic rows never enter it), so the manual page is an
-- ordered index search over (connection_id, created_at_ms, path_hash) that
-- stops at the display bound no matter how large the automatic backlog is.
-- Its predicate is the exact one the manual statement filters with, so index
-- and statement can never disagree about which rows are manual.
CREATE INDEX path_agreements_pending_manual
    ON path_agreements (connection_id, created_at_ms, path_hash)
    WHERE pending_operation_id IS NOT NULL
      AND json_extract(record_json, '$.pending.manual_action') IS NOT NULL;
