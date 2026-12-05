//! Platform-independent identities, remote format, catalog and synchronization
//! invariants.
#![forbid(unsafe_code)]

pub mod catalog;
pub mod catalog_diff;
pub mod format;
pub mod history;
pub mod ids;
pub mod names;
pub mod path_agreement;
pub mod raw_keys;
pub mod reconcile;
pub mod settings;
pub mod storage;
