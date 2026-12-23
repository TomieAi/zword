//! Bottom crate of the zword workspace (decoupling Phase 1).
//!
//! Holds the types and frozen constants every other part names — IR
//! schema versions and the semantic profile type — so later extractions
//! (`zword-format/pe`, `zword-lift/x86`, decompile) can depend down on
//! them instead of cycling through the root crate. The root crate
//! re-exports everything here under its old paths.

pub mod profile;
pub mod schema;
