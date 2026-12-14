//! Expose the CLI's surface for downstream users that might want to customise
//! the binary. Assume breaking changes might occur for this module at any
//! point.
pub mod args;
pub mod killswitch;
pub mod main;
pub mod validators;
