//! What an app may access, how that is stored, and the Seatbelt profile it becomes.
//!
//! No FFI and no UI: this crate only reads and writes policy files and produces SBPL text.

mod model;
mod paths;
mod profile;
mod settings;
mod store;
mod strict;

pub use model::{
    Access, AppRef, CustomPath, Files, Network, OwnSandbox, Permissions, Policy, Sensitive, Setting,
};
pub use paths::resolve;
pub use profile::{Context, DATA_FOLDERS, LEARNING_MARKER, Mode, Profile};
pub use store::Store;
pub use strict::{OWN_FOLDERS, switch_for};

use std::fmt;

/// A problem with a policy, already phrased for the user.
#[derive(Debug)]
pub struct Error(String);

impl Error {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Error(message.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;
