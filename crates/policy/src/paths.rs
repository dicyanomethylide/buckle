use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::{fs, io};

use crate::{Error, Result};

/// Resolves symlinks in `path`, which doesn't have to exist yet.
///
/// Seatbelt matches the real path of a file, so a rule for an unresolved one would never apply. For
/// a missing path, the deepest existing parent is resolved and the rest is kept as written.
pub fn resolve(path: &Path) -> Result<PathBuf> {
    let fail = |reason: &dyn std::fmt::Display| {
        Error::new(format!("cannot resolve {}: {reason}", path.display()))
    };
    if !path.is_absolute() {
        return Err(fail(&"not an absolute path"));
    }
    let mut existing = path.to_path_buf();
    let mut missing: Vec<OsString> = Vec::new();
    loop {
        match fs::canonicalize(&existing) {
            Ok(mut resolved) => {
                resolved.extend(missing.iter().rev());
                return Ok(resolved);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // It exists as a link to something missing, so its real location is unknown.
                if fs::symlink_metadata(&existing).is_ok() {
                    return Err(fail(&"it is a broken link"));
                }
                // `file_name` is `None` for a trailing `..`, which can't be resolved by hand.
                let name = existing.file_name().ok_or_else(|| fail(&"it contains `..`"))?;
                missing.push(name.to_owned());
                existing.pop();
            }
            Err(e) => return Err(fail(&e)),
        }
    }
}
