use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::{fs, process};

use crate::{AppRef, Error, Policy, Result};

/// A folder with one TOML file per app.
pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn new(dir: PathBuf) -> Self {
        Store { dir }
    }

    /// Where buckle keeps policies for the user whose home folder is `home`.
    pub fn default_dir(home: &Path) -> PathBuf {
        home.join("Library/Application Support/buckle/policies")
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn file(&self, app: &AppRef) -> PathBuf {
        self.dir.join(format!("{}.toml", app.key()))
    }

    /// The saved policy, or `None` if there isn't one. A damaged policy is an error.
    pub fn load(&self, app: &AppRef) -> Result<Option<Policy>> {
        let file = self.file(app);
        if !file.try_exists().map_err(|e| describe("read", &file, &e))? {
            return Ok(None);
        }
        let policy = Self::read(&file)?;
        if policy.app != *app {
            return Err(Error::new(format!(
                "policy {} belongs to {}",
                file.display(),
                policy.app.path.display()
            )));
        }
        Ok(Some(policy))
    }

    /// Every policy file, readable or not.
    pub fn files(&self) -> Result<Vec<PathBuf>> {
        let entries = match fs::read_dir(&self.dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            result => result.map_err(|e| describe("list", &self.dir, &e))?,
        };
        let mut files = Vec::new();
        for entry in entries {
            files.push(entry.map_err(|e| describe("list", &self.dir, &e))?.path());
        }
        files.retain(|f| f.extension().is_some_and(|e| e == "toml"));
        files.sort();
        Ok(files)
    }

    pub fn read(file: &Path) -> Result<Policy> {
        let text = fs::read_to_string(file).map_err(|e| describe("read", file, &e))?;
        Policy::from_toml(&text)
            .map_err(|e| Error::new(format!("invalid policy {}: {e}", file.display())))
    }

    /// Replaces the saved policy in one step, so a crash can't leave half a file.
    pub fn save(&self, policy: &Policy) -> Result<PathBuf> {
        let text = policy.to_toml()?;
        let file = self.file(&policy.app);
        let temporary = file.with_extension(format!("tmp-{}", process::id()));
        let write = || -> io::Result<()> {
            fs::DirBuilder::new().recursive(true).mode(0o700).create(&self.dir)?;
            let mut options = fs::OpenOptions::new();
            let mut out =
                options.write(true).create(true).truncate(true).mode(0o600).open(&temporary)?;
            out.write_all(text.as_bytes())?;
            out.sync_all()?;
            fs::rename(&temporary, &file)
        };
        write().map_err(|e| {
            let _ = fs::remove_file(&temporary);
            describe("save", &file, &e)
        })?;
        Ok(file)
    }

    /// Returns whether there was a policy to remove.
    pub fn remove(&self, app: &AppRef) -> Result<bool> {
        let file = self.file(app);
        match fs::remove_file(&file) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(describe("remove", &file, &e)),
        }
    }
}

fn describe(action: &str, file: &Path, error: &io::Error) -> Error {
    Error::new(format!("cannot {action} policy {}: {error}", file.display()))
}
