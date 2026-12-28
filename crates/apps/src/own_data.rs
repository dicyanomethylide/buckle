//! Guesses which folders in the user's Library hold an app's own data.
//!
//! macOS has no record of this for apps outside the App Sandbox. Most use their bundle identifier, their
//! name or their maker's name, so those are what counts here.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use plist::Value;

use crate::{App, entitlements, info_plist};

/// Parts of bundle identifiers that say nothing about the app or its maker.
const GENERIC: [&str; 14] = [
    "app", "apple", "client", "co", "com", "desktop", "electron", "github", "gui", "io", "mac",
    "macos", "net", "org",
];

/// The names an app's own folders may have.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnData {
    pub bundle_id: Option<String>,
    names: BTreeSet<String>,
    /// Shared containers from its entitlements.
    groups: Vec<String>,
}

impl App {
    pub fn own_data(&self) -> OwnData {
        let mut names = BTreeSet::from([self.name.clone()]);
        let mut groups = Vec::new();
        if let Some(id) = &self.bundle_id {
            names.extend(id.split('.').skip(1).map(str::to_owned));
            // Both were read when the app was opened, so failing now only means fewer names.
            if let Ok(info) = info_plist(&self.path.join("Contents")) {
                let keys = ["CFBundleName", "CFBundleDisplayName", "CFBundleExecutable"];
                let texts = keys.iter().filter_map(|key| info.get(key)?.as_string());
                names.extend(texts.map(str::to_owned));
            }
            if let Ok(entitlements) = entitlements::read(&self.executable) {
                let listed = entitlements.get("com.apple.security.application-groups");
                let listed = listed.and_then(Value::as_array).into_iter().flatten();
                groups.extend(listed.filter_map(|v| v.as_string().map(str::to_owned)));
            }
        }
        // A name becomes part of a path, so it must not lead elsewhere.
        names.retain(|name| {
            name.chars().count() > 1
                && !name.contains(['/', '\0'])
                && !name.starts_with('.')
                && !GENERIC.contains(&name.to_lowercase().as_str())
        });
        let bundle_id =
            self.bundle_id.clone().filter(|id| id.contains('.') && !id.contains(['/', '\0']));
        OwnData { bundle_id, names, groups }
    }
}

impl OwnData {
    /// Whether an entry called `name` in one of the data folders belongs to the app.
    pub fn matches(&self, name: &str) -> bool {
        let lower = name.to_lowercase();
        if self.groups.iter().any(|group| group == name) {
            return true;
        }
        if let Some(id) = &self.bundle_id {
            // Also `<id>.binarycookies`, `group.<id>` and `TEAM.<id>.helper`.
            if format!(".{lower}.").contains(&format!(".{}.", id.to_lowercase())) {
                return true;
            }
        }
        let name = simplified(&lower);
        // As in an app called Notes that uses `Notes2`.
        let unnumbered = name.trim_end_matches(|c: char| c.is_ascii_digit());
        self.names.iter().any(|own| {
            let own = simplified(&own.to_lowercase());
            !own.is_empty() && (own == name || own == unnumbered)
        })
    }

    /// The app's own entries in `folder`, plus the names it is likely to create there.
    ///
    /// Links are left out: the app may have made them, to reach something else at its next launch.
    pub fn in_folder(&self, folder: &Path) -> Vec<PathBuf> {
        let mut found = self.existing(folder);
        let mut expected: BTreeSet<String> = self.bundle_id.iter().cloned().collect();
        for name in &self.names {
            let mut letters = name.chars();
            let first = letters.next().into_iter().flat_map(char::to_uppercase);
            expected.insert(first.chain(letters).collect());
            expected.insert(name.to_lowercase());
            expected.insert(name.clone());
        }
        let missing = expected.into_iter().map(|name| folder.join(name));
        found.extend(missing.filter(|path| fs::symlink_metadata(path).is_err()));
        found.sort();
        found.dedup();
        found
    }

    /// The app's own entries in `folder` that exist.
    pub fn existing(&self, folder: &Path) -> Vec<PathBuf> {
        let entries = fs::read_dir(folder).into_iter().flatten().flatten();
        let own = entries.filter(|entry| {
            entry.file_type().is_ok_and(|kind| !kind.is_symlink())
                && entry.file_name().to_str().is_some_and(|name| self.matches(name))
        });
        let mut own: Vec<_> = own.map(|entry| entry.path()).collect();
        own.sort();
        own
    }
}

fn simplified(name: &str) -> String {
    name.chars().filter(|c| !" -_".contains(*c)).collect()
}
