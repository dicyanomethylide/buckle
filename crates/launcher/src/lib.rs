//! Turns a saved policy into a launch. Shared with the CLI, so what it shows is what runs.

use std::path::{Path, PathBuf};

use apps::{App, OffSwitch, Verdict};
use policy::{Context, DATA_FOLDERS, Mode, OWN_FOLDERS, OwnSandbox, Policy, Profile, Store};

/// Everything needed to start an app under its policy.
pub struct Launch {
    pub app: App,
    pub profile: Profile,
    /// Turns off the app's own sandbox, if the policy asks for that.
    pub off_switch: Option<OffSwitch>,
}

impl Launch {
    /// Reads the policy in `file` and prepares its app. `launcher` is the launcher binary.
    pub fn from_policy(file: &Path, launcher: &Path, mode: Mode) -> Result<Launch, String> {
        let policy = Store::read(file).map_err(|e| e.to_string())?;
        let file = std::path::absolute(file).map_err(|e| e.to_string())?;
        Self::new(&policy, file.parent().unwrap_or(&file), launcher, mode)
    }

    /// `store` is the folder holding the policy, which the app must not change.
    pub fn new(
        policy: &Policy,
        store: &Path,
        launcher: &Path,
        mode: Mode,
    ) -> Result<Launch, String> {
        let path = &policy.app.path;
        let app =
            App::open(path).map_err(|e| format!("cannot open app {}: {e}", path.display()))?;
        if app.bundle_id != policy.app.bundle_id {
            return Err(format!("{} is no longer the app this policy is for", path.display()));
        }
        if app.compatibility.verdict == Verdict::Unsupported {
            return Err(format!("{} is unsupported: {}", app.name, app.compatibility.reason));
        }
        let bundled_services = match app.bundle_id {
            Some(_) => apps::bundled_services(&app.path)
                .map_err(|e| format!("cannot inspect {}: {e}", path.display()))?,
            None => Vec::new(),
        };
        let method = policy.permissions.own_sandbox;
        let own = match method {
            OwnSandbox::Keep => None,
            _ => {
                app.own_sandbox().map_err(|e| format!("cannot inspect {}: {e}", path.display()))?
            }
        };
        let own = own.unwrap_or_default();
        if method == OwnSandbox::Off && own.off.is_none() {
            return Err(format!("buckle doesn't know how to turn off {}'s own sandbox", app.name));
        }
        if method == OwnSandbox::Helpers && own.helpers.is_empty() {
            return Err(format!("{} has no helpers with a sandbox of their own", app.name));
        }
        let home = seatbelt::home_dir().map_err(|e| format!("cannot find home folder: {e}"))?;
        let mut protected = vec![
            Store::default_dir(&home),
            store.to_path_buf(),
            launcher.to_path_buf(),
            // Installed in the same folder as the launcher.
            launcher.with_file_name("buckle"),
            launcher.with_file_name("buckle-gui"),
        ];
        protected.dedup();
        let context = Context {
            own_data: own_data(&app, &home)?,
            home,
            protected,
            bundled_services,
            sandboxing_helpers: own.helpers,
        };
        let profile = policy.profile(&context, mode).map_err(|e| e.to_string())?;
        let off_switch = own.off.filter(|_| method == OwnSandbox::Off);
        Ok(Launch { app, profile, off_switch })
    }
}

/// The app's own folders in the user's Library, including likely ones that don't exist yet.
fn own_data(app: &App, home: &Path) -> Result<Vec<PathBuf>, String> {
    let own = app.own_data();
    let mut found = Vec::new();
    for folder in DATA_FOLDERS.iter().chain(&OWN_FOLDERS) {
        let folder = policy::resolve(&home.join(folder)).map_err(|e| e.to_string())?;
        found.extend(own.in_folder(&folder));
    }
    Ok(found)
}
