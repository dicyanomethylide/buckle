//! What the command line and the app have in common: finding apps, and loading, saving and running
//! their policies.

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use apps::App;
use launcher::Launch;
use policy::{AppRef, DATA_FOLDERS, LEARNING_MARKER, Mode, Policy, Profile, Store};

pub struct Buckle {
    home: PathBuf,
    store: Store,
    launcher: PathBuf,
}

/// A running copy of an app.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Running {
    pub pid: i32,
    pub state: State,
}

/// Judged by the sandbox the process has. Supported apps never have one of their own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    Unrestricted,
    /// Started in learning mode, which blocks almost nothing.
    Learning,
    Restricted,
}

impl Buckle {
    /// Uses the launcher next to this program, and the user's own policies unless given a folder.
    pub fn new(store: Option<PathBuf>) -> Result<Self, String> {
        let me = std::env::current_exe().map_err(|e| format!("cannot find buckle itself: {e}"))?;
        Self::with_launcher(store, me.with_file_name("launcher"))
    }

    pub fn with_launcher(store: Option<PathBuf>, launcher: PathBuf) -> Result<Self, String> {
        let home = seatbelt::home_dir().map_err(|e| format!("cannot find home folder: {e}"))?;
        let store = store.unwrap_or_else(|| Store::default_dir(&home));
        let store = Store::new(std::path::absolute(store).map_err(|e| e.to_string())?);
        Ok(Buckle { home, store, launcher })
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Installed apps, plus any app or tool elsewhere that has a policy, sorted by name.
    pub fn apps(&self) -> Vec<App> {
        let mut apps = apps::installed(&self.home);
        for file in self.store.files().unwrap_or_default() {
            // Damaged policies of installed apps show up when loading them.
            let Ok(policy) = Store::read(&file) else { continue };
            if apps.iter().all(|app| app.path != policy.app.path) {
                apps.extend(App::open(&policy.app.path));
            }
        }
        apps.sort_by_key(|app| app.name.to_lowercase());
        apps
    }

    /// Finds an app by path, bundle ID or name.
    pub fn find(&self, query: &str) -> Result<App, String> {
        if query.contains('/') {
            return App::open(Path::new(query)).map_err(|e| format!("cannot open {query}: {e}"));
        }
        let mut matches = apps::installed(&self.home);
        matches.retain(|app| {
            app.name.eq_ignore_ascii_case(query)
                || app.bundle_id.as_deref().is_some_and(|id| id.eq_ignore_ascii_case(query))
        });
        match matches.len() {
            0 => Err(format!("no app named {query}; try `buckle list` or give a path")),
            1 => Ok(matches.remove(0)),
            _ => {
                let paths: Vec<_> = matches.iter().map(|a| a.path.display().to_string()).collect();
                Err(format!("{query} matches several apps; give a path:\n{}", paths.join("\n")))
            }
        }
    }

    pub fn load(&self, app: &App) -> Result<Option<Policy>, String> {
        self.store.load(&app_ref(app)).map_err(|e| e.to_string())
    }

    /// Saves a policy, but only if macOS accepts the profile it generates.
    pub fn save(&self, policy: &Policy) -> Result<PathBuf, String> {
        // Refuses unsupported and replaced apps with a clearer reason than the trial below.
        self.profile(policy)?;
        let trial = tempfile::tempdir().map_err(|e| format!("cannot test the policy: {e}"))?;
        let file = Store::new(trial.path().to_owned()).save(policy).map_err(|e| e.to_string())?;
        self.check(&file)?;
        self.store.save(policy).map_err(|e| e.to_string())
    }

    /// Returns whether there was a policy to remove.
    pub fn remove(&self, app: &App) -> Result<bool, String> {
        self.store.remove(&app_ref(app)).map_err(|e| e.to_string())
    }

    /// The exact profile `policy` is enforced with.
    pub fn profile(&self, policy: &Policy) -> Result<Profile, String> {
        Launch::new(policy, self.store.dir(), &self.launcher, Mode::Enforce).map(|l| l.profile)
    }

    /// Tests that the policy in `file` can be enforced, without starting its app.
    pub fn check(&self, file: &Path) -> Result<(), String> {
        let output = Command::new(&self.launcher)
            .arg("--policy")
            .arg(file)
            .arg("--check")
            .output()
            .map_err(|e| format!("cannot start {}: {e}", self.launcher.display()))?;
        if output.status.success() {
            return Ok(());
        }
        let reason = String::from_utf8_lossy(&output.stderr);
        Err(reason.trim().trim_start_matches("launcher: ").to_owned())
    }

    /// Starts `app` under its saved policy. Arguments for the app can be added.
    pub fn launch_command(&self, app: &App, mode: Mode) -> Command {
        let mut command = Command::new(&self.launcher);
        command.arg("--policy").arg(self.store.file(&app_ref(app)));
        if mode == Mode::Learn {
            command.arg("--learn");
        }
        command.arg("--");
        command
    }

    /// Starts the policy's app without saving the policy. Arguments for the app can be added.
    pub fn try_command(&self, policy: &Policy) -> Result<Command, String> {
        let mut command = Command::new(&self.launcher);
        command.arg("--policy-text").arg(policy.to_toml().map_err(|e| e.to_string())?);
        command.arg("--store").arg(self.store.dir()).arg("--");
        Ok(command)
    }

    /// The user's real home folder.
    pub fn home(&self) -> &Path {
        &self.home
    }

    pub fn launcher(&self) -> &Path {
        &self.launcher
    }
}

pub fn app_ref(app: &App) -> AppRef {
    AppRef { bundle_id: app.bundle_id.clone(), path: app.path.clone() }
}

/// The names of the app's own folders among other apps' data, as far as they exist.
pub fn own_data(app: &App) -> Result<Vec<String>, String> {
    let home = seatbelt::home_dir().map_err(|e| format!("cannot find home folder: {e}"))?;
    let own = app.own_data();
    let found = DATA_FOLDERS.iter().flat_map(|folder| own.existing(&home.join(folder)));
    let names = found.filter_map(|path| Some(path.file_name()?.to_string_lossy().into_owned()));
    Ok(names.collect::<BTreeSet<_>>().into_iter().collect())
}

/// Running copies of `app`, not counting its helpers.
pub fn running(app: &App) -> Result<Vec<Running>, String> {
    let output = Command::new("/bin/ps")
        .args(["-axo", "pid=,comm="])
        .output()
        .map_err(|e| format!("cannot list running apps: {e}"))?;
    let executable = app.executable.to_string_lossy();
    let list = String::from_utf8_lossy(&output.stdout);
    let pids = list.lines().filter_map(|line| {
        let (pid, program) = line.trim_start().split_once(' ')?;
        (program.trim_start() == executable).then(|| pid.parse().ok())?
    });
    // A process that ends in between is no longer running.
    Ok(pids.filter_map(|pid| Some(Running { pid, state: state(pid).ok()? })).collect())
}

fn state(pid: i32) -> io::Result<State> {
    let (operation, path) = LEARNING_MARKER;
    let denied = |operation| seatbelt::is_denied(pid, operation, Some(path.as_ref()));
    Ok(if !seatbelt::is_sandboxed(pid)? {
        State::Unrestricted
    } else if denied(operation)? && !denied("file-read-data")? {
        State::Learning
    } else {
        State::Restricted
    })
}
