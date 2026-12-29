//! `buckle`: restrict what Mac apps may access, from the command line.

mod logs;
mod settings;

use std::ffi::OsString;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use apps::{App, Verdict};
use clap::{Parser, Subcommand};
use manager::{Buckle, app_ref};
use policy::{Access, Mode, Policy, Store};

/// Restrict what Mac apps may access.
///
/// Rules apply only to apps started with `buckle run`. Opening an app from Finder, the Dock or
/// Spotlight starts it without restrictions.
#[derive(Parser)]
#[command(name = "buckle", version)]
struct Cli {
    /// Folder holding the policies [default: ~/Library/Application Support/buckle/policies]
    #[arg(long, global = true, env = "BUCKLE_STORE", hide = true)]
    store: Option<PathBuf>,
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    /// List installed apps and whether they can be restricted
    List {
        /// Include Apple's own apps, which can't be restricted
        #[arg(long)]
        all: bool,
        /// Only apps that have a policy
        #[arg(long)]
        restricted: bool,
    },
    /// Show an app's policy
    Show {
        /// App name, bundle ID, or path to an app or command-line tool
        app: String,
        /// Print the exact Seatbelt profile instead
        #[arg(long)]
        sbpl: bool,
    },
    /// Create a policy or change its settings
    #[command(after_help = settings::HELP)]
    Set {
        app: String,
        /// Settings as NAME=VALUE; none creates a policy with the defaults
        settings: Vec<String>,
    },
    /// Set the access level of one file or folder
    Path {
        app: String,
        path: PathBuf,
        /// none, read-only, read-write, or remove to drop the rule
        level: String,
    },
    /// Delete an app's policy
    Reset { app: String },
    /// Start an app under its policy
    Run {
        app: String,
        /// Start even if the app is already running
        #[arg(long)]
        anyway: bool,
        /// Block nothing, only record what the policy would block; see `buckle logs`
        #[arg(long)]
        learn: bool,
        /// Arguments for the app
        #[arg(last = true)]
        args: Vec<OsString>,
    },
    /// Run a command once under rules that aren't saved
    ///
    /// Starts from the default policy and ignores a saved one. Everything the command starts gets the
    /// same rules, so `buckle try --network off zsh` opens a restricted shell.
    #[command(after_help = settings::TRY_HELP)]
    Try {
        /// Block a file or folder
        #[arg(long, value_name = "PATH")]
        block: Vec<PathBuf>,
        /// Allow only reading a file or folder
        #[arg(long, value_name = "PATH")]
        read_only: Vec<PathBuf>,
        /// Make the whole disk read-only and block controlling other apps
        #[arg(long)]
        read_only_all: bool,
        /// Block everything that isn't allowed (experimental)
        #[arg(long)]
        deny_by_default: bool,
        /// Allow a file or folder inside a blocked one
        #[arg(long, value_name = "PATH")]
        allow: Vec<PathBuf>,
        /// off, this-mac or full
        #[arg(long, value_name = "LEVEL")]
        network: Option<String>,
        /// Any other setting; see `buckle set --help`
        #[arg(long = "set", value_name = "NAME=VALUE")]
        settings: Vec<String>,
        /// A command, app name or path, and its arguments
        #[arg(required = true, trailing_var_arg = true)]
        command: Vec<OsString>,
    },
    /// Show what was blocked and which setting would allow it
    Logs {
        app: String,
        /// How far back to look, such as 30m, 2h or 1d
        #[arg(long, default_value = "1h")]
        last: String,
        /// Show new entries as they happen
        #[arg(long, short, conflicts_with = "last")]
        follow: bool,
    },
    /// Test that policies can be enforced, without starting anything
    Check {
        /// All apps with a policy if left out
        app: Option<String>,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("buckle: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    let buckle = Session(Buckle::new(cli.store)?);
    match cli.command {
        Action::List { all, restricted } => buckle.list(all, restricted),
        Action::Show { app, sbpl } => buckle.show(&app, sbpl),
        Action::Set { app, settings } => {
            buckle.edit(&app, chooses(&settings), |policy| apply(policy, &settings))
        }
        Action::Path { app, path, level } => buckle.set_path(&app, &path, &level),
        Action::Reset { app } => buckle.reset(&app),
        Action::Run { app, anyway, learn, args } => buckle.run(&app, anyway, learn, &args),
        Action::Try {
            block,
            read_only,
            read_only_all,
            deny_by_default,
            allow,
            network,
            mut settings,
            command,
        } => {
            if deny_by_default {
                settings.insert(0, "deny-by-default=on".into());
            }
            settings.extend(network.map(|level| format!("network={level}")));
            // If a path is given twice, the stricter rule stays.
            let paths =
                [(allow, Access::ReadWrite), (read_only, Access::ReadOnly), (block, Access::None)];
            buckle.try_once(&command, read_only_all, &settings, &paths)
        }
        Action::Logs { app, last, follow } => buckle.logs(&app, &last, follow),
        Action::Check { app } => buckle.check(app.as_deref()),
    }
}

/// Runs one command.
struct Session(Buckle);

impl Session {
    fn list(&self, all: bool, restricted: bool) -> Result<ExitCode, String> {
        for app in self.0.apps() {
            if app.path.starts_with("/System") && !all {
                continue;
            }
            let policy = match self.0.load(&app) {
                Ok(Some(_)) => "policy",
                Ok(None) if restricted => continue,
                Ok(None) => "",
                Err(_) => "DAMAGED",
            };
            let (mut verdict, mut reason) = (verdict(&app), app.compatibility.reason.as_str());
            if app.compatibility.verdict != Verdict::Unsupported
                && has_own_sandbox(&app).unwrap_or(false)
            {
                (verdict, reason) =
                    ("choose", "sandboxes itself; see own-sandbox in `buckle set --help`");
            }
            println!("{verdict:<12} {policy:<8} {:<28} {reason}", app.name);
        }
        Ok(ExitCode::SUCCESS)
    }

    fn show(&self, name: &str, sbpl: bool) -> Result<ExitCode, String> {
        let app = self.find(name)?;
        let saved = self.load(&app)?;
        if sbpl {
            let policy = saved.ok_or_else(|| no_policy(&app))?;
            let profile = self.0.profile(&policy)?;
            for (key, path) in &profile.params {
                println!("; {key} = {}", path.display());
            }
            print!("{}", profile.sbpl);
            return Ok(ExitCode::SUCCESS);
        }
        println!("# {} ({}): {}", app.name, verdict(&app), app.compatibility.reason);
        match saved {
            Some(policy) => {
                println!("# {}", self.0.store().file(&policy.app).display());
                if !policy.sensitive.other_app_data {
                    println!("# Its own data: {}", own_data(&app)?);
                }
                print!("{}", policy.to_toml().map_err(|e| e.to_string())?);
            }
            None => println!("# No policy: this app is unrestricted."),
        }
        Ok(ExitCode::SUCCESS)
    }

    /// Changes a policy, creating it first if needed, and saves it only if it can be enforced.
    /// `chosen` says that the user decided what to do about the app's own sandbox.
    fn edit(
        &self,
        name: &str,
        chosen: bool,
        change: impl FnOnce(&mut Policy) -> Result<(), String>,
    ) -> Result<ExitCode, String> {
        let app = self.find(name)?;
        let saved = self.load(&app)?;
        let new = saved.is_none();
        let mut policy = saved.unwrap_or_else(|| Policy::new(app_ref(&app)));
        change(&mut policy)?;
        if new && !chosen {
            require_no_own_sandbox(&app)?;
        }
        let file = self.0.save(&policy)?;
        println!("Saved {}", file.display());
        println!("Changes apply the next time you start {} with `buckle run`.", app.name);
        Ok(ExitCode::SUCCESS)
    }

    fn set_path(&self, name: &str, path: &Path, level: &str) -> Result<ExitCode, String> {
        let given = std::path::absolute(path).map_err(|e| e.to_string())?;
        let path = policy::resolve(&given).unwrap_or_else(|_| given.clone());
        let access: Option<Access> = match level {
            "remove" => None,
            level => Some(Access::from_name(level).map_err(|e| e.to_string())?),
        };
        self.edit(name, false, |policy| {
            // Older rules may be stored under a link.
            let known = policy.set_path(&path, access)
                || (access.is_none() && policy.set_path(&given, None));
            if !known && access.is_none() {
                return Err(format!("there is no rule for {}", path.display()));
            }
            Ok(())
        })
    }

    fn reset(&self, name: &str) -> Result<ExitCode, String> {
        let app = self.find(name)?;
        if self.0.remove(&app)? {
            println!("Removed the policy for {}. It is now unrestricted.", app.name);
        } else {
            println!("{} has no policy.", app.name);
        }
        Ok(ExitCode::SUCCESS)
    }

    fn run(
        &self,
        name: &str,
        anyway: bool,
        learn: bool,
        args: &[OsString],
    ) -> Result<ExitCode, String> {
        let app = self.find(name)?;
        self.load(&app)?.ok_or_else(|| no_policy(&app))?;
        if !anyway && is_open(&app)? {
            return Err(format!("{}, or use --anyway", already_open(&app)));
        }
        let mode = if learn { Mode::Learn } else { Mode::Enforce };
        if learn {
            eprintln!("Learning mode: {} runs WITHOUT its restrictions.", app.name);
        }
        let error = self.0.launch_command(&app, mode).args(args).exec();
        Err(format!("cannot start {}: {error}", self.0.launcher().display()))
    }

    fn try_once(
        &self,
        command: &[OsString],
        read_only_all: bool,
        settings: &[String],
        paths: &[(Vec<PathBuf>, Access)],
    ) -> Result<ExitCode, String> {
        let (program, args) = command.split_first().expect("clap requires a command");
        let app = match program.to_str() {
            Some(name) if !name.contains('/') => match in_path(name) {
                Some(path) => {
                    App::open(&path).map_err(|e| format!("cannot open {}: {e}", path.display()))?
                }
                None => self.find(name).map_err(|_| format!("no command or app named {name}"))?,
            },
            _ => App::open(Path::new(program))
                .map_err(|e| format!("cannot open {}: {e}", program.display()))?,
        };
        let mut policy = Policy::new(app_ref(&app));
        // First, so that the other options can make exceptions.
        if read_only_all {
            policy.make_read_only(self.0.home());
        }
        apply(&mut policy, settings)?;
        for (paths, access) in paths {
            for path in paths {
                // A typing mistake would otherwise protect nothing, unnoticed.
                if !path.exists() {
                    return Err(format!("there is no {}", path.display()));
                }
                let path = std::path::absolute(path).map_err(|e| e.to_string())?;
                let path = policy::resolve(&path).map_err(|e| e.to_string())?;
                policy.set_path(&path, Some(*access));
            }
        }
        if !chooses(settings) {
            require_no_own_sandbox(&app)?;
        }
        if is_open(&app)? {
            return Err(already_open(&app));
        }
        let error = self.0.try_command(&policy)?.args(args).exec();
        Err(format!("cannot start {}: {error}", self.0.launcher().display()))
    }

    fn logs(&self, name: &str, last: &str, follow: bool) -> Result<ExitCode, String> {
        let app = self.find(name)?;
        let policy = self.load(&app)?.ok_or_else(|| no_policy(&app))?;
        if follow {
            logs::follow(&app.name, &policy)?;
        } else {
            let denials = denials::history(&policy.app, last).map_err(|e| e.to_string())?;
            let summary = logs::summary(&logs::shell_quote(name), &policy, &denials);
            // The reader may stop early, as in `buckle logs App | head`.
            let _ = std::io::Write::write_all(&mut std::io::stdout(), summary.as_bytes());
            eprintln!("macOS drops some entries when an app does a lot at once.");
        }
        Ok(ExitCode::SUCCESS)
    }

    fn check(&self, name: Option<&str>) -> Result<ExitCode, String> {
        let selected = match name {
            Some(name) => {
                let app = self.find(name)?;
                let file = self.0.store().file(&app_ref(&app));
                if !file.exists() {
                    return Err(no_policy(&app));
                }
                vec![file]
            }
            None => self.0.store().files().map_err(|e| e.to_string())?,
        };
        let mut failed = false;
        for file in &selected {
            let label = Store::read(file)
                .map(|policy| policy.app.path.display().to_string())
                .unwrap_or_else(|_| file.display().to_string());
            match self.0.check(file) {
                Ok(()) => println!("ok      {label}"),
                Err(reason) => {
                    failed = true;
                    println!("FAILED  {label}\n{reason}");
                }
            }
        }
        if selected.is_empty() {
            println!("No policies yet.");
        }
        Ok(if failed { ExitCode::FAILURE } else { ExitCode::SUCCESS })
    }

    fn load(&self, app: &App) -> Result<Option<Policy>, String> {
        self.0.load(app)
    }

    fn find(&self, query: &str) -> Result<App, String> {
        self.0.find(query)
    }
}

/// Finds a command like a shell does.
fn in_path(name: &str) -> Option<PathBuf> {
    let folders = std::env::var_os("PATH")?;
    std::env::split_paths(&folders).map(|folder| folder.join(name)).find(|path| {
        path.metadata().is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    })
}

/// Changes settings given as NAME=VALUE.
fn apply(policy: &mut Policy, settings: &[String]) -> Result<(), String> {
    settings.iter().try_for_each(|setting| {
        let (name, value) =
            setting.split_once('=').ok_or_else(|| format!("{setting}: expected NAME=VALUE"))?;
        policy.set(name, value).map_err(|e| format!("{e}; see `buckle set --help`"))
    })
}

/// Many apps hand over to a running copy, which would do the work without restrictions.
fn is_open(app: &App) -> Result<bool, String> {
    Ok(app.bundle_id.is_some() && !manager::running(app)?.is_empty())
}

fn already_open(app: &App) -> String {
    format!("{} is already running, possibly without restrictions. Quit it first", app.name)
}

fn require_no_own_sandbox(app: &App) -> Result<(), String> {
    if !has_own_sandbox(app)? {
        return Ok(());
    }
    Err(format!(
        "{} sandboxes itself, and macOS allows only one sandbox. Choose what to do with \
         own-sandbox=off, helpers or keep; see `buckle set --help`",
        app.name
    ))
}

fn chooses(settings: &[String]) -> bool {
    settings.iter().any(|setting| setting.starts_with("own-sandbox="))
}

fn has_own_sandbox(app: &App) -> Result<bool, String> {
    let own = app.own_sandbox();
    Ok(own.map_err(|e| format!("cannot inspect {}: {e}", app.name))?.is_some())
}

fn no_policy(app: &App) -> String {
    format!("{} has no policy; create one with `buckle set`", app.name)
}

fn verdict(app: &App) -> &'static str {
    match app.compatibility.verdict {
        Verdict::Supported => "supported",
        Verdict::MayBreak => "may break",
        Verdict::Unsupported => "unsupported",
    }
}

/// The app's own folders in the user's Library, for display.
fn own_data(app: &App) -> Result<String, String> {
    let names = manager::own_data(app)?;
    let names: Vec<_> = names.iter().map(|name| name.escape_debug().to_string()).collect();
    Ok(if names.is_empty() { "none found".into() } else { names.join(", ") })
}
