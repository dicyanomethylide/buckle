//! Applies a Seatbelt profile to itself, then becomes the target program.
//!
//! Fails closed: on any error it prints the reason and exits without starting the target.

use std::convert::Infallible;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use apps::OffSwitch;
use launcher::Launch;
use policy::{LEARNING_MARKER, Mode, Policy};

const USAGE: &str = "usage: launcher --policy <file.toml> [--learn] [--check] [-- args...]
       launcher --policy-text <toml> --store <folder> [-- args...]
       launcher --profile <file.sb> [--param KEY=PATH]... -- <executable> [args...]";

enum Invocation {
    /// Normal use: the policy decides what to start.
    Policy { file: PathBuf, mode: Mode, check: bool, args: Vec<OsString> },
    /// A policy that isn't saved anywhere. `store` holds the saved ones, which stay protected.
    Unsaved { policy: String, store: PathBuf, args: Vec<OsString> },
    /// A hand-written profile, for tests and experiments.
    Profile { file: PathBuf, params: Vec<(String, PathBuf)>, target: PathBuf, args: Vec<OsString> },
}

struct Start {
    sbpl: String,
    params: Vec<(String, PathBuf)>,
    target: PathBuf,
    args: Vec<OsString>,
    variables: Vec<(&'static str, &'static str)>,
    is_app: bool,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("launcher: {reason}");
            ExitCode::FAILURE
        }
    }
}

/// Returns only if there is nothing to start: after an error or a successful `--check`.
fn run() -> Result<(), String> {
    let (start, mode, check) = match parse(std::env::args_os().skip(1))? {
        Invocation::Policy { file, mode, check, args } => {
            (from_launch(Launch::from_policy(&file, &launcher()?, mode)?, args), mode, check)
        }
        Invocation::Unsaved { policy, store, args } => {
            let policy = Policy::from_toml(&policy).map_err(|e| e.to_string())?;
            let launch = Launch::new(&policy, &store, &launcher()?, Mode::Enforce)?;
            (from_launch(launch, args), Mode::Enforce, false)
        }
        Invocation::Profile { file, params, target, args } => {
            (from_profile(&file, params, target, args)?, Mode::Enforce, false)
        }
    };
    let params: Vec<(&str, &OsStr)> =
        start.params.iter().map(|(k, p)| (k.as_str(), p.as_os_str())).collect();

    seatbelt::close_inherited_descriptors()
        .map_err(|e| format!("cannot close inherited descriptors: {e}"))?;
    seatbelt::apply(&start.sbpl, &params).map_err(|e| format!("cannot apply sandbox: {e}"))?;
    if check {
        return Ok(());
    }
    if mode == Mode::Learn {
        seatbelt::use_up_withheld_reports(Path::new(LEARNING_MARKER.1))
            .map_err(|e| format!("cannot prepare the log: {e}"))?;
    }
    let result: Result<Infallible, _> =
        seatbelt::replace_process(&start.target, &start.args, &start.variables, start.is_app);
    let Err(e) = result;
    Err(format!("cannot start {}: {e}", start.target.display()))
}

fn launcher() -> Result<PathBuf, String> {
    std::env::current_exe().map_err(|e| format!("cannot find the launcher itself: {e}"))
}

fn from_launch(launch: Launch, mut args: Vec<OsString>) -> Start {
    let Launch { app, profile, off_switch } = launch;
    let mut variables = Vec::new();
    match off_switch {
        Some(OffSwitch::Argument(switch)) => args.insert(0, switch.into()),
        Some(OffSwitch::Variable(name, value)) => variables.push((name, value)),
        None => {}
    }
    Start {
        sbpl: profile.sbpl,
        params: profile.params,
        target: app.executable,
        args,
        variables,
        // Tools started from a terminal keep the terminal's privacy permissions, as usual.
        is_app: app.bundle_id.is_some(),
    }
}

fn from_profile(
    file: &Path,
    params: Vec<(String, PathBuf)>,
    target: PathBuf,
    args: Vec<OsString>,
) -> Result<Start, String> {
    let sbpl = fs::read_to_string(file)
        .map_err(|e| format!("cannot read profile {}: {e}", file.display()))?;
    // Seatbelt matches resolved paths, so a rule for `/tmp/x` would silently never apply.
    let params = params
        .into_iter()
        .map(|(key, path)| match fs::canonicalize(&path) {
            Ok(resolved) => Ok((key, resolved)),
            Err(e) => Err(format!("cannot resolve parameter {key}={}: {e}", path.display())),
        })
        .collect::<Result<_, _>>()?;
    // The target keeps its given name: multi-call binaries and virtualenvs depend on it.
    let target = std::path::absolute(&target)
        .map_err(|e| format!("cannot resolve target {}: {e}", target.display()))?;
    let metadata = fs::metadata(&target)
        .map_err(|e| format!("cannot find target {}: {e}", target.display()))?;
    if !metadata.is_file() {
        return Err(format!("target {} is not a file", target.display()));
    }
    Ok(Start { sbpl, params, target, args, variables: Vec::new(), is_app: false })
}

fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Invocation, String> {
    let mut policy_file = None;
    let mut policy_text = None;
    let mut store = None;
    let mut profile = None;
    let mut check = false;
    let mut mode = Mode::Enforce;
    let mut params: Vec<(String, PathBuf)> = Vec::new();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--") => break,
            Some("--policy") if policy_file.is_none() => {
                policy_file = Some(PathBuf::from(args.next().ok_or(USAGE)?));
            }
            Some("--policy-text") if policy_text.is_none() => {
                let text = args.next().ok_or(USAGE)?;
                policy_text = Some(text.into_string().map_err(|_| "the policy is not valid text")?);
            }
            Some("--store") if store.is_none() => {
                store = Some(PathBuf::from(args.next().ok_or(USAGE)?));
            }
            Some("--profile") if profile.is_none() => {
                profile = Some(PathBuf::from(args.next().ok_or(USAGE)?));
            }
            Some("--check") => check = true,
            // Reports what the policy would block, without blocking it.
            Some("--learn") => mode = Mode::Learn,
            Some("--param") => {
                let value = args.next().ok_or(USAGE)?;
                let (key, path) = split_param(&value).ok_or_else(|| {
                    format!("bad parameter {}; expected KEY=PATH", value.display())
                })?;
                if params.iter().any(|(k, _)| *k == key) {
                    return Err(format!("parameter {key} given twice"));
                }
                params.push((key, path));
            }
            _ => return Err(format!("unexpected argument {}\n{USAGE}", arg.display())),
        }
    }
    if let (Some(policy), Some(store)) = (&policy_text, &store) {
        let alone = policy_file.is_none() && profile.is_none() && params.is_empty();
        if !alone || check || mode != Mode::Enforce {
            return Err(USAGE.into());
        }
        let (policy, store) = (policy.clone(), store.clone());
        return Ok(Invocation::Unsaved { policy, store, args: args.collect() });
    }
    if policy_text.is_some() || store.is_some() {
        return Err(USAGE.into());
    }
    match (policy_file, profile) {
        (Some(file), None) if params.is_empty() => {
            Ok(Invocation::Policy { file, mode, check, args: args.collect() })
        }
        (None, Some(file)) if !check && mode == Mode::Enforce => {
            let target = PathBuf::from(args.next().ok_or(USAGE)?);
            if target.parent() == Some(Path::new("")) {
                return Err(format!(
                    "target {} must be a path; PATH is not searched",
                    target.display()
                ));
            }
            Ok(Invocation::Profile { file, params, target, args: args.collect() })
        }
        _ => Err(USAGE.into()),
    }
}

fn split_param(value: &OsStr) -> Option<(String, PathBuf)> {
    let bytes = value.as_bytes();
    let split = bytes.iter().position(|&b| b == b'=')?;
    let key = std::str::from_utf8(&bytes[..split]).ok()?;
    let path = &bytes[split + 1..];
    (!key.is_empty() && !path.is_empty())
        .then(|| (key.to_owned(), PathBuf::from(OsStr::from_bytes(path))))
}
