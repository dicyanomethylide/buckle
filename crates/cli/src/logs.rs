use std::fmt::Write as _;
use std::io::{self, Write as _};

use denials::{Change, Denial};
use policy::{Policy, Setting};

/// Targets listed per group before the rest is only counted.
const SHOWN: usize = 8;

/// Denials grouped by the change that would allow them, with the command for it.
pub fn summary(app: &str, policy: &Policy, denials: &[Denial]) -> String {
    if denials.is_empty() {
        return "Nothing recorded in this period.\n".into();
    }
    let mut out = String::new();
    for group in denials::group(denials, policy) {
        let state = if group.blocked { "Blocked" } else { "Would be blocked" };
        writeln!(out, "{state} by {}:", group.setting.name()).unwrap();
        for (action, count) in group.actions.iter().take(SHOWN) {
            writeln!(out, "  {count:>5}x  {action}").unwrap();
        }
        if group.actions.len() > SHOWN {
            writeln!(out, "         and {} more", group.actions.len() - SHOWN).unwrap();
        }
        match &group.change {
            Some(change) => writeln!(out, "  Allow it: {}\n", command(app, change)).unwrap(),
            None if group.setting == Setting::Always => {
                writeln!(out, "  buckle always blocks this.\n").unwrap();
            }
            None if group.setting == Setting::DenyByDefault => {
                writeln!(out, "  Allowed now, or no setting for it.\n").unwrap();
            }
            None => writeln!(out, "  The current policy already allows this.\n").unwrap(),
        }
    }
    out
}

pub fn follow(name: &str, policy: &Policy) -> Result<(), String> {
    eprintln!("Waiting for {name}; press Ctrl-C to stop.");
    for denial in denials::follow(&policy.app).map_err(|e| e.to_string())? {
        let denial = denial.map_err(|e| format!("cannot read the system log: {e}"))?;
        let state = if denial.blocked { "blocked" } else { "would block" };
        let line = format!(
            "{}  {state} [{}]  {}: {}",
            &denial.time[11..],
            denial.setting.name(),
            denial.process.escape_debug(),
            denial.to_string().escape_debug()
        );
        // Whoever reads the output has seen enough, as in `buckle logs -f App | head`.
        if writeln!(io::stdout(), "{line}").is_err() {
            return Ok(());
        }
    }
    Err("the system log stream ended".into())
}

/// The `buckle` command that makes `change`.
fn command(app: &str, change: &Change) -> String {
    match change {
        Change::Set(setting, value) => format!("buckle set {app} {}={value}", setting.name()),
        Change::Path(path, access) => {
            let path = shell_quote(&path.to_string_lossy());
            format!("buckle path {app} {path} {}", access.name())
        }
    }
}

pub fn shell_quote(text: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "/-_.".contains(c);
    if !text.is_empty() && text.chars().all(plain) {
        text.to_owned()
    } else {
        format!("'{}'", text.replace('\'', r"'\''"))
    }
}
