//! Reads what the sandbox blocked from the system log and explains it.
//!
//! Every generated rule carries a tag naming the app and the setting, so entries can be matched
//! exactly, without tracking processes or guessing from paths.

mod explain;

pub use explain::{Change, Group, group, suggestion};

use std::io::{self, BufRead, BufReader};
use std::process::{Child, ChildStdin, Command, Stdio};

use policy::{AppRef, Setting};
use serde_json::Value;

/// One log entry: something a restricted app tried.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Denial {
    /// Local time, such as `2026-12-28 07:53:11`.
    pub time: String,
    pub process: String,
    pub setting: Setting,
    /// The Seatbelt operation, such as `file-read-data`.
    pub operation: String,
    /// A path, service or address. Empty if the log names none.
    pub target: String,
    /// `false` in learning mode, where the action was only reported.
    pub blocked: bool,
    /// macOS merges repeated entries.
    pub count: u32,
}

/// Entries about `app` from the last while, given as in `30m`, `2h` or `1d`; oldest first.
///
/// Can be incomplete: macOS drops entries in bursts, and up to eight a minute in learning mode.
pub fn history(app: &AppRef, last: &str) -> io::Result<Vec<Denial>> {
    let valid = last.len() > 1
        && last.ends_with(['m', 'h', 'd'])
        && last[..last.len() - 1].bytes().all(|b| b.is_ascii_digit());
    if !valid {
        return Err(io::Error::other(format!("{last} is not a time span like 30m, 2h or 1d")));
    }
    // Reports from learning mode have a lower priority, which `log` hides by default.
    let output = log(app, &["show", "--info", "--debug", "--last", last]).output()?;
    if !output.status.success() {
        let reason = String::from_utf8_lossy(&output.stderr);
        return Err(io::Error::other(format!("cannot read the system log: {}", reason.trim())));
    }
    let tag = app.log_tag();
    Ok(output.stdout.split(|&b| b == b'\n').filter_map(|line| parse(line, &tag)).collect())
}

/// Runs its arguments until standard input closes. That happens however our process ends, even if it
/// is killed, so `log stream` never outlives it.
const SUPERVISOR: &str = r#"trap : INT TERM HUP; "$@" & exec >&-; read -r _; kill $!"#;

/// New entries about one app, as they happen. Stops when dropped.
pub struct Follow {
    child: Child,
    lines: io::Split<BufReader<std::process::ChildStdout>>,
    tag: String,
}

pub fn follow(app: &AppRef) -> io::Result<Follow> {
    let log = log(app, &["stream", "--level", "debug"]);
    let mut child = Command::new("/bin/sh")
        .args(["-c", SUPERVISOR, "sh"])
        .arg(log.get_program())
        .args(log.get_args())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let stdout = child.stdout.take().expect("stdout is piped");
    Ok(Follow { child, lines: BufReader::new(stdout).split(b'\n'), tag: app.log_tag() })
}

/// Ends a [`Follow`] when dropped, even while another thread waits for its next entry.
pub struct Stop {
    _stdin: Option<ChildStdin>,
}

impl Follow {
    /// Hands over control of when to stop. Dropping `Follow` then waits for that.
    pub fn stop_handle(&mut self) -> Stop {
        Stop { _stdin: self.child.stdin.take() }
    }
}

impl Iterator for Follow {
    type Item = io::Result<Denial>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match self.lines.next()? {
                Ok(line) => {
                    if let Some(denial) = parse(&line, &self.tag) {
                        return Some(Ok(denial));
                    }
                }
                Err(e) => return Some(Err(e)),
            }
        }
    }
}

impl Drop for Follow {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.wait();
    }
}

fn log(app: &AppRef, args: &[&str]) -> Command {
    let mut command = Command::new("/usr/bin/log");
    // Keys contain only letters, digits and `-_.`, so they need no escaping. Only the kernel can
    // report for the sandbox; an app writing look-alike entries is ignored. Don't filter by subsystem:
    // that works for `log show`, but matches nothing in `log stream`.
    let predicate = format!(
        r#"processID == 0 AND sender == "Sandbox" AND eventMessage CONTAINS "{}""#,
        app.log_tag()
    );
    command.args(args).args(["--style", "ndjson", "--predicate", &predicate]);
    command.stdin(Stdio::null());
    command
}

/// Reads one line of `log --style ndjson`. Anything but a report with our tag gives `None`.
fn parse(line: &[u8], tag: &str) -> Option<Denial> {
    let entry: Value = serde_json::from_slice(line).ok()?;
    let time = entry["timestamp"].as_str()?.get(..19)?.to_owned();
    // The tag is the last line. Paths can contain line breaks, so split from the end.
    let (report, marker) = entry["eventMessage"].as_str()?.rsplit_once('\n')?;
    let setting = Setting::from_name(marker.strip_prefix(tag)?)?;

    let (count, report) = match report.split_once(" for Sandbox: ") {
        Some((prefix, report)) if prefix.contains("duplicate report") => {
            (prefix.split(' ').next()?.parse().ok()?, report)
        }
        _ => (1, report.strip_prefix("Sandbox: ")?),
    };
    // `name(pid) deny(1) operation target` or `name(pid) allow operation target`
    let (blocked, process, action) = match report.split_once(") deny(") {
        Some((process, rest)) => (true, process, rest.split_once(") ")?.1),
        None => {
            let (process, rest) = report.split_once(") allow ")?;
            (false, process, rest)
        }
    };
    let process = process.rsplit_once('(')?.0.to_owned();
    let (operation, target) = action.split_once(' ').unwrap_or((action, ""));
    Some(Denial {
        time,
        process,
        setting,
        operation: operation.to_owned(),
        target: target.to_owned(),
        blocked,
        count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TAG: &str = "buckle:x-1:";

    fn entry(message: &str) -> Option<Denial> {
        let json = serde_json::json!({
            "timestamp": "2026-12-28 07:53:11.941841+0200", "eventMessage": message
        });
        parse(json.to_string().as_bytes(), TAG)
    }

    #[test]
    fn reads_real_messages() {
        for (message, process, setting, operation, target, blocked, count) in [
            (
                "Sandbox: cat(8656) deny(1) file-read-data /tmp/sec ret/f\nbuckle:x-1:documents",
                "cat",
                Setting::Documents,
                "file-read-data",
                "/tmp/sec ret/f",
                true,
                1,
            ),
            (
                "Sandbox: open(8660) deny(1) lsopen\nbuckle:x-1:open-other-apps",
                "open",
                Setting::OpenOtherApps,
                "lsopen",
                "",
                true,
                1,
            ),
            (
                "2 duplicate reports for Sandbox: esc(9354) deny(1) file-ioctl path:/dev/ttys001 \
                 ioctl-command:(_IO \"t\" 114)\nbuckle:x-1:always",
                "esc",
                Setting::Always,
                "file-ioctl",
                "path:/dev/ttys001 ioctl-command:(_IO \"t\" 114)",
                true,
                2,
            ),
            (
                "Sandbox: App Helper (GPU)(12) allow network-outbound remote:*:80\nbuckle:x-1:network",
                "App Helper (GPU)",
                Setting::Network,
                "network-outbound",
                "remote:*:80",
                false,
                1,
            ),
            (
                "Sandbox: cat(1) deny(1) file-read-data /tmp/two\nlines\nbuckle:x-1:path",
                "cat",
                Setting::CustomPath,
                "file-read-data",
                "/tmp/two\nlines",
                true,
                1,
            ),
        ] {
            let expected = Denial {
                time: "2026-12-28 07:53:11".into(),
                process: process.into(),
                setting,
                operation: operation.into(),
                target: target.into(),
                blocked,
                count,
            };
            assert_eq!(entry(message), Some(expected), "{message}");
        }
    }

    #[test]
    fn ignores_everything_else() {
        for message in [
            "",
            "Sandbox: cat(1) deny(1) file-read-data /x",
            "Sandbox: cat(1) deny(1) file-read-data /x\nbuckle:other-2:home",
            "Sandbox: cat(1) deny(1) file-read-data /x\nbuckle:x-1:nonsense",
            "Sandbox: cat\nbuckle:x-1:home",
            "buckle:x-1:home",
        ] {
            assert_eq!(entry(message), None, "{message}");
        }
        assert_eq!(parse(b"Filtering the log data", TAG), None);
        assert_eq!(parse(b"", TAG), None);
    }
}
