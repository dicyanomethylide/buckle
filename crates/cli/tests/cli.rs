//! The whole path: CLI, saved policy, launcher and kernel, with throwaway apps and policies.
//!
//! Everything, including the binaries, is copied to a temporary folder. Launched apps have their own
//! privacy identity, so touching a project inside `~/Documents` would make macOS ask the user.

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

/// Built alongside `buckle` by any workspace build or test run.
fn built(name: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_BIN_EXE_buckle")).with_file_name(name);
    assert!(path.exists(), "run `cargo test --workspace`; {} is missing", path.display());
    path
}

struct Fixture {
    _dir: tempfile::TempDir,
    root: PathBuf,
    app: String,
}

impl Fixture {
    /// An app whose main program is the test probe, plus `secret/file`.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let contents = root.join("Test App.app/Contents");
        fs::create_dir_all(contents.join("MacOS")).unwrap();
        fs::copy(built("probe"), contents.join("MacOS/probe")).unwrap();
        fs::write(contents.join("Info.plist"), info_plist("local.buckle.test", "probe")).unwrap();
        fs::create_dir_all(root.join("secret")).unwrap();
        fs::write(root.join("secret/file"), "dummy").unwrap();
        fs::create_dir_all(root.join("bin")).unwrap();
        for name in ["buckle", "launcher", "probe"] {
            fs::copy(built(name), root.join("bin").join(name)).unwrap();
        }
        let app = root.join("Test App.app").to_str().unwrap().to_owned();
        Fixture { _dir: dir, root, app }
    }

    fn bin(&self, name: &str) -> PathBuf {
        self.root.join("bin").join(name)
    }

    fn command(&self, program: impl AsRef<Path>) -> Command {
        let mut command = Command::new(program.as_ref());
        command.current_dir(&self.root).env("BUCKLE_STORE", self.root.join("policies"));
        command
    }

    fn path(&self, relative: &str) -> String {
        self.root.join(relative).to_str().unwrap().to_owned()
    }

    fn buckle(&self, args: &[&str]) -> Output {
        self.command(self.bin("buckle")).args(args).output().unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let output = self.buckle(args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn fails(&self, args: &[&str], reason: &str) {
        let output = self.buckle(args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{args:?} succeeded: {output:?}");
        assert!(stderr.contains(reason), "{args:?}: {stderr}");
    }

    fn policy_file(&self) -> PathBuf {
        let mut files = fs::read_dir(self.root.join("policies")).unwrap();
        files.next().unwrap().unwrap().path()
    }
}

fn info_plist(id: &str, executable: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>{id}</string>
<key>CFBundleExecutable</key><string>{executable}</string>
</dict></plist>"#
    )
}

#[test]
fn saved_policy_is_enforced_until_reset() {
    let f = Fixture::new();
    let secret = f.path("secret");
    let read = format!("read:{secret}/file");
    let run = ["run", &f.app, "--", &read];
    f.fails(&run, "has no policy");

    f.ok(&["set", &f.app]);
    assert_eq!(f.ok(&run), "read ok\n");
    f.ok(&["path", &f.app, &secret, "none"]);
    assert_eq!(f.ok(&run), "read errno 13\n");
    f.ok(&["path", &f.app, &secret, "read-only"]);
    let write = format!("write:{secret}/file");
    assert_eq!(f.ok(&["run", &f.app, "--", &read, &write]), "read ok\nwrite errno 13\n");
    f.ok(&["path", &f.app, &secret, "remove"]);
    assert_eq!(f.ok(&["run", &f.app, "--", &write]), "write ok\n");

    f.ok(&["reset", &f.app]);
    f.fails(&run, "has no policy");
}

#[test]
fn show_prints_the_profile_that_is_enforced() {
    let f = Fixture::new();
    f.ok(&["set", &f.app, "network=off"]);
    f.ok(&["path", &f.app, &f.path("secret"), "none"]);
    let shown = f.ok(&["show", &f.app, "--sbpl"]);

    let mut command = f.command("/usr/bin/sandbox-exec");
    for line in shown.lines().filter(|l| l.starts_with("; PATH_")) {
        command.arg("-D").arg(line.trim_start_matches("; ").replacen(" = ", "=", 1));
    }
    let ops = [format!("read:{}", f.path("secret/file")), "connect:127.0.0.1:9".to_owned()];
    let reference = command.args(["-p", &shown]).arg(f.bin("probe")).args(&ops).output().unwrap();
    let ours = f.ok(&["run", &f.app, "--", &ops[0], &ops[1]]);
    assert_eq!(ours, "read errno 13\nconnect errno 13\n");
    assert_eq!(ours.as_bytes(), reference.stdout, "{reference:?}");
    // The launcher protects itself and the policies in the profile it really uses.
    for file in ["policies", "launcher", "buckle"] {
        assert!(shown.lines().any(|l| l.starts_with("; PATH_") && l.ends_with(file)), "{file}");
    }
}

#[test]
fn restricted_apps_cannot_change_buckle() {
    let f = Fixture::new();
    f.ok(&["set", &f.app]);
    let policy = f.policy_file();
    let before = fs::read(&policy).unwrap();
    for target in [policy.clone(), policy.with_file_name("new.toml"), f.bin("launcher")] {
        let op = format!("write:{}", target.display());
        assert_eq!(f.ok(&["run", &f.app, "--", &op]), "write errno 13\n", "{op}");
    }
    assert_eq!(fs::read(&policy).unwrap(), before);
    // Next to the protected files, writing works, so it is our rule that denied the rest.
    for target in ["new", "bin/new"] {
        let op = format!("write:{}", f.path(target));
        assert_eq!(f.ok(&["run", &f.app, "--", &op]), "write ok\n", "{op}");
    }
}

#[test]
fn damaged_or_foreign_policies_never_start_the_app() {
    let f = Fixture::new();
    let marker = f.path("marker");
    let write = format!("write:{marker}");
    f.ok(&["set", &f.app]);
    let file = f.policy_file();
    let good = fs::read_to_string(&file).unwrap();
    for (bad, reason) in [
        (String::new(), "invalid policy"),
        (good.replace("network = \"full\"\n", ""), "network"),
        (good.replace("local.buckle.test", "com.example.other"), "belongs to"),
        (format!("raw_sbpl = \"(deny\"\n{good}"), "cannot apply sandbox"),
        (format!("raw_sbpl = \"(deny no-such-thing)\"\n{good}"), "cannot apply sandbox"),
    ] {
        fs::write(&file, bad).unwrap();
        f.fails(&["run", &f.app, "--", &write], reason);
        assert!(!f.buckle(&["check"]).status.success(), "{reason}");
        assert!(!Path::new(&marker).exists(), "{reason}");
    }
    fs::write(&file, good).unwrap();
    f.ok(&["check"]);
    assert!(!Path::new(&marker).exists(), "check must not start the app");
    f.ok(&["run", &f.app, "--", &write]);
    assert!(Path::new(&marker).exists());
}

#[test]
fn a_different_app_at_the_same_path_is_refused() {
    let f = Fixture::new();
    f.ok(&["set", &f.app]);
    let file = f.policy_file();
    let info = f.path("Test App.app/Contents/Info.plist");
    fs::write(info, info_plist("com.example.impostor", "probe")).unwrap();
    let launched =
        f.command(f.bin("launcher")).arg("--policy").arg(file).arg("--").arg("fds").output();
    let launched = launched.unwrap();
    assert!(!launched.status.success());
    assert!(String::from_utf8_lossy(&launched.stderr).contains("no longer the app"));
}

#[test]
fn invalid_settings_change_nothing() {
    let f = Fixture::new();
    f.ok(&["set", &f.app, "documents=read-only", "ssh=allow"]);
    let before = fs::read(f.policy_file()).unwrap();
    f.fails(&["set", &f.app, "network=off", "documents=sometimes"], "documents");
    f.fails(&["set", &f.app, "colour=red"], "unknown setting");
    f.fails(&["set", &f.app, "ssh"], "NAME=VALUE");
    f.fails(&["set", &f.app, "ssh=yes"], "allow or block");
    f.fails(&["path", &f.app, "/tmp", "full"], "unknown variant");
    f.fails(&["path", &f.app, "/tmp", "remove"], "no rule");
    assert_eq!(fs::read(f.policy_file()).unwrap(), before);
}

#[test]
fn unsupported_apps_get_no_policy() {
    let f = Fixture::new();
    f.fails(&["set", "/System/Applications/Calculator.app"], "unsupported");
}

#[test]
fn command_line_tools_work_by_path() {
    let f = Fixture::new();
    f.ok(&["set", "/bin/cat"]);
    f.ok(&["path", "/bin/cat", &f.path("secret"), "none"]);
    fs::write(f.path("open"), "readable").unwrap();
    assert_eq!(f.ok(&["run", "/bin/cat", "--", &f.path("open")]), "readable");
    f.fails(&["run", "/bin/cat", "--", &f.path("secret/file")], "Permission denied");
}

/// Routes that would let an app act outside its sandbox.
#[test]
fn known_ways_out_are_blocked() {
    let f = Fixture::new();
    let secret = f.path("secret");
    let marker = f.path("escaped");
    fs::write(
        f.path("job.plist"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
<key>Label</key><string>local.buckle.escape</string><key>RunAtLoad</key><true/>
<key>ProgramArguments</key><array><string>/usr/bin/touch</string><string>{marker}</string></array>
</dict></plist>"#
        ),
    )
    .unwrap();
    f.ok(&["set", "/bin/sh", "control-other-apps=block"]);
    f.ok(&["path", "/bin/sh", &secret, "none"]);
    for script in [
        format!("cat '{secret}/file'"),
        format!("cp -c '{secret}/file' '{marker}'"),
        format!("ln '{secret}/file' '{marker}'"),
        format!("ln -s '{secret}/file' '{secret}-link'; cat '{secret}-link'"),
        format!("mv '{secret}' '{marker}'"),
        format!("mv '{}' '{}-moved'", f.root.display(), f.root.display()),
        format!("osascript -e 'do shell script \"cat {secret}/file\"'"),
        "osascript -e 'tell application id \"com.apple.finder\" to count windows'".into(),
        format!("open -g -a '{}' --args 'write:{marker}'", f.app),
        format!("launchctl bootstrap gui/$(id -u) '{}'", f.path("job.plist")),
        format!("launchctl submit -l local.buckle.escape -- /usr/bin/touch '{marker}'"),
        "crontab -l".into(),
        "touch ~/Library/LaunchAgents/local.buckle.escape.plist".into(),
    ] {
        let output = f.buckle(&["run", "/bin/sh", "--", "-c", &script]);
        assert!(!output.status.success(), "{script}: {output:?}");
        assert!(!String::from_utf8_lossy(&output.stdout).contains("dummy"), "{script}");
        assert!(!Path::new(&marker).exists(), "{script}");
    }
}

/// Repeats `action` until the log shows `expected`. macOS drops some entries, so one try isn't enough.
fn logs_with(f: &Fixture, expected: &[&str], action: impl Fn()) -> String {
    let mut shown = String::new();
    for _ in 0..20 {
        action();
        thread::sleep(Duration::from_millis(500));
        shown = f.ok(&["logs", &f.app, "--last", "5m"]);
        if expected.iter().all(|text| shown.contains(text)) {
            return shown;
        }
    }
    panic!("missing {expected:?} in:\n{shown}");
}

/// The command suggested after `Allow it: buckle`, run without a shell.
fn suggested<'a>(shown: &'a str, start: &str) -> Vec<&'a str> {
    let line = shown.lines().find_map(|l| l.trim().strip_prefix("Allow it: buckle "));
    let line = line.unwrap_or_else(|| panic!("no suggestion in {shown}"));
    assert!(line.starts_with(start), "{line}");
    line.split('\'')
        .flat_map(|part| {
            if part.starts_with('/') { vec![part] } else { part.split_whitespace().collect() }
        })
        .collect()
}

#[test]
fn logs_explain_a_block_and_the_suggestion_fixes_it() {
    let f = Fixture::new();
    let secret = f.path("secret");
    f.ok(&["set", &f.app]);
    f.ok(&["path", &f.app, &secret, "none"]);
    assert!(f.ok(&["logs", &f.app, "--last", "1m"]).contains("Nothing recorded"));
    let read = format!("read:{secret}/file");
    let shown = logs_with(&f, &["Blocked by path"], || {
        assert_eq!(f.ok(&["run", &f.app, "--", &read]), "read errno 13\n");
    });
    assert!(shown.contains(&format!("{secret}/file")), "{shown}");
    let command = suggested(&shown, "path ");
    assert_eq!(command[2..], [secret.as_str(), "read-only"]);
    f.ok(&command);
    assert_eq!(f.ok(&["run", &f.app, "--", &read]), "read ok\n");
}

#[test]
fn a_planted_link_does_not_widen_the_next_launch() {
    let f = Fixture::new();
    fs::create_dir_all(f.path("secret/allowed")).unwrap();
    f.ok(&["set", "/bin/sh"]);
    f.ok(&["path", "/bin/sh", &f.path("secret"), "none"]);
    f.ok(&["path", "/bin/sh", &f.path("secret/allowed"), "read-write"]);
    fs::create_dir_all(f.path("secret/deep")).unwrap();
    let plant = format!("cd '{}' && rmdir allowed && ln -s deep allowed", f.path("secret"));
    f.buckle(&["run", "/bin/sh", "--", "-c", &plant]);
    // Planted without buckle, in case the attempt itself was stopped.
    let _ = fs::remove_dir(f.path("secret/allowed"));
    let _ = std::os::unix::fs::symlink("deep", f.path("secret/allowed"));
    f.fails(&["run", "/bin/sh", "--", "-c", "echo started"], "is now a link");
}

#[test]
fn one_run_is_logged_completely() {
    let f = Fixture::new();
    let secret = f.path("secret");
    f.ok(&["set", &f.app]);
    f.ok(&["path", &f.app, &secret, "none"]);
    // More than the eight entries that macOS withholds by default.
    let files: Vec<String> = (10..22).map(|i| format!("{secret}/f{i}")).collect();
    let reads: Vec<String> = files.iter().map(|file| format!("read:{file}")).collect();
    for file in &files {
        fs::write(file, "dummy").unwrap();
    }
    let mut args = vec!["run", &f.app, "--"];
    args.extend(reads.iter().map(String::as_str));
    f.ok(&args);
    let mut shown = String::new();
    for _ in 0..20 {
        thread::sleep(Duration::from_millis(500));
        shown = f.ok(&["logs", &f.app, "--last", "5m"]);
        // Each file is looked up and read. The summary lists 8 of the 24 entries.
        if shown.contains("and 16 more") {
            return;
        }
    }
    panic!("incomplete:\n{shown}");
}

#[test]
fn learning_mode_allows_and_records() {
    let f = Fixture::new();
    let secret = f.path("secret");
    f.ok(&["set", &f.app, "network=off"]);
    f.ok(&["path", &f.app, &secret, "none"]);
    let ops = [format!("read:{secret}/file"), format!("write:{}/new", f.path("policies"))];
    logs_with(&f, &["Would be blocked by path", "buckle always blocks this"], || {
        // buckle's own files stay protected even while learning.
        let ran = f.ok(&["run", &f.app, "--learn", "--", &ops[0], &ops[1]]);
        assert_eq!(ran, "read ok\nwrite errno 13\n");
    });
}

#[test]
fn follow_shows_blocks_as_they_happen() {
    let f = Fixture::new();
    f.ok(&["set", &f.app]);
    f.ok(&["path", &f.app, &f.path("secret"), "none"]);
    let mut follow = f.command(f.bin("buckle"));
    let mut follow =
        follow.args(["logs", "--follow", &f.app]).stdout(Stdio::piped()).spawn().unwrap();
    let mut lines = BufReader::new(follow.stdout.take().unwrap()).lines();
    // The stream takes a moment to start, so keep trying until the first line arrives.
    let (send, receive) = mpsc::channel();
    let reader = thread::spawn(move || {
        // Reads until the end: closing the pipe early would stop buckle.
        for line in lines.by_ref().map_while(Result::ok) {
            let _ = send.send(line);
        }
    });
    let read = format!("read:{}", f.path("secret/file"));
    let line = (0..30).find_map(|_| {
        f.ok(&["run", &f.app, "--", &read]);
        receive.recv_timeout(Duration::from_millis(500)).ok()
    });
    let helpers = || {
        let policy = fs::read_dir(f.path("policies")).unwrap().next().unwrap().unwrap().path();
        let key = policy.file_stem().unwrap().to_str().unwrap().to_owned();
        let found = Command::new("/usr/bin/pgrep").args(["-f", &key]).output().unwrap();
        String::from_utf8(found.stdout).unwrap()
    };
    assert_ne!(helpers(), "");
    // Even a killed buckle must not leave `log stream` running.
    follow.kill().unwrap();
    follow.wait().unwrap();
    let stopped = (0..20).any(|_| {
        thread::sleep(Duration::from_millis(100));
        helpers().is_empty()
    });
    assert!(stopped, "still running: {}", helpers());
    let line = line.expect("no entry within 15 seconds");
    reader.join().unwrap();
    assert!(line.contains("blocked [path]  probe: ") && line.ends_with("secret/file"), "{line}");
}

#[test]
fn apps_can_open_their_own_terminals() {
    let f = Fixture::new();
    // `script` runs a command in a new terminal, as terminal apps do.
    let run = ["run", "/usr/bin/script", "--", "-q", "/dev/null", "/bin/echo", "own terminal"];
    f.ok(&["set", "/usr/bin/script"]);
    assert!(f.ok(&run).contains("own terminal"));
}

#[test]
fn leaving_the_sandbox_needs_permission() {
    let f = Fixture::new();
    // `ps` is setuid. The program it is started from stays restricted either way.
    let script = format!("/bin/ps -p 1 >/dev/null && echo left; cat '{}'", f.path("secret/file"));
    let run = ["run", "/bin/sh", "--", "-c", &script];
    f.ok(&["set", "/bin/sh"]);
    f.ok(&["path", "/bin/sh", &f.path("secret"), "none"]);
    assert_eq!(String::from_utf8(f.buckle(&run).stdout).unwrap(), "");
    f.ok(&["set", "/bin/sh", "leave-sandbox=allow"]);
    assert_eq!(String::from_utf8(f.buckle(&run).stdout).unwrap(), "left\n");
}

#[test]
fn apps_with_their_own_sandbox_need_a_choice() {
    let f = Fixture::new();
    let contents = f.root.join("Test App.app/Contents");
    // The launcher sandboxes itself, so it can stand in for a browser engine's helper.
    fs::copy(built("launcher"), contents.join("helper")).unwrap();
    fs::write(f.root.join("own.sb"), "(version 1)(allow default)(deny network*)").unwrap();
    // Never run. Only shows that the engine knows the switch.
    let mut engine = fs::read(built("launcher")).unwrap();
    engine.extend(b"\0no-sandbox\0");
    fs::write(contents.join("engine.dylib"), engine).unwrap();
    let script = format!(
        "#!/bin/sh\necho \"args: $*\"\ncat '{0}/secret/file' 2>/dev/null\n\
         '{0}/Test App.app/Contents/helper' --profile '{0}/own.sb' -- /bin/cat '{0}/secret/file' \
         2>/dev/null || echo helper failed\n",
        f.root.display()
    );
    fs::write(contents.join("MacOS/probe"), script).unwrap();
    let run = ["run", &f.app, "--", "mine"];

    f.fails(&["set", &f.app], "own-sandbox");
    f.ok(&["set", &f.app, "own-sandbox=keep"]);
    f.ok(&["path", &f.app, &f.path("secret"), "none"]);
    assert_eq!(f.ok(&run), "args: mine\nhelper failed\n");
    f.ok(&["set", &f.app, "own-sandbox=off"]);
    assert_eq!(f.ok(&run), "args: --no-sandbox mine\nhelper failed\n");
    // The helper runs, without the rules. The app itself still can't read the file.
    f.ok(&["set", &f.app, "own-sandbox=helpers"]);
    assert_eq!(f.ok(&run), "args: mine\ndummy");

    // Fails closed if an update of the app removes what the choice relies on.
    fs::remove_file(contents.join("helper")).unwrap();
    fs::remove_file(contents.join("engine.dylib")).unwrap();
    f.fails(&run, "no helpers");
    f.fails(&["set", &f.app, "own-sandbox=off"], "doesn't know how to turn off");
}

#[test]
fn trying_a_command_saves_nothing() {
    let f = Fixture::new();
    let (secret, file) = (f.path("secret"), f.path("secret/file"));
    assert_eq!(f.ok(&["try", "cat", &file]), "dummy");
    f.fails(&["try", "--block", &secret, "cat", &file], "Permission denied");
    // Options after the command belong to the command.
    assert_eq!(f.ok(&["try", "--block", &secret, "echo", "--block"]), "--block\n");
    // The rules hold for whatever the command starts, and the innermost path decides.
    let script = format!("cat '{file}'; cat '{}'", f.path("secret/open"));
    fs::write(f.path("secret/open"), "open").unwrap();
    let inner = f.path("secret/open");
    let run = ["try", "--block", &secret, "--allow", &inner, "--", "sh", "-c", &script];
    assert_eq!(f.ok(&run), "open");
    let write = format!("echo x > '{file}'");
    f.fails(&["try", "--read-only", &secret, "sh", "-c", &write], "Permission denied");
    // The stricter rule stays, whatever the order.
    let both = ["try", "--block", &secret, "--allow", &secret, "cat", &file];
    f.fails(&both, "Permission denied");

    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port().to_string();
    let connects = |level| {
        let run = ["try", "--network", level, "nc", "-z", "-w1", "127.0.0.1", &port];
        f.buckle(&run).status.success()
    };
    assert!(connects("full") && connects("this-mac") && !connects("off"));
    f.fails(&["try", "--network", "some", "true"], "network");
    f.fails(&["try", "--set", "nonsense=1", "true"], "unknown setting");
    f.fails(&["try", "--block", &f.path("missing"), "true"], "there is no");
    f.fails(&["try", "no-such-command"], "no command or app named");
    assert_eq!(f.buckle(&["try", "sh", "-c", "exit 7"]).status.code(), Some(7));
    assert!(!f.root.join("policies").exists());

    // Saved policies stay protected.
    f.ok(&["set", &f.app]);
    let policy = f.policy_file();
    let policy = policy.to_str().unwrap();
    f.fails(&["try", "sh", "-c", &format!("echo x >> '{policy}'")], "Permission denied");
}

#[test]
fn try_can_deny_by_default() {
    let f = Fixture::new();
    // Not in the temporary folder, which stays open.
    let elsewhere = "/Users/Shared";
    f.ok(&["try", "ls", elsewhere]);
    let strict = ["try", "--deny-by-default"];
    f.fails(&[&strict[..], &["ls", elsewhere]].concat(), "Permission denied");
    f.ok(&[&strict[..], &["--read-only", elsewhere, "ls", elsewhere]].concat());
    f.ok(&[&strict[..], &["sh", "-c", "date | cat > /dev/null"]].concat());
    f.fails(&["set", "/bin/sh", "deny-by-default=allow"], "expected on or off");
}

#[test]
fn try_can_make_everything_read_only() {
    let f = Fixture::new();
    let (inside, outside) = (f.path("secret/new"), f.path("new"));
    let write = |file: &str| format!("echo x > '{file}'");
    let all = ["try", "--read-only-all"];
    f.fails(&[&all[..], &["sh", "-c", &write(&outside)]].concat(), "Permission denied");
    f.ok(&[&all[..], &["cat", &f.path("secret/file")]].concat());
    f.ok(&[&all[..], &["sh", "-c", "echo x > /dev/null"]].concat());
    let secret = f.path("secret");
    f.ok(&[&all[..], &["--allow", &secret, "sh", "-c", &write(&inside)]].concat());
    assert!(Path::new(&inside).exists() && !Path::new(&outside).exists());
}
