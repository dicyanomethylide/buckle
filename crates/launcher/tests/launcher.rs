//! End-to-end tests: the real launcher, the real kernel, dummy files only.

use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::Duration;

const LAUNCHER: &str = env!("CARGO_BIN_EXE_launcher");
const PROBE: &str = env!("CARGO_BIN_EXE_probe");

const ALLOW_ALL: &str = "(version 1)(allow default)";
const DENY_FOLDER: &str = r#"(version 1)
(allow default)
(deny file-read* file-write* (subpath (param "DENIED")))"#;
const DENY_NETWORK: &str = "(version 1)(allow default)(deny network*)";

/// A scratch folder holding `denied/secret`, `open/file` and any profiles.
struct Fixture(PathBuf);

impl Fixture {
    fn new(name: &str) -> Self {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("denied")).unwrap();
        fs::create_dir_all(root.join("open")).unwrap();
        fs::write(root.join("denied/secret"), "dummy").unwrap();
        fs::write(root.join("open/file"), "dummy").unwrap();
        Fixture(root)
    }

    fn path(&self, relative: &str) -> String {
        self.0.join(relative).to_str().unwrap().to_owned()
    }

    fn profile(&self, sbpl: &str) -> String {
        let path = self.path("profile.sb");
        fs::write(&path, sbpl).unwrap();
        path
    }

    fn launcher(&self, sbpl: &str, denied: Option<&str>) -> Command {
        let mut command = Command::new(LAUNCHER);
        command.args(["--profile", &self.profile(sbpl)]);
        if let Some(denied) = denied {
            command.arg("--param").arg(format!("DENIED={denied}"));
        }
        command.arg("--");
        command
    }

    /// Runs the probe with `denied` blocked and returns one result per operation.
    fn probe_denying(&self, denied: &str, ops: &[String]) -> Vec<String> {
        lines(self.launcher(DENY_FOLDER, Some(denied)).arg(PROBE).args(ops))
    }
}

fn output(command: &mut Command) -> Output {
    command.output().unwrap()
}

fn lines(command: &mut Command) -> Vec<String> {
    let output = output(command);
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap().lines().map(str::to_owned).collect()
}

#[test]
fn folder_rule_denies_only_that_folder() {
    let f = Fixture::new("folder_rule");
    let results = f.probe_denying(
        &f.path("denied"),
        &[
            format!("read:{}", f.path("denied/secret")),
            format!("write:{}", f.path("denied/new")),
            format!("read:{}", f.path("denied")),
            format!("read:{}", f.path("open/file")),
            format!("write:{}", f.path("open/new")),
        ],
    );
    assert_eq!(results, ["read errno 1", "write errno 1", "read errno 1", "read ok", "write ok"]);
}

#[test]
fn network_rule_denies_connections() {
    let f = Fixture::new("network_rule");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let op = format!("connect:{}", listener.local_addr().unwrap());
    assert_eq!(lines(f.launcher(ALLOW_ALL, None).args([PROBE, &op])), ["connect ok"]);
    assert_eq!(lines(f.launcher(DENY_NETWORK, None).args([PROBE, &op])), ["connect errno 1"]);
}

#[test]
fn children_inherit_the_sandbox() {
    let f = Fixture::new("children");
    let results = f.probe_denying(
        &f.path("denied"),
        &["child".into(), "child".into(), format!("read:{}", f.path("denied/secret"))],
    );
    assert_eq!(results, ["read errno 1"]);
}

#[test]
fn matches_sandbox_exec() {
    let f = Fixture::new("parity");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let ops = [
        format!("read:{}", f.path("denied/secret")),
        format!("write:{}", f.path("denied/new")),
        format!("write:{}", f.path("open/new")),
        format!("connect:{}", listener.local_addr().unwrap()),
        "run:/usr/bin/true".into(),
        "child".into(),
        format!("read:{}", f.path("denied/secret")),
    ];
    let no_exec = format!("{DENY_FOLDER}\n(deny process-exec* (literal \"/usr/bin/true\"))");
    let no_network = format!("{DENY_FOLDER}\n(deny network*)");
    let mut seen = Vec::new();
    for sbpl in [ALLOW_ALL, DENY_FOLDER, &no_network, &no_exec] {
        let denied = f.path("denied");
        let ours = lines(f.launcher(sbpl, Some(&denied)).arg(PROBE).args(&ops));
        let reference = lines(
            Command::new("/usr/bin/sandbox-exec")
                .args(["-D", &format!("DENIED={denied}"), "-f", &f.profile(sbpl), PROBE])
                .args(&ops),
        );
        assert_eq!(ours, reference, "{sbpl}");
        seen.push(ours);
    }
    seen.dedup();
    assert_eq!(seen.len(), 4, "each profile should have a distinct effect: {seen:?}");
}

#[test]
fn restrictions_are_visible_from_outside() {
    let f = Fixture::new("outside");
    let mut child =
        f.launcher(DENY_FOLDER, Some(&f.path("denied"))).args([PROBE, "sleep:30"]).spawn().unwrap();
    let pid = child.id() as i32;
    for _ in 0..100 {
        if seatbelt::is_sandboxed(pid).unwrap() {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let denied = |path: String| seatbelt::is_denied(pid, "file-read-data", Some(path.as_ref()));
    let results = (denied(f.path("denied/secret")), denied(f.path("open/file")));
    let network = seatbelt::is_denied(pid, "network-outbound", None);
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(results.0.unwrap());
    assert!(!results.1.unwrap());
    assert!(!network.unwrap());
}

#[test]
fn failures_never_start_the_target() {
    let f = Fixture::new("fail_closed");
    let marker = f.path("marker");
    let good = f.path("good.sb");
    fs::write(&good, DENY_FOLDER).unwrap();
    let invalid = f.path("invalid.sb");
    fs::write(&invalid, "(version 1)(allow default)(deny no-such-operation)").unwrap();
    let garbage = f.path("garbage.sb");
    fs::write(&garbage, [0xff, 0xfe, 0x00]).unwrap();
    let empty = f.path("empty.sb");
    fs::write(&empty, "").unwrap();
    let missing = f.path("missing.sb");
    let denied = format!("DENIED={}", f.path("denied"));
    let nowhere = format!("DENIED={}", f.path("nowhere"));

    let cases: [(&str, &[&str], &str); 10] = [
        ("missing profile", &["--profile", &missing, "--"], "cannot read profile"),
        ("invalid SBPL", &["--profile", &invalid, "--"], "cannot apply sandbox"),
        ("binary profile", &["--profile", &garbage, "--"], "cannot read profile"),
        ("empty profile", &["--profile", &empty, "--"], "cannot apply sandbox"),
        ("parameter not given", &["--profile", &good, "--"], "cannot apply sandbox"),
        (
            "parameter path missing",
            &["--profile", &good, "--param", &nowhere, "--"],
            "cannot resolve parameter",
        ),
        ("malformed parameter", &["--profile", &good, "--param", "DENIED", "--"], "bad parameter"),
        (
            "duplicate parameter",
            &["--profile", &good, "--param", &denied, "--param", &denied, "--"],
            "given twice",
        ),
        ("no profile option", &["--"], "usage"),
        ("unknown option", &["--verbose", "--"], "unexpected argument"),
    ];
    for (name, args, reason) in cases {
        let result = output(Command::new(LAUNCHER).args(args).args(["/usr/bin/touch", &marker]));
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(!result.status.success(), "{name}");
        assert!(stderr.contains(reason), "{name}: {stderr}");
        assert!(!Path::new(&marker).exists(), "{name} started the target");
    }

    for target in ["/no/such/target", "touch", "/usr/bin"] {
        let result = output(f.launcher(ALLOW_ALL, None).args([target, &marker]));
        assert!(!result.status.success(), "{target}");
        assert!(String::from_utf8_lossy(&result.stderr).starts_with("launcher: "), "{target}");
    }

    // The same command does start the target once everything is valid.
    let args = ["--profile", &good, "--param", &denied, "--", "/usr/bin/touch", &marker];
    assert!(output(Command::new(LAUNCHER).args(args)).status.success());
    assert!(Path::new(&marker).exists());
}

#[test]
fn refuses_to_start_inside_a_different_sandbox() {
    let f = Fixture::new("nested");
    let marker = f.path("marker");
    // Even an allow-all outer sandbox blocks a different inner one.
    let result = output(
        Command::new("/usr/bin/sandbox-exec")
            .args(["-p", ALLOW_ALL, LAUNCHER, "--profile", &f.profile(DENY_NETWORK), "--"])
            .args(["/usr/bin/touch", &marker]),
    );
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("cannot apply sandbox"));
    assert!(!Path::new(&marker).exists());
}

#[test]
fn target_gets_only_stdio_and_no_dyld_variables() {
    let f = Fixture::new("hygiene");
    let script = r#"exec 7<"$1"; exec 9>"$2"; shift 2; exec "$@""#;
    let run = |program: &[&str]| {
        lines(
            Command::new("/opt/homebrew/bin/bash")
                .args(["-c", script, "sh", &f.path("denied/secret"), &f.path("open/file")])
                .args(program)
                .args(["fds", "env:DYLD_", "env:BUCKLE_"])
                .env("DYLD_BUCKLE_TEST", "1")
                .env("BUCKLE_KEEP", "1")
                .stdin(Stdio::null()),
        )
    };
    let profile = f.profile(ALLOW_ALL);
    let direct = run(&[PROBE]);
    assert!(direct[0].contains("7, 9"), "the leak must exist without the launcher: {direct:?}");
    assert!(direct[1].contains("DYLD_BUCKLE_TEST"), "{direct:?}");
    let launched = run(&[LAUNCHER, "--profile", &profile, "--", PROBE]);
    assert_eq!(launched, ["fds [0, 1, 2]", "env []", r#"env ["BUCKLE_KEEP"]"#]);
}

#[test]
fn path_aliases_do_not_bypass_a_folder_rule() {
    let f = Fixture::new("aliases");
    let secret = f.path("denied/secret");
    std::os::unix::fs::symlink(&secret, f.path("open/symlink")).unwrap();
    std::os::unix::fs::symlink(f.path("denied"), f.path("open/folder-link")).unwrap();
    let results = f.probe_denying(
        &f.path("denied"),
        &[
            format!("read:{}", f.path("open/symlink")),
            format!("read:/System/Volumes/Data{secret}"),
            format!("read:{}", f.path("DENIED/SECRET")),
        ],
    );
    assert_eq!(results, ["read errno 1"; 3]);

    // The parameter itself may also be given through an alias.
    for alias in ["open/folder-link", "DENIED"] {
        let results = f.probe_denying(&f.path(alias), &[format!("read:{secret}")]);
        assert_eq!(results, ["read errno 1"], "{alias}");
    }
}

#[test]
fn awkward_folder_names_are_enforced() {
    let f = Fixture::new("awkward");
    for name in ["with space", "quote\" (paren) \\ ;x", "caf\u{e9}", "$(x) \u{1f512}"] {
        fs::create_dir_all(f.path(name)).unwrap();
        fs::write(f.path(&format!("{name}/secret")), "dummy").unwrap();
        let results = f
            .probe_denying(&f.path(name), &[format!("read:{}", f.path(&format!("{name}/secret")))]);
        assert_eq!(results, ["read errno 1"], "{name}");
    }
    // Composed and decomposed Unicode name the same folder.
    let decomposed = f.path("cafe\u{301}/secret");
    let results = f.probe_denying(&f.path("caf\u{e9}"), &[format!("read:{decomposed}")]);
    assert_eq!(results, ["read errno 1"]);
}

/// Not a goal but a limit of Seatbelt that generated profiles and the UI must account for.
#[test]
fn known_limit_existing_hard_links_bypass_a_folder_rule() {
    let f = Fixture::new("hard_link");
    fs::hard_link(f.path("denied/secret"), f.path("open/link")).unwrap();
    let ops = [format!("read:{}", f.path("open/link"))];
    assert_eq!(f.probe_denying(&f.path("denied"), &ops), ["read ok"]);

    // A sandboxed process can't create such a link itself.
    let mut ln = f.launcher(DENY_FOLDER, Some(&f.path("denied")));
    let result = output(ln.args(["/bin/ln", &f.path("denied/secret"), &f.path("open/new-link")]));
    assert!(!result.status.success());
}

#[test]
fn renaming_a_parent_folder_needs_its_own_rule() {
    let f = Fixture::new("rename");
    let script = r#"mv "$1/parent" "$1/moved" 2>/dev/null; cat "$1/moved/denied/secret""#;
    let hardened =
        format!("{DENY_FOLDER}\n(deny file-write-unlink (path-ancestors (param \"DENIED\")))");
    let leaks = |sbpl: &str| {
        let _ = fs::remove_dir_all(f.path("parent"));
        let _ = fs::remove_dir_all(f.path("moved"));
        fs::create_dir_all(f.path("parent/denied")).unwrap();
        fs::write(f.path("parent/denied/secret"), "dummy").unwrap();
        let mut command = f.launcher(sbpl, Some(&f.path("parent/denied")));
        output(command.args(["/bin/sh", "-c", script, "sh", &f.path("")])).stdout == b"dummy"
    };
    assert!(leaks(DENY_FOLDER), "a plain subpath rule is expected to be bypassable");
    assert!(!leaks(&hardened));
}
