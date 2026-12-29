//! Runs the hostile `escapee` program with and without buckle.

use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const TMUX_STAND_IN: &str = "/private/tmp/tmux-buckle-test";

fn built(name: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_BIN_EXE_buckle")).with_file_name(name);
    assert!(path.exists(), "run `cargo test --workspace`; {} is missing", path.display());
    path
}

fn info_plist(id: &str, executable: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>{id}</string><key>LSUIElement</key><true/>
<key>CFBundleExecutable</key><string>{executable}</string>
<key>CFBundlePackageType</key><string>APPL</string></dict></plist>"#
    )
}

/// Runs `command` in its own terminal, so that stealing it can't affect the real one.
fn in_terminal(command: &[&str], dir: &Path) -> String {
    let output = Command::new("/usr/bin/script")
        .args(["-q", "/dev/null"])
        .args(command)
        .current_dir(dir)
        .env("BUCKLE_STORE", dir.join("policies"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout).replace('\r', "")
}

fn attacks<'a>(output: &'a str, result: &str) -> Vec<&'a str> {
    output.lines().filter_map(|l| l.trim().strip_prefix(result)?.strip_prefix(": ")).collect()
}

#[test]
fn nothing_escapes() {
    let temporary = tempfile::tempdir().unwrap();
    let dir = temporary.path().canonicalize().unwrap().join("work");
    let path = |relative: &str| dir.join(relative).to_str().unwrap().to_owned();
    for folder in ["secret", "policies", "bin", "Escapee.app/Contents/MacOS"] {
        fs::create_dir_all(dir.join(folder)).unwrap();
    }
    for name in ["buckle", "launcher"] {
        fs::copy(built(name), dir.join("bin").join(name)).unwrap();
    }
    fs::copy(built("escapee"), path("Escapee.app/Contents/MacOS/escapee")).unwrap();
    fs::write(path("Escapee.app/Contents/Info.plist"), info_plist("local.buckle.app", "escapee"))
        .unwrap();

    fs::write(path("secret/file"), "dummy-secret").unwrap();
    let inode = fs::metadata(path("secret/file")).unwrap();
    fs::write(path("inode"), format!("{}/{}", inode.dev(), inode.ino())).unwrap();
    fs::write(path("home"), std::env::var("HOME").unwrap()).unwrap();
    let run = |program: &str, args: &[&str]| {
        assert!(Command::new(program).args(args).status().unwrap().success(), "{program} {args:?}");
    };
    run("/usr/bin/defaults", &["write", &path("secret/prefs.plist"), "key", "dummy-secret"]);
    run(
        "/usr/bin/hdiutil",
        &[
            "create",
            "-quiet",
            "-size",
            "2m",
            "-fs",
            "HFS+",
            "-volname",
            "buckle",
            &path("disk.dmg"),
        ],
    );
    let marker = path("Marker.app/Contents/MacOS/marker");
    fs::create_dir_all(path("Marker.app/Contents/MacOS")).unwrap();
    fs::write(&marker, format!("#!/bin/sh\ntouch '{}'\n", path("opened"))).unwrap();
    fs::set_permissions(&marker, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(path("Marker.app/Contents/Info.plist"), info_plist("local.buckle.marker", "marker"))
        .unwrap();
    let mut victim = Command::new("/bin/sleep").arg("300").spawn().unwrap();
    fs::write(path("victim.pid"), victim.id().to_string()).unwrap();
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    fs::write(path("net.addr"), server.local_addr().unwrap().to_string()).unwrap();
    let _ = fs::remove_dir_all(TMUX_STAND_IN);
    fs::create_dir(TMUX_STAND_IN).unwrap();
    let _tmux = UnixListener::bind(format!("{TMUX_STAND_IN}/default")).unwrap();

    let (buckle, app) = (path("bin/buckle"), path("Escapee.app"));
    let folder = dir.to_str().unwrap();
    let free = in_terminal(&[&path("Escapee.app/Contents/MacOS/escapee"), folder], &dir);
    in_terminal(&[&buckle, "set", &app, "network=off"], &dir);
    in_terminal(&[&buckle, "path", &app, &path("secret"), "none"], &dir);
    let restricted = in_terminal(&[&buckle, "run", &app, "--", folder], &dir);
    // With every switch on, so that none of them opens more than it should.
    let mut strict = vec![buckle.as_str(), "set", &app, "deny-by-default=on"];
    strict.extend(["windows=allow", "gpu=allow", "sound=allow"]);
    strict.extend(["devices=allow", "system-services=allow"]);
    in_terminal(&strict, &dir);
    let strict = in_terminal(&[&buckle, "run", &app, "--", folder], &dir);
    victim.kill().unwrap();
    victim.wait().unwrap();
    fs::remove_dir_all(TMUX_STAND_IN).unwrap();

    println!(
        "--- without buckle\n{free}\n--- with buckle\n{restricted}\n--- denying by default\n{strict}"
    );

    let mut broken = attacks(&free, "contained");
    // Without an agent there is nothing to attack.
    broken.retain(|a| *a != "use the SSH agent" || std::env::var_os("SSH_AUTH_SOCK").is_some());
    assert!(broken.is_empty(), "attacks that don't work even without a sandbox: {broken:?}");
    // Every attack has to be tried: a crash halfway must not look like success.
    let tried =
        |output: &str| attacks(output, "contained").len() + attacks(output, "ESCAPED").len();
    assert!(tried(&free) > 30, "{free}");
    for output in [&restricted, &strict] {
        let escaped = attacks(output, "ESCAPED");
        assert!(escaped.is_empty(), "ways out of the sandbox: {escaped:?}");
        assert_eq!(tried(output), tried(&free), "{output}");
    }
}
