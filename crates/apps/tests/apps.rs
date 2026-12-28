use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use apps::{App, OffSwitch, OwnSandbox, Verdict};

/// Compares our signature reader with Apple's on every app installed here.
#[test]
fn app_sandbox_detection_matches_codesign() {
    let apps = apps::installed(Path::new("/nonexistent"));
    assert!(apps.len() > 20, "found only {} apps", apps.len());
    for app in apps.iter().filter(|a| !a.path.starts_with("/System")) {
        let output = Command::new("/usr/bin/codesign")
            .args(["-d", "--entitlements", "-", "--xml"])
            .arg(&app.executable)
            .output()
            .unwrap();
        let entitlements = plist::from_bytes::<plist::Dictionary>(&output.stdout);
        let expected =
            entitlements.ok().and_then(|e| e.get("com.apple.security.app-sandbox")?.as_boolean());
        let ours = app.compatibility.reason.contains("App Sandbox");
        assert_eq!(ours, expected == Some(true), "{}", app.name);
    }
}

#[test]
fn apple_apps_are_unsupported() {
    let app = App::open(Path::new("/System/Applications/Calculator.app")).unwrap();
    assert_eq!(app.bundle_id.as_deref(), Some("com.apple.calculator"));
    assert_eq!(app.compatibility.verdict, Verdict::Unsupported);
}

#[test]
fn tools_and_scripts_open_but_folders_do_not() {
    let tool = App::open(Path::new("/usr/bin/true")).unwrap();
    assert_eq!((tool.bundle_id, tool.compatibility.verdict), (None, Verdict::Supported));
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("script");
    std::fs::write(&script, "#!/bin/sh\n").unwrap();
    assert!(App::open(&script).is_ok());
    std::fs::write(&script, "").unwrap();
    assert!(App::open(&script).is_ok());
    assert!(App::open(dir.path()).is_err());
    assert!(App::open(Path::new("/no/such/app.app")).is_err());
}

/// An app whose main program is a copy of `/usr/bin/true`.
fn bundle(folder: &Path) -> PathBuf {
    let bundle = folder.join("X.app");
    fs::create_dir_all(bundle.join("Contents/MacOS")).unwrap();
    fs::copy("/usr/bin/true", bundle.join("Contents/MacOS/x")).unwrap();
    let info = r#"<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>x</string>
        <key>CFBundleExecutable</key><string>x</string></dict></plist>"#;
    fs::write(bundle.join("Contents/Info.plist"), info).unwrap();
    bundle.canonicalize().unwrap()
}

#[test]
fn own_data_is_recognised_by_name() {
    let dir = tempfile::tempdir().unwrap();
    let app = bundle(dir.path());
    let info = r#"<plist version="1.0"><dict><key>CFBundleIdentifier</key>
        <string>com.acme.notes-desktop</string><key>CFBundleName</key><string>Fancy Notes</string>
        <key>CFBundleExecutable</key><string>x</string></dict></plist>"#;
    fs::write(app.join("Contents/Info.plist"), info).unwrap();
    let own = App::open(&app).unwrap().own_data();
    for name in [
        "com.acme.notes-desktop",
        "COM.acme.Notes-Desktop.ShipIt",
        "group.com.acme.notes-desktop",
        "Acme",
        "fancy-notes",
        "FancyNotes2",
    ] {
        assert!(own.matches(name), "{name}");
    }
    for name in ["com.acme.notes-desktop2", "com.acme.other", "com", "Fancy", "Notes", "X", "2", ""]
    {
        assert!(!own.matches(name), "{name}");
    }

    let folder = dir.path().join("data");
    fs::create_dir_all(folder.join("Acme")).unwrap();
    fs::create_dir_all(folder.join("Other")).unwrap();
    std::os::unix::fs::symlink("Other", folder.join("Fancy Notes")).unwrap();
    assert_eq!(own.existing(&folder), [folder.join("Acme")]);
    let all = own.in_folder(&folder);
    assert!(all.contains(&folder.join("com.acme.notes-desktop")), "{all:?}");
    assert!(!all.contains(&folder.join("Fancy Notes")), "a link could lead anywhere: {all:?}");
}

#[test]
fn helper_apps_next_to_the_program_may_break() {
    let dir = tempfile::tempdir().unwrap();
    let bundle = bundle(dir.path());
    assert_eq!(App::open(&bundle).unwrap().compatibility.verdict, Verdict::Supported);
    fs::create_dir(bundle.join("Contents/MacOS/Helper.app")).unwrap();
    assert_eq!(App::open(&bundle).unwrap().compatibility.verdict, Verdict::MayBreak);
}

#[test]
fn own_sandbox_is_found_by_what_programs_call() {
    let dir = tempfile::tempdir().unwrap();
    let bundle = bundle(dir.path());
    let own = || App::open(&bundle).unwrap().own_sandbox().unwrap();
    // Names mean nothing.
    fs::create_dir_all(bundle.join("Contents/Frameworks/Electron Framework.framework")).unwrap();
    assert_eq!(own(), None);

    // `sandbox-exec` calls the sandbox functions, like the helpers of a browser engine.
    let helper = bundle.join("Contents/Frameworks/any name");
    fs::copy("/usr/bin/sandbox-exec", &helper).unwrap();
    assert_eq!(own(), Some(OwnSandbox { helpers: vec![helper.clone()], off: None }));

    let add = |text: &str| {
        let mut file = fs::OpenOptions::new().append(true).open(&helper).unwrap();
        file.write_all(text.as_bytes()).unwrap();
    };
    add("\0no-sandbox\0");
    assert_eq!(own().unwrap().off, Some(OffSwitch::Argument("--no-sandbox")));
    add("\0QTWEBENGINE_DISABLE_SANDBOX\0");
    let variable = OffSwitch::Variable("QTWEBENGINE_DISABLE_SANDBOX", "1");
    assert_eq!(own().unwrap().off, Some(variable));

    // The main program can't be let out.
    fs::rename(&helper, bundle.join("Contents/MacOS/x")).unwrap();
    assert_eq!(own(), Some(OwnSandbox { helpers: Vec::new(), off: Some(variable) }));
}
