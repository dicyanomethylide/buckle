//! Clicks through the real window, with the real launcher, sandbox and system log. Only the screen is
//! simulated.
//!
//! Everything is copied to a temporary folder. The app list also shows the apps on this Mac, but the
//! tests only touch their own.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::{fs, thread};

use gpui::{KeyUpEvent, Keystroke, Modifiers, TestAppContext, VisualTestContext};
use gui::MainWindow;
use manager::Buckle;
use policy::{Access, OwnSandbox, Policy, Store};

struct Fixture {
    _dir: tempfile::TempDir,
    root: PathBuf,
}

impl Fixture {
    /// `Test App.app`, which tries to read `secret/file` and then stays open.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let contents = root.join("Test App.app/Contents");
        for folder in [contents.join("MacOS"), contents.join("Resources"), root.join("secret")] {
            fs::create_dir_all(folder).unwrap();
        }
        let built = |name: &str| {
            let path = Path::new(env!("CARGO_BIN_EXE_buckle-gui")).with_file_name(name);
            assert!(path.exists(), "run `cargo test --workspace`; {} is missing", path.display());
            path
        };
        fs::copy(built("launcher"), root.join("launcher")).unwrap();
        fs::copy(built("probe"), contents.join("MacOS/probe")).unwrap();
        let info = r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>local.buckle.test</string><key>LSUIElement</key><true/>
<key>CFBundleExecutable</key><string>probe</string></dict></plist>"#;
        fs::write(contents.join("Info.plist"), info).unwrap();
        fs::write(root.join("secret/file"), "dummy").unwrap();
        let ops = format!("read:{}/secret/file\nsleep:60\n", root.display());
        fs::write(contents.join("Resources/ops"), ops).unwrap();
        Fixture { _dir: dir, root }
    }

    fn app(&self) -> PathBuf {
        self.root.join("Test App.app")
    }

    fn store(&self) -> Store {
        Store::new(self.root.join("policies"))
    }

    fn policy(&self) -> Option<Policy> {
        let files = self.store().files().unwrap();
        files.first().map(|file| Store::read(file).unwrap())
    }

    fn report(&self) -> String {
        fs::read_to_string(self.app().join("../report")).unwrap_or_default()
    }

    fn open<'a>(&self, cx: &'a mut TestAppContext) -> Ui<'a> {
        // Real processes and files take real time.
        cx.executor().allow_parking();
        cx.update(gui::init);
        let store = Some(self.root.join("policies"));
        let buckle = Buckle::with_launcher(store, self.root.join("launcher")).unwrap();
        let (_, cx) =
            cx.add_window_view(|window, cx| MainWindow::new(Arc::new(buckle), window, cx));
        cx.simulate_accessibility_activation();
        Ui(cx)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Ends the test app even if a check failed.
        if let Ok(app) = apps::App::open(&self.app()) {
            for running in manager::running(&app).unwrap_or_default() {
                let _ =
                    std::process::Command::new("/bin/kill").arg(running.pid.to_string()).status();
            }
        }
    }
}

struct Ui<'a>(&'a mut VisualTestContext);

impl Ui<'_> {
    /// What VoiceOver would be told about the window.
    fn tree(&mut self) -> String {
        self.0.update(|window, cx| {
            window.refresh();
            let _ = window.draw(cx);
            window.debug_a11y_tree_json().unwrap_or_default()
        })
    }

    fn wait(&mut self, what: &str, done: impl Fn(&mut Self) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(40);
        loop {
            self.0.executor().advance_clock(Duration::from_millis(400));
            self.0.run_until_parked();
            if done(self) {
                return;
            }
            assert!(Instant::now() < deadline, "no {what} in:\n{}", self.tree());
            thread::sleep(Duration::from_millis(50));
        }
    }

    fn wait_for(&mut self, text: &str) {
        self.wait(text, |ui| ui.tree().contains(text));
    }

    fn click(&mut self, control: &'static str) {
        self.wait(control, |ui| ui.0.debug_bounds(control).is_some());
        let bounds = self.0.debug_bounds(control).unwrap();
        self.0.simulate_click(bounds.center(), Modifiers::none());
        self.0.run_until_parked();
    }

    fn add_test_app(&mut self, fixture: &Fixture) {
        self.wait_for("Select an app");
        self.click("add-app");
        let app = fixture.app();
        self.0.simulate_path_prompt_response(|_| Some(vec![app]));
        self.wait_for("Test App is not restricted");
    }
}

#[gpui::test]
fn restrict_launch_deny_allow_relaunch(cx: &mut TestAppContext) {
    let fixture = Fixture::new();
    let mut ui = fixture.open(cx);
    ui.add_test_app(&fixture);

    // Restrict
    ui.click("restrict");
    ui.wait("saved policy", |_| fixture.policy().is_some());
    ui.click("add-path");
    let secret = fixture.root.join("secret");
    let chosen = secret.clone();
    ui.0.simulate_path_prompt_response(|_| Some(vec![chosen]));
    let level =
        |fixture: &Fixture| fixture.policy().unwrap().files.custom.first().map(|c| c.access);
    ui.wait("custom path", |_| level(&fixture) == Some(Access::None));

    // Launch, and see the denial. macOS drops some entries, so one launch may not be enough.
    ui.click("launch");
    ui.wait_for("Running with restrictions");
    ui.wait("report", |_| !fixture.report().is_empty());
    assert_eq!(fixture.report(), "read errno 13\n");
    ui.click("tab-1");
    for attempt in 0.. {
        let mut found = false;
        for _ in 0..30 {
            ui.0.executor().advance_clock(Duration::from_millis(400));
            ui.0.run_until_parked();
            found = ui.0.debug_bounds("allow-path").is_some();
            if found {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        if found {
            break;
        }
        assert!(attempt < 5, "the denial never appeared in:\n{}", ui.tree());
        ui.click("launch");
        ui.wait_for("Running with restrictions");
    }
    let tree = ui.tree();
    assert!(tree.contains("Allow Reading in secret"), "{tree}");
    assert_eq!(level(&fixture), Some(Access::None), "nothing may be applied by itself");

    // Allow, and relaunch
    ui.click("allow-path");
    ui.wait("changed policy", |_| level(&fixture) == Some(Access::ReadOnly));
    ui.wait_for("Relaunch to apply your changes");
    assert_eq!(fixture.report(), "read errno 13\n", "running apps keep their rules");
    ui.click("launch");
    ui.wait("allowed read", |_| fixture.report() == "read ok\n");
    ui.wait_for("Running with restrictions");
    ui.wait_for("Allowed now");
}

#[gpui::test]
fn learning_mode_is_never_shown_as_restricted(cx: &mut TestAppContext) {
    let fixture = Fixture::new();
    let mut ui = fixture.open(cx);
    ui.add_test_app(&fixture);
    ui.click("restrict");
    ui.wait("saved policy", |_| fixture.policy().is_some());
    ui.click("tab-1");
    ui.click("learn");
    ui.0.simulate_prompt_answer("Cancel");
    ui.0.run_until_parked();
    assert!(ui.tree().contains("Rules only apply when launched"));
    ui.click("learn");
    ui.0.simulate_prompt_answer("Run in Learning Mode");
    ui.wait_for("Running in learning mode");
}

#[gpui::test]
fn refused_rules_change_nothing_and_keep_the_text(cx: &mut TestAppContext) {
    let fixture = Fixture::new();
    let mut ui = fixture.open(cx);
    ui.add_test_app(&fixture);
    ui.click("restrict");
    ui.wait("saved policy", |_| fixture.policy().is_some());
    let before = fixture.policy();
    ui.click("tab-2");
    ui.click("Raw rules");
    ui.0.simulate_input("(deny nonsense)");
    ui.click("apply-raw");
    ui.wait_for("was not changed");
    assert_eq!(fixture.policy(), before);
    assert!(ui.tree().contains("(deny nonsense)"));

    ui.click("Raw rules");
    ui.0.simulate_keystrokes("cmd-a backspace");
    ui.0.simulate_input("(deny mach-register)");
    ui.click("apply-raw");
    let raw = |fixture: &Fixture| fixture.policy().unwrap().raw_sbpl;
    ui.wait("saved rules", |_| raw(&fixture).as_deref() == Some("(deny mach-register)"));
}

#[gpui::test]
fn everything_works_from_the_keyboard(cx: &mut TestAppContext) {
    let fixture = Fixture::new();
    // The saved policy puts the app into the list.
    let app = apps::App::open(&fixture.app()).unwrap();
    fixture.store().save(&Policy::new(manager::app_ref(&app))).unwrap();
    let mut ui = fixture.open(cx);
    ui.wait_for("Select an app");
    ui.0.simulate_keystrokes("cmd-f");
    ui.0.simulate_input("local.buckle.test");
    ui.0.simulate_keystrokes("tab down");
    ui.wait_for("Rules only apply when launched");
    // Tab reaches every control; Space presses the one with focus.
    let ssh = |fixture: &Fixture| fixture.policy().unwrap().sensitive.ssh;
    assert!(!ssh(&fixture));
    let mut visited = Vec::new();
    for _ in 0..60 {
        if ssh(&fixture) {
            break;
        }
        ui.0.simulate_keystrokes("tab");
        let focused = focused_label(&ui.tree());
        visited.extend(focused.clone());
        if focused.as_deref() == Some("SSH keys") {
            ui.0.simulate_keystrokes("space");
            // Like macOS, GPUI acts when the key is released.
            ui.0.simulate_event(KeyUpEvent { keystroke: Keystroke::parse("space").unwrap() });
            ui.wait("changed policy", |_| ssh(&fixture));
        }
    }
    assert!(ssh(&fixture), "Tab only reached {visited:?}");
}

/// The label of the control with keyboard focus.
fn focused_label(tree: &str) -> Option<String> {
    let tree: serde_json::Value = serde_json::from_str(tree).ok()?;
    let node = &tree["nodes"][tree["gpui_focus"].as_str()?];
    node["aria"]["label"].as_str().map(str::to_owned)
}

#[gpui::test]
fn apps_with_their_own_sandbox_offer_a_choice(cx: &mut TestAppContext) {
    let fixture = Fixture::new();
    // The launcher sandboxes itself, so it can stand in for a browser engine's helper.
    let helper = fixture.app().join("Contents/helper");
    fs::copy(fixture.root.join("launcher"), helper).unwrap();
    let mut ui = fixture.open(cx);
    ui.add_test_app(&fixture);
    let own = |fixture: &Fixture| fixture.policy().map(|p| p.permissions.own_sandbox);

    ui.wait_for("macOS allows only one sandbox");
    assert!(!ui.tree().contains("Restrict: Turn off"), "there is no known way");
    ui.click("restrict-let-helpers-out");
    ui.wait("saved policy", |_| own(&fixture) == Some(OwnSandbox::Helpers));
    ui.wait_for("Its helpers ignore your rules");
    ui.click("own-sandbox-1");
    ui.wait("changed policy", |_| own(&fixture) == Some(OwnSandbox::Keep));
}
