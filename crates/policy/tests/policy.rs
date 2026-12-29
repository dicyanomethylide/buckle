use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use policy::{
    Access, AppRef, Context, CustomPath, LEARNING_MARKER, Mode, Network, Policy, Profile, Setting,
    Store,
};

fn app() -> AppRef {
    AppRef { bundle_id: Some("com.example.App".into()), path: "/Applications/Example.app".into() }
}

fn context(home: &Path) -> Context {
    Context {
        home: home.into(),
        protected: vec![home.join("Library/Application Support/buckle/policies")],
        bundled_services: vec!["com.example.helper".into()],
        sandboxing_helpers: vec!["/Applications/Example.app/Contents/helper".into()],
        own_data: ["Own", "Expected"]
            .map(|name| home.join("Library/Application Support").join(name))
            .into_iter()
            .chain(["Library/Logs/Own", "Library/Own"].map(|name| home.join(name)))
            .collect(),
    }
}

/// A policy without any restriction, to test settings one at a time.
fn open_policy() -> Policy {
    let mut policy = Policy::new(app());
    policy.sensitive.other_app_data = true;
    policy.permissions.open_other_apps = true;
    policy.permissions.change_itself = true;
    policy.permissions.background_helpers = true;
    policy.permissions.run_at_login = true;
    policy.permissions.control_other_apps = true;
    policy.permissions.change_installed_apps = true;
    policy.sensitive.ssh = true;
    policy.sensitive.gnupg = true;
    policy.sensitive.keychains = true;
    policy.sensitive.browser_profiles = true;
    policy
}

/// The profile with parameters filled in and log tags shortened to `<setting>`, which is easier to
/// read and compare.
fn text(profile: &Profile) -> String {
    let mut text = profile.sbpl.clone();
    for setting in Setting::ALL {
        let tag = format!("(with message \"{}{}\")", app().log_tag(), setting.name());
        text = text.replace(&tag, &format!("<{}>", setting.name()));
    }
    // Every blocking rule needs the error number, or macOS withholds some of its log entries.
    for line in text.lines().filter(|line| line.starts_with("(deny") && line.contains(" <")) {
        assert!(line.contains(" (with errno EACCES) <"), "{line}");
    }
    text = text.replace(" (with errno EACCES)", "");
    for (key, path) in &profile.params {
        text = text.replace(&format!("(param \"{key}\")"), &path.display().to_string());
    }
    text
}

const ALWAYS: &str = r##"
; Ways out of the sandbox
(deny process-exec* <leave-sandbox> (file-mode #o4000))
(deny file-ioctl <leave-sandbox> (ioctl-command TIOCSTI))
(deny file-read-data file-write-data <leave-sandbox> (regex #"^/dev/ttys"))
(allow file-read-data file-write-data (require-all (regex #"^/dev/ttys") (extension "com.apple.sandbox.pty")))
(deny file-mount <leave-sandbox>)
"##;

const OWN_FILES: &str = r#"
; buckle's own files
(deny file-write* file-write-acl file-write-create file-write-data file-write-finderinfo file-write-flags file-write-mode file-write-owner file-write-setugid file-write-times file-write-unlink file-write-xattr <always> (subpath STORE))
(deny file-write-unlink <always> (path-ancestors STORE))
(deny file-mount <always> (subpath STORE) (path-ancestors STORE))
"#;

fn own_files() -> String {
    OWN_FILES.replace("STORE", "/Users/nobody-here/Library/Application Support/buckle/policies")
}

#[test]
fn unrestricted_profile_keeps_only_the_fixed_rules() {
    let context = context(Path::new("/Users/nobody-here"));
    let profile = open_policy().profile(&context, Mode::Enforce).unwrap();
    let start = "(version 1)\n(allow default)\n\n; Other apps and services\n";
    assert_eq!(text(&profile), format!("{start}{ALWAYS}{}", own_files()));
    // Paths never appear in the rules themselves.
    assert!(!profile.sbpl.contains("nobody-here"));
}

/// A policy using every kind of rule.
fn restrictive_policy() -> Policy {
    let mut policy = open_policy();
    policy.permissions.network = Network::ThisMac;
    policy.permissions.open_other_apps = false;
    policy.permissions.control_other_apps = false;
    policy.permissions.background_helpers = false;
    policy.sensitive.ssh = false;
    policy.files.home = Access::None;
    policy.files.documents = Access::ReadOnly;
    policy.files.desktop = Access::None;
    policy.files.custom.push(CustomPath {
        path: "/Users/nobody-here/Desktop/a \"b\" (c)".into(),
        access: Access::ReadWrite,
    });
    policy.raw_sbpl = Some("(deny mach-register)\n".into());
    policy
}

#[test]
fn restrictive_profile_is_exact() {
    let context = context(Path::new("/Users/nobody-here"));
    let profile = restrictive_policy().profile(&context, Mode::Enforce).unwrap();
    let rules = r##"(version 1)
(allow default)

; Files
(deny file-read* <home> (subpath ~))
(deny file-write* <home> (subpath ~))
(deny file-write-unlink <home> (path-ancestors ~))
(deny file-read* <ssh> (subpath ~/.ssh))
(deny file-write* <ssh> (subpath ~/.ssh))
(deny file-write-unlink <ssh> (path-ancestors ~/.ssh))
(deny file-read* <desktop> (subpath ~/Desktop))
(deny file-write* <desktop> (subpath ~/Desktop))
(deny file-write-unlink <desktop> (path-ancestors ~/Desktop))
(allow file-read* (subpath ~/Desktop/a "b" (c)))
(allow file-write* (subpath ~/Desktop/a "b" (c)))
(allow file-read-metadata (path-ancestors ~/Desktop/a "b" (c)))
(allow file-read* (subpath ~/Documents))
(deny file-write* <documents> (subpath ~/Documents))
(deny file-write-unlink <documents> (path-ancestors ~/Documents))
(allow file-read-metadata (path-ancestors ~/Documents))
(allow file-read* (subpath ~/Downloads))
(allow file-write* (subpath ~/Downloads))
(allow file-read-metadata (path-ancestors ~/Downloads))
(allow file-read* (subpath ~/Library))
(allow file-write* (subpath ~/Library))
(allow file-read-metadata (path-ancestors ~/Library))
(allow file-read* (subpath ~/Movies))
(allow file-write* (subpath ~/Movies))
(allow file-read-metadata (path-ancestors ~/Movies))
(allow file-read* (subpath ~/Music))
(allow file-write* (subpath ~/Music))
(allow file-read-metadata (path-ancestors ~/Music))
(allow file-read* (subpath ~/Pictures))
(allow file-write* (subpath ~/Pictures))
(allow file-read-metadata (path-ancestors ~/Pictures))
(deny file-write-unlink <always> KEPT)
(deny file-write-create <always> (require-all (vnode-type SYMLINK) (require-any KEPT)))

; Network
(deny network* <network>)
(allow network* (subpath "/private/var/folders"))
(allow network-outbound (literal "/private/var/run/syslog"))
(allow network-outbound (remote ip "localhost:*"))
(allow network-bind network-inbound (local ip "localhost:*"))
(deny mach-lookup <network> (xpc-service-name "com.apple.WebKit.Networking"))
(deny mach-lookup <network> (global-name "com.apple.nsurlsessiond"))

; Other apps and services
(deny network-outbound <ssh> (regex #"^/private/(tmp|var/run)/com\.apple\.launchd\.[^/]+/Listeners$"))
(deny lsopen <open-other-apps>)
(deny network-outbound <open-other-apps> (regex #"^/private/tmp/tmux-" #"/docker\.sock$" #"/\.screen/"))
(deny appleevent-send <control-other-apps>)
(deny signal <control-other-apps>)
(allow signal (target same-sandbox))
(deny mach-lookup <background-helpers> (xpc-service-name "com.example.helper"))
"##;
    let kept = [
        "~/Documents",
        "~/Downloads",
        "~/Library",
        "~/Library/CloudStorage",
        "~/Library/Mobile Documents",
        "~/Movies",
        "~/Music",
        "~/Pictures",
        "/Volumes",
    ];
    let kept = kept.map(|path| format!("(literal {path}) (path-ancestors {path})")).join(" ");
    let kept = format!(r#"(path-ancestors ~/Desktop/a "b" (c)) {kept}"#);
    let rules = rules.replace("KEPT", &kept);
    let raw = "\n; Raw rules from the policy\n(deny mach-register)\n";
    let expected =
        format!("{}{ALWAYS}{raw}{}", rules.replace('~', "/Users/nobody-here"), own_files());
    assert_eq!(text(&profile), expected);
}

#[test]
fn learning_mode_reports_instead_of_blocking() {
    let context = context(Path::new("/Users/nobody-here"));
    let mut policy = restrictive_policy();
    policy.sensitive.other_app_data = false;
    policy.sensitive.clipboard = false;
    policy.sensitive.identify_mac = false;
    policy.raw_sbpl = None;
    for deny_by_default in [false, true] {
        policy.set_deny_by_default(deny_by_default);
        assert_learning_only_reports(&policy, &context);
    }
}

fn assert_learning_only_reports(policy: &Policy, context: &Context) {
    let enforce = policy.profile(context, Mode::Enforce).unwrap();
    let learn = policy.profile(context, Mode::Learn).unwrap();
    assert_eq!(enforce.params, learn.params);
    let (operation, path) = LEARNING_MARKER;
    let marker = format!("(deny {operation} (literal \"{path}\"))\n");
    assert!(learn.sbpl.contains(&marker) && !enforce.sbpl.contains(&marker));
    let (enforce, learn) = (text(&enforce), text(&learn).replace(&marker, ""));
    assert_eq!(enforce.lines().count(), learn.lines().count());
    for (enforce, learn) in enforce.lines().zip(learn.lines()) {
        if enforce.contains("(with no-report)") {
            assert_eq!(enforce.replacen("(deny", "(allow", 1), learn);
        } else if enforce.starts_with("(deny")
            && !enforce.contains("<always>")
            && !enforce.contains("<leave-sandbox>")
        {
            let reported = learn.replacen("(allow", "(deny", 1).replacen(" (with report)", "", 1);
            assert_ne!(learn, reported);
            assert_eq!(enforce, reported);
        } else {
            assert_eq!(enforce, learn);
        }
    }
}

/// A fake home folder, with rules enforced by Apple's own `sandbox-exec`.
struct Home {
    _dir: tempfile::TempDir,
    path: PathBuf,
}

impl Home {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("home");
        for file in [
            "file",
            "Documents/file",
            "Documents/Work/file",
            "Downloads/file",
            "Library/file",
            "Library/Keychains/file",
            "Library/LaunchAgents/file",
            "Library/Preferences/file.plist",
            "Library/Preferences/ByHost/file.plist",
            "Library/Preferences/com.apple.file.plist",
            "Library/Preferences/com.example.App.plist",
            "Library/Preferences/com.example.Apple.plist",
            "Library/Preferences/Some App/file",
            "Library/Application Support/buckle/policies/file",
            ".ssh/id",
            ".ssh/config",
            ".zshrc",
        ] {
            let file = path.join(file);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, "dummy").unwrap();
        }
        Home { _dir: dir, path }
    }

    fn sandboxed(&self, policy: &Policy, script: &str) -> bool {
        let profile = policy.profile(&context(&self.path), Mode::Enforce).unwrap();
        let mut command = Command::new("/usr/bin/sandbox-exec");
        for (key, path) in &profile.params {
            command.arg("-D").arg(format!("{key}={}", path.display()));
        }
        let command = command.args(["-p", &profile.sbpl, "/bin/sh", "-c", script]);
        let output = command.current_dir(&self.path).output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("sandbox-exec"), "{stderr}\n{}", profile.sbpl);
        output.status.success()
    }

    /// Access to an existing file, as `r` and `w`, or `-` where denied.
    fn access(&self, policy: &Policy, file: &str) -> String {
        let read = self.sandboxed(policy, &format!("cat '{file}'"));
        let write = self.sandboxed(policy, &format!("printf x >> '{file}'"));
        format!("{}{}", if read { 'r' } else { '-' }, if write { 'w' } else { '-' })
    }
}

#[test]
fn defaults_block_sensitive_locations_only() {
    let home = Home::new();
    let policy = Policy::new(app());
    for (file, expected) in [
        ("file", "rw"),
        ("Documents/file", "rw"),
        ("Library/file", "rw"),
        (".ssh/id", "--"),
        ("Library/Keychains/file", "--"),
        ("Library/LaunchAgents/file", "r-"),
        ("Library/Preferences/file.plist", "--"),
        ("Library/Preferences/ByHost/file.plist", "--"),
        ("Library/Preferences/com.apple.file.plist", "r-"),
        ("Library/Preferences/com.example.App.plist", "r-"),
        ("Library/Preferences/com.example.Apple.plist", "--"),
        ("Library/Preferences/Some App/file", "rw"),
        (".zshrc", "r-"),
        ("Library/Application Support/buckle/policies/file", "--"),
    ] {
        assert_eq!(home.access(&policy, file), expected, "{file}");
    }
    // A blocked folder that doesn't exist yet can't be created either.
    assert!(!home.sandboxed(&policy, "mkdir .gnupg"));
}

/// Every setting has to mean the same whichever way round the policy works.
#[test]
fn deny_by_default_is_never_looser() {
    let home = Home::new();
    fs::create_dir_all(home.path.join("Library/Application Support/Own")).unwrap();
    fs::write(home.path.join("Library/Application Support/Own/file"), "dummy").unwrap();
    fs::create_dir_all(home.path.join("Library/Caches/Other")).unwrap();
    fs::create_dir_all(home.path.join("Library/Logs")).unwrap();
    fs::write(home.path.join("Library/Caches/Other/file"), "dummy").unwrap();
    // The test's home is in the temporary folder, which is open. Close it again, as `/Users` is.
    let temporary = home.path.parent().unwrap().to_owned();
    let mut policy = Policy::new(app());
    policy.set_deny_by_default(true);
    assert!(policy.experimental.windows, "an app can't start without");
    for (file, expected) in [
        ("file", "rw"),
        ("Documents/file", "rw"),
        ("Library/file", "--"),
        ("Library/Application Support/Own/file", "rw"),
        ("Library/Caches/Other/file", "--"),
        ("Library/Keychains/file", "--"),
        ("Library/LaunchAgents/file", "r-"),
        ("Library/Preferences/file.plist", "--"),
        ("Library/Preferences/com.example.App.plist", "r-"),
        ("Library/Preferences/Some App/file", "--"),
        (".ssh/id", "--"),
        (".zshrc", "r-"),
    ] {
        assert_eq!(home.access(&policy, file), expected, "{file}");
    }
    assert!(home.sandboxed(&policy, "mkdir -p Library/Own/inside Library/Logs/Own/inside"));
    assert!(!home.sandboxed(&policy, "mkdir -p Library/Logs/Other"));
    // The log has to name what would really help.
    policy.files.home = Access::None;
    let context = context(&home.path);
    let sbpl = text(&policy.profile(&context, Mode::Enforce).unwrap());
    let blocks = |setting: &str| sbpl.matches(&format!("(deny file-read* <{setting}>")).count();
    assert_eq!((blocks("home"), blocks("deny-by-default"), blocks("run-at-login")), (1, 1, 0));
    assert!(
        home.sandboxed(&policy, "touch Library/Own/new"),
        "not part of the home folder setting"
    );
    policy.files.home = Access::ReadWrite;

    policy.sensitive.other_app_data = true;
    policy.sensitive.keychains = true;
    for file in ["Library/Caches/Other/file", "Library/Keychains/file"] {
        assert_eq!(home.access(&policy, file), "rw", "{file}");
    }

    // Closed folders give nothing away, not even whether a file exists.
    policy.files.home = Access::None;
    policy.files.documents = Access::ReadOnly;
    assert!(!home.sandboxed(&policy, "stat file"));
    assert_eq!(home.access(&policy, "Documents/file"), "r-");
    policy.set_path(&home.path.join("Library"), Some(Access::None));
    assert!(!home.sandboxed(&policy, "touch Library/Own/new Library/Logs/Own/new"));
    for file in ["Library/Application Support/Own/file", "Library/Preferences/com.apple.file.plist"]
    {
        assert_eq!(home.access(&policy, file), "--", "{file}");
    }
    policy.set_path(&temporary, Some(Access::None));
    assert!(!home.sandboxed(&policy, &format!("ls '{}'", temporary.display())));
}

#[test]
fn blocked_system_folders_stay_blocked() {
    let home = Home::new();
    for deny_by_default in [false, true] {
        let mut policy = Policy::new(app());
        policy.set_deny_by_default(deny_by_default);
        assert!(home.sandboxed(&policy, "ls /Library/Fonts /Applications"));
        policy.set_path(Path::new("/Library"), Some(Access::None));
        policy.set_path(Path::new("/Applications"), Some(Access::None));
        assert!(!home.sandboxed(&policy, "ls /Library/Fonts"), "{deny_by_default}");
        assert!(!home.sandboxed(&policy, "ls /Applications"), "{deny_by_default}");
    }
}

#[test]
fn deny_by_default_opens_services_one_switch_at_a_time() {
    let home = Home::new();
    let mut policy = Policy::new(AppRef { bundle_id: None, path: "/bin/sh".into() });
    policy.set_deny_by_default(true);
    assert!(!policy.experimental.windows, "command-line tools don't need it");
    let context = context(&home.path);
    let mut changed = Vec::new();
    for setting in
        [Setting::Windows, Setting::Gpu, Setting::Sound, Setting::Devices, Setting::SystemServices]
    {
        let before = policy.profile(&context, Mode::Enforce).unwrap().sbpl;
        *policy.switch_mut(setting).unwrap() = true;
        assert!(home.sandboxed(&policy, "true"), "{setting:?}");
        changed.push(policy.profile(&context, Mode::Enforce).unwrap().sbpl != before);
    }
    assert_eq!(changed, [true; 5]);
    // Even with every service open, other settings still block theirs.
    assert!(home.sandboxed(&policy, "/usr/bin/pbpaste > /dev/null"));
    policy.sensitive.clipboard = false;
    assert!(!home.sandboxed(&policy, "/usr/bin/pbpaste > /dev/null"));
    assert!(!home.sandboxed(&policy, "/bin/ls /Users/Shared"));
    // Files from before this mode existed don't have it.
    let text = policy.to_toml().unwrap();
    let start = text.find("[experimental]").unwrap();
    assert!(!Policy::from_toml(&text[..start]).unwrap().experimental.deny_by_default);
    assert!(Policy::from_toml(&text.replace("deny_by_default = true\n", "")).is_err());
}

#[test]
fn inner_folders_override_outer_ones_both_ways() {
    let home = Home::new();
    let custom = |policy: &mut Policy, path: &str, access| {
        policy.files.custom.push(CustomPath { path: home.path.join(path), access });
    };

    let mut policy = Policy::new(app());
    policy.files.home = Access::None;
    policy.files.documents = Access::ReadOnly;
    policy.files.downloads = Access::None;
    custom(&mut policy, "Documents/Work", Access::ReadWrite);
    custom(&mut policy, ".ssh/config", Access::ReadOnly);
    for (file, expected) in [
        ("file", "--"),
        ("Documents/file", "r-"),
        ("Documents/Work/file", "rw"),
        ("Downloads/file", "--"),
        ("Library/file", "rw"),
        ("Library/Keychains/file", "--"),
        (".ssh/id", "--"),
        (".ssh/config", "r-"),
        // The login rule must not reopen what the home setting blocks.
        (".zshrc", "--"),
    ] {
        assert_eq!(home.access(&policy, file), expected, "{file}");
    }
    let nested = home.path.join("Documents/Work/file");
    assert!(home.sandboxed(&policy, &format!("/bin/realpath '{}'", nested.display())));

    let mut policy = open_policy();
    custom(&mut policy, "Documents/Work", Access::None);
    assert_eq!(home.access(&policy, "Documents/file"), "rw");
    assert_eq!(home.access(&policy, "Documents/Work/file"), "--");
    assert!(!home.sandboxed(&policy, "mv Documents Moved"));
    assert!(!home.sandboxed(&policy, "mv ../home ../moved"));
}

#[test]
fn an_app_inside_a_blocked_folder_can_still_load() {
    let home = Home::new();
    let bundle = home.path.join("Applications/Example.app");
    fs::create_dir_all(&bundle).unwrap();
    fs::write(bundle.join("file"), "dummy").unwrap();
    let mut policy = Policy::new(AppRef { bundle_id: None, path: bundle });
    policy.files.home = Access::None;
    assert_eq!(home.access(&policy, "Applications/Example.app/file"), "r-");
}

#[test]
fn changing_itself_is_separate_from_changing_installed_apps() {
    let home = Home::new();
    // `bin` counts as a program folder; `Downloads` doesn't.
    for folder in ["bin", "Downloads"] {
        for name in ["Own.app", "Other.app"] {
            fs::create_dir_all(home.path.join(folder).join(name)).unwrap();
            fs::write(home.path.join(folder).join(name).join("file"), "dummy").unwrap();
        }
        let (own, other) = (format!("{folder}/Own.app/file"), format!("{folder}/Other.app/file"));
        let mut policy =
            Policy::new(AppRef { path: home.path.join(folder).join("Own.app"), ..app() });
        for (itself, others) in [(false, false), (true, false), (false, true), (true, true)] {
            policy.permissions.change_itself = itself;
            policy.permissions.change_installed_apps = others;
            assert_eq!(home.access(&policy, &own), if itself { "rw" } else { "r-" });
            let writable = others || folder == "Downloads";
            assert_eq!(home.access(&policy, &other), if writable { "rw" } else { "r-" });
        }
        // One folder inside the app can be allowed by itself.
        policy.permissions.change_itself = false;
        let inside = home.path.join(folder).join("Own.app/Data");
        fs::create_dir_all(&inside).unwrap();
        policy.set_path(&inside, Some(Access::ReadWrite));
        assert!(home.sandboxed(&policy, &format!("touch {folder}/Own.app/Data/new")));
        assert!(!home.sandboxed(&policy, &format!("touch {folder}/Own.app/new")));
        assert!(!home.sandboxed(&policy, &format!("mv {folder}/Own.app {folder}/Moved.app")));
    }
}

#[test]
fn a_chosen_path_wins_over_the_setting_for_the_same_folder() {
    let home = Home::new();
    for (documents, chosen, expected) in
        [(Access::None, Access::ReadWrite, "rw"), (Access::ReadWrite, Access::ReadOnly, "r-")]
    {
        let mut policy = open_policy();
        policy.files.documents = documents;
        policy.set_path(&home.path.join("Documents"), Some(chosen));
        assert_eq!(home.access(&policy, "Documents/file"), expected);
    }
}

#[test]
fn the_whole_disk_can_be_read_only() {
    let home = Home::new();
    let mut policy = open_policy();
    policy.set_path(Path::new("/"), Some(Access::ReadOnly));
    assert_eq!(home.access(&policy, "file"), "rw", "the home folder has a setting of its own");
    policy.files.home = Access::ReadOnly;
    assert_eq!(home.access(&policy, "file"), "r-");
    assert_eq!(home.access(&policy, "../outside"), "--", "doesn't exist, and can't be created");
}

#[test]
fn read_only_covers_every_setting_and_allows_exceptions() {
    let home = Home::new();
    let mut policy = Policy::new(app());
    policy.files.downloads = Access::None;
    policy.make_read_only(&home.path);
    for file in ["file", "Documents/file", "Library/file", "Library/Preferences/Some App/file"] {
        assert_eq!(home.access(&policy, file), "r-", "{file}");
    }
    for file in ["Downloads/file", ".ssh/id"] {
        assert_eq!(home.access(&policy, file), "--", "{file} must not be reopened");
    }
    // The app's own data, which is otherwise writable.
    assert!(!home.sandboxed(&policy, "mkdir -p 'Library/Application Support/Own'"));
    assert!(!home.sandboxed(&policy, "touch ../outside"));
    assert!(home.sandboxed(&policy, "echo x > /dev/null"));

    policy.set_path(&home.path.join("Documents/Work"), Some(Access::ReadWrite));
    assert_eq!(home.access(&policy, "Documents/Work/file"), "rw");
    assert_eq!(home.access(&policy, "Documents/file"), "r-");
}

#[test]
fn settings_of_other_apps_follow_their_data() {
    let home = Home::new();
    let file = "Library/Preferences/file.plist";
    let mut policy = Policy::new(app());
    policy.set_path(&home.path.join(file), Some(Access::ReadOnly));
    assert_eq!(home.access(&policy, file), "r-", "one app can be allowed");
    policy.files.custom.clear();
    policy.sensitive.other_app_data = true;
    assert_eq!(home.access(&policy, file), "rw");
    policy.sensitive.other_app_data = false;
    policy.set_path(&home.path.join("Library"), Some(Access::None));
    for file in ["file.plist", "com.apple.file.plist", "com.example.App.plist", "Some App/file"] {
        let file = format!("Library/Preferences/{file}");
        assert_eq!(home.access(&policy, &file), "--", "a blocked Library stays blocked: {file}");
    }
}

#[test]
fn stopping_other_apps_is_part_of_controlling_them() {
    let home = Home::new();
    let mut other = Command::new("/bin/sleep").arg("60").spawn().unwrap();
    let mut policy = Policy::new(app());
    // Signal 0 only checks for permission.
    let probe = format!("kill -0 {}", other.id());
    let blocked = !home.sandboxed(&policy, &probe);
    let own = home.sandboxed(&policy, "sleep 60 & kill $!");
    policy.permissions.control_other_apps = true;
    let allowed = home.sandboxed(&policy, &probe);
    other.kill().unwrap();
    other.wait().unwrap();
    assert!(blocked && own && allowed, "{blocked} {own} {allowed}");
}

#[test]
fn the_clipboard_can_be_blocked() {
    let home = Home::new();
    let mut policy = Policy::new(app());
    assert!(home.sandboxed(&policy, "/usr/bin/pbpaste > /dev/null"));
    policy.sensitive.clipboard = false;
    assert!(!home.sandboxed(&policy, "/usr/bin/pbpaste > /dev/null"));
    assert!(!home.sandboxed(&policy, "echo test | /usr/bin/pbcopy"));
}

/// Looks for this Mac's real IDs in what Apple's own tools print. A failure doesn't show them.
#[test]
fn hardware_ids_can_be_hidden() {
    let home = Home::new();
    let host = "Library/Preferences/ByHost";
    let platform = "/usr/sbin/ioreg -rd1 -c IOPlatformExpertDevice";
    let find = |key: &str| {
        format!("id=$({platform} | awk -F'\"' '/{key}/ {{print $4}}'); test -n \"$id\"")
    };
    let mut policy = Policy::new(app());
    for key in ["IOPlatformUUID", "IOPlatformSerialNumber"] {
        policy.sensitive.identify_mac = true;
        assert!(home.sandboxed(&policy, &find(key)), "{key}");
        policy.sensitive.identify_mac = false;
        assert!(!home.sandboxed(&policy, &find(key)), "{key}");
    }
    assert!(!home.sandboxed(&policy, &format!("ls {host}")));
    // The files themselves stay readable.
    policy.sensitive.other_app_data = true;
    assert!(home.sandboxed(&policy, &format!("cat {host}/file.plist")));
}

#[test]
fn every_folder_setting_is_enforced() {
    let home = Home::new();
    for (setting, folder) in [
        (Setting::Music, "Music"),
        (Setting::Movies, "Movies"),
        (Setting::Pictures, "Pictures"),
        (Setting::CloudStorage, "Library/CloudStorage"),
        (Setting::CloudStorage, "Library/Mobile Documents"),
    ] {
        fs::create_dir_all(home.path.join(folder)).unwrap();
        let file = format!("{folder}/file");
        fs::write(home.path.join(&file), "dummy").unwrap();
        let mut policy = Policy::new(app());
        assert_eq!(home.access(&policy, &file), "rw", "{folder}");
        *policy.access_mut(setting).unwrap() = Access::None;
        assert_eq!(home.access(&policy, &file), "--", "{folder}");
        *policy.access_mut(setting).unwrap() = Access::ReadOnly;
        policy.files.home = Access::None;
        assert_eq!(home.access(&policy, &file), "r-", "{folder}");
    }
}

#[test]
fn other_apps_data_is_blocked_but_not_the_apps_own() {
    let home = Home::new();
    let data = "Library/Application Support";
    let files = [
        format!("{data}/Own/file"),
        format!("{data}/Other/file"),
        format!("{data}/Google/Chrome/file"),
        "Library/HTTPStorages/com.example.app.binarycookies".to_owned(),
        "Library/HTTPStorages/com.example.apple".to_owned(),
    ];
    for file in &files {
        let file = home.path.join(file);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, "dummy").unwrap();
    }
    let access = |policy: &Policy| files.each_ref().map(|file| home.access(policy, file));
    let mut policy = Policy::new(AppRef { bundle_id: Some("com.example.app".into()), ..app() });
    for level in [Access::ReadWrite, Access::None] {
        policy.files.home = level;
        assert_eq!(access(&policy), ["rw", "--", "--", "rw", "--"]);
    }
    assert!(!home.sandboxed(&policy, &format!("ls '{data}'")));
    assert!(!home.sandboxed(&policy, &format!("mkdir '{data}/New'")));
    // Not created yet, but expected.
    assert!(home.sandboxed(&policy, &format!("mkdir -p '{data}/Expected/inside'")));

    policy.set_path(&home.path.join(data).join("Other"), Some(Access::ReadOnly));
    assert_eq!(access(&policy), ["rw", "r-", "--", "rw", "--"]);
    policy.sensitive.browser_profiles = true;
    assert_eq!(access(&policy), ["rw", "r-", "rw", "rw", "--"]);
    // A block from further out includes the app's own folder.
    policy.set_path(&home.path.join("Library"), Some(Access::None));
    assert_eq!(access(&policy), ["--", "r-", "--", "--", "--"]);
}

/// Rules follow links when the app starts, so a planted link would widen the next launch.
#[test]
fn folders_in_rules_cannot_be_swapped_for_links() {
    let home = Home::new();
    fs::create_dir_all(home.path.join("Empty/Inner")).unwrap();
    fs::create_dir_all(home.path.join("Pictures")).unwrap();
    fs::rename(home.path.join(".zshrc"), home.path.join("dotfile")).unwrap();
    std::os::unix::fs::symlink("dotfile", home.path.join(".zshrc")).unwrap();
    let mut policy = Policy::new(app());
    policy.files.documents = Access::None;
    policy.set_path(&home.path.join("Empty/Inner"), Some(Access::ReadWrite));
    for attack in [
        "rmdir Pictures",
        "mv Pictures moved",
        "ln -s Documents Movies",
        "mv Empty moved",
        "rm .zshrc",
        "mv .zshrc moved",
    ] {
        assert!(!home.sandboxed(&policy, attack), "{attack}");
    }
    assert!(home.sandboxed(&policy, "touch Pictures/new && ln -s new Pictures/link"));
    assert!(home.sandboxed(&policy, "mkdir Movies"));

    // The path itself may be replaced, as when saving a file, but not lead elsewhere afterwards.
    assert!(home.sandboxed(&policy, "rmdir Empty/Inner && ln -s ../Documents Empty/Inner"));
    let error = policy.profile(&context(&home.path), Mode::Enforce).unwrap_err();
    assert!(error.to_string().contains("is now a link"), "{error}");
}

#[test]
fn raw_rules_can_loosen_settings_but_not_buckles_own_protection() {
    let home = Home::new();
    let mut policy = Policy::new(app());
    policy.raw_sbpl = Some(
        "(allow file-read* file-write* file-write-data file-write-create file-write-unlink \
            (subpath \"/\"))"
            .into(),
    );
    assert_eq!(home.access(&policy, ".ssh/id"), "rw");
    let store = "Library/Application Support/buckle/policies";
    assert_eq!(home.access(&policy, &format!("{store}/file")), "r-");
    for attack in [
        format!("rm '{store}/file'"),
        format!("touch '{store}/new'"),
        format!("chmod 777 '{store}/file'"),
        format!("mv '{store}' elsewhere"),
        "mv 'Library/Application Support/buckle' elsewhere".into(),
        "mv Library elsewhere".into(),
    ] {
        assert!(!home.sandboxed(&policy, &attack), "{attack}");
    }
}

#[test]
fn unresolvable_paths_are_errors() {
    let home = Home::new();
    std::os::unix::fs::symlink("/no/such/place", home.path.join("broken")).unwrap();
    for path in ["broken", "broken/inside", "missing/../Documents"] {
        let mut policy = open_policy();
        policy.files.custom.push(CustomPath { path: home.path.join(path), access: Access::None });
        assert!(policy.profile(&context(&home.path), Mode::Enforce).is_err(), "{path}");
    }
}

#[test]
fn store_round_trips_and_separates_copies() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path().join("new/policies"));
    assert!(store.load(&app()).unwrap().is_none());
    assert!(store.files().unwrap().is_empty());

    let mut policy = open_policy();
    policy.files.custom.push(CustomPath { path: "/tmp/ü \"q\"".into(), access: Access::ReadOnly });
    policy.raw_sbpl = Some("(deny mach-register)\n; \"quotes\"\n".into());
    let file = store.save(&policy).unwrap();
    assert_eq!(store.load(&app()).unwrap(), Some(policy));
    assert_eq!(store.files().unwrap(), std::slice::from_ref(&file));

    let copy = AppRef { path: "/Applications/Copy.app".into(), ..app() };
    assert_ne!(store.file(&copy), file);
    // A file renamed to match another app must not be applied to it.
    fs::copy(&file, store.file(&copy)).unwrap();
    assert!(store.load(&copy).is_err());

    assert!(store.remove(&app()).unwrap());
    assert!(!store.remove(&app()).unwrap());
}

#[test]
fn damaged_policies_are_errors() {
    let good = Policy::new(app()).to_toml().unwrap();
    assert!(Policy::from_toml(&good).is_ok());
    let without = |line: &str| {
        let kept: Vec<_> = good.lines().filter(|l| !l.starts_with(line)).collect();
        assert_ne!(kept.len(), good.lines().count(), "{line} is not in the file");
        kept.join("\n")
    };
    for (name, text) in [
        ("empty", String::new()),
        ("cut off", good[..good.len() / 2].to_owned()),
        ("missing setting", without("network")),
        ("missing version", without("version")),
        ("unknown setting", good.replace("network", "netwrok")),
        ("unknown value", good.replace("\"full\"", "\"some\"")),
        ("newer version", good.replace("version = 4", "version = 5")),
        ("relative path", good.replace("/Applications", "Applications")),
    ] {
        assert!(Policy::from_toml(&text).is_err(), "{name}");
    }
}

#[test]
fn old_policies_are_upgraded_without_loosening_or_breaking_them() {
    let mut policy = open_policy();
    policy.files.home = Access::None;
    let new = [
        "music",
        "movies",
        "pictures",
        "cloud_storage",
        "other_app_data",
        "change_itself",
        "clipboard",
        "identify_mac",
        "leave_sandbox",
    ];
    let old: Vec<_> = policy.to_toml().unwrap().lines().map(str::to_owned).collect();
    let old = old.into_iter().filter(|line| !new.iter().any(|name| line.starts_with(name)));
    let old = old.collect::<Vec<_>>().join("\n");
    assert!(Policy::from_toml(&old).is_err(), "the current version needs every setting");

    let old = old.replace("version = 4", "version = 1");
    let old = old.replace("change_installed_apps", "change_other_apps");
    let upgraded = Policy::from_toml(&old).unwrap();
    let files = &upgraded.files;
    for access in [files.music, files.movies, files.pictures, files.cloud_storage] {
        assert_eq!(access, Access::None, "follows the home folder");
    }
    assert!(upgraded.sensitive.other_app_data, "was always allowed");
    assert!(upgraded.sensitive.clipboard && upgraded.sensitive.identify_mac);
    assert!(!upgraded.permissions.leave_sandbox);
    assert!(upgraded.to_toml().unwrap().contains("version = 4"));

    for allowed in [false, true] {
        policy.permissions.change_installed_apps = allowed;
        let text = policy.to_toml().unwrap().replace("version = 4", "version = 2");
        let text = text.replace("change_installed_apps", "change_other_apps");
        let old: Vec<_> = text.lines().filter(|l| !l.starts_with("change_itself")).collect();
        let upgraded = Policy::from_toml(&old.join("\n")).unwrap();
        assert_eq!(upgraded.permissions.change_itself, allowed, "was part of the other setting");
        assert_eq!(upgraded.permissions.change_installed_apps, allowed);
        assert!(upgraded.permissions.control_other_apps, "keeps its value");
    }
}
