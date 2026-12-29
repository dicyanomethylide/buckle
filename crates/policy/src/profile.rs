use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::path::{Path, PathBuf};

use crate::paths::resolve;
use crate::strict;
use crate::{Access, Error, Network, OwnSandbox, Policy, Result, Setting};

/// Facts about this Mac and this launch that the profile depends on.
pub struct Context {
    /// The user's real home folder, not `$HOME`, which could point anywhere.
    pub home: PathBuf,
    /// buckle's own files, which no sandboxed app may change, whatever the policy says.
    pub protected: Vec<PathBuf>,
    /// Identifiers of the XPC services inside the app's bundle.
    pub bundled_services: Vec<String>,
    /// The app's helpers that sandbox themselves. Only used for [`OwnSandbox::Helpers`].
    pub sandboxing_helpers: Vec<PathBuf>,
    /// The app's own files and folders in the [`DATA_FOLDERS`] and [`strict::OWN_FOLDERS`]. None of them may be a link.
    pub own_data: Vec<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Enforce,
    /// Allows everything the policy would block, and logs it. Only [`Setting::Always`] and
    /// [`Setting::LeaveSandbox`] are enforced.
    Learn,
}

/// An operation and path denied in learning mode, while reading that path stays allowed. This lets
/// others tell the two modes apart. The folder is part of macOS and always empty; it has to exist,
/// because `sandbox_check` calls every missing path denied.
pub const LEARNING_MARKER: (&str, &str) = ("file-read-xattr", "/private/var/empty");

/// SBPL text plus the parameters it refers to.
#[derive(Debug)]
pub struct Profile {
    pub sbpl: String,
    pub params: Vec<(String, PathBuf)>,
}

/// Where apps keep their data, inside the home folder.
pub const DATA_FOLDERS: [&str; 7] = [
    "Library/Application Support",
    "Library/Caches",
    "Library/Containers",
    "Library/Group Containers",
    "Library/HTTPStorages",
    "Library/Saved Application State",
    "Library/WebKit",
];

const CLOUD_FOLDERS: [&str; 2] = ["Library/CloudStorage", "Library/Mobile Documents"];

const BROWSER_PROFILES: [&str; 13] = [
    "Library/Application Support/Arc",
    "Library/Application Support/BraveSoftware",
    "Library/Application Support/Chromium",
    "Library/Application Support/Firefox",
    "Library/Application Support/Google/Chrome",
    "Library/Application Support/Microsoft Edge",
    "Library/Application Support/Vivaldi",
    "Library/Application Support/com.operasoftware.Opera",
    "Library/Application Support/zen",
    "Library/Containers/com.apple.Safari",
    "Library/Cookies",
    "Library/HTTPStorages/com.apple.Safari",
    "Library/Safari",
];

const LOGIN_FILES: [&str; 10] = [
    "Library/LaunchAgents",
    ".bash_login",
    ".bash_profile",
    ".bashrc",
    ".config/fish",
    ".profile",
    ".zlogin",
    ".zprofile",
    ".zshenv",
    ".zshrc",
];

/// Folders whose programs the user or other apps run later, without restrictions.
const PROGRAM_FOLDERS: [&str; 8] = [
    "/Applications",
    "/opt/homebrew/Caskroom",
    "/opt/homebrew/Cellar",
    "/opt/homebrew/bin",
    "/opt/homebrew/lib",
    "/opt/homebrew/opt",
    "/opt/homebrew/sbin",
    "/usr/local/bin",
];
const HOME_PROGRAM_FOLDERS: [&str; 4] = [".cargo/bin", ".local/bin", "Applications", "bin"];

/// Local sockets of programs that run commands for whoever connects.
const COMMAND_SOCKETS: &str = r##"(regex #"^/private/tmp/tmux-" #"/docker\.sock$" #"/\.screen/")"##;
const SSH_AGENT_SOCKET: &str =
    r##"(regex #"^/private/(tmp|var/run)/com\.apple\.launchd\.[^/]+/Listeners$")"##;

const CLIPBOARD_SERVICES: &str = r#"(global-name "com.apple.pasteboard.1") (global-name "com.apple.coreservices.uauseractivitypasteboardclient.xpc")"#;

/// Driver properties with permanent IDs, whatever device they belong to.
const HARDWARE_IDS: &str = r##"(iokit-property-regex #"([Ss][Ee][Rr][Ii][Aa][Ll]|IOPlatformUUID|MACAddress|mac-address|unique-chip-id)")"##;
const GETHOSTUUID: &str = "(syscall-number 142)";
/// Folders with files named after the hardware UUID. Only listing them is blocked. The first ones are
/// in the home folder.
const FOLDERS_NAMING_THE_MAC: [&str; 6] = [
    "Library/Application Support/CrashReporter",
    "Library/Keychains",
    "Library/Preferences/ByHost",
    "/Library/Application Support/CrashReporter",
    "/Library/Preferences",
    "/Library/Preferences/ByHost",
];

const TERMINALS: &str = r##"(regex #"^/dev/ttys")"##;
const SETUID: &str = "(file-mode #o4000)";

/// The files `cfprefsd` keeps preferences in, directly in the preferences folder or in `ByHost`. Many
/// apps also have a folder of their own next to these, which stays writable. The disk ignores case.
const PREFERENCE_FILES: &str = r##"(regex #"/Library/Preferences/([bB][yY][hH][oO][sS][tT]|([bB][yY][hH][oO][sS][tT]/)?[^/]+\.[pP][lL][iI][sS][tT][^/]*)$")"##;

/// The same files without the `ByHost` folder itself, and those among them that belong to macOS.
const SETTINGS_FILES: &str = r##"(regex #"/Library/Preferences/([bB][yY][hH][oO][sS][tT]/)?[^/]+\.[pP][lL][iI][sS][tT][^/]*$")"##;
const APPLE_SETTINGS_FILES: &str = r##"(regex #"/Library/Preferences/([bB][yY][hH][oO][sS][tT]/)?(com\.apple\.|\.GlobalPreferences)[^/]*$")"##;
const APPLE_SETTINGS: &str =
    r#"(preference-domain-prefix "com.apple.") (preference-domain "kCFPreferencesAnyApplication")"#;

/// Every operation behind `file-write*`.
///
/// A rule for one operation beats a rule for the wildcard whatever their order, so protecting our own
/// files from raw rules means naming each one.
const WRITE_OPERATIONS: &str = "file-write* file-write-acl file-write-create file-write-data \
    file-write-finderinfo file-write-flags file-write-mode file-write-owner file-write-setugid \
    file-write-times file-write-unlink file-write-xattr";

type FileRules = BTreeMap<PathBuf, (Access, Setting)>;

/// Settings for folders that may be links, such as Music on another disk. Their link is followed.
const FOLDER_SETTINGS: [Setting; 9] = [
    Setting::Home,
    Setting::Documents,
    Setting::Desktop,
    Setting::Downloads,
    Setting::Music,
    Setting::Movies,
    Setting::Pictures,
    Setting::CloudStorage,
    Setting::ExternalVolumes,
];

impl Policy {
    /// Generates the profile that enforces this policy.
    ///
    /// Path rules use only `file-read*` and `file-write*`, ordered from outer to inner folder. Among
    /// rules for the same operation that all have a filter, the last match wins, so the innermost
    /// folder decides. Mixing in narrower operations would break that: they beat the wildcards.
    ///
    /// Every rule that blocks something names its setting in the log, see [`crate::AppRef::log_tag`].
    pub fn profile(&self, context: &Context, mode: Mode) -> Result<Profile> {
        let mut out =
            Builder { mode, tag: self.app.log_tag(), sbpl: String::new(), params: Vec::new() };
        out.line("(version 1)");
        let strict = self.experimental.deny_by_default;
        if strict {
            out.block(Setting::DenyByDefault, "default", "");
        } else {
            out.line("(allow default)");
        }
        if mode == Mode::Learn {
            let (operation, path) = LEARNING_MARKER;
            out.line(&format!("(deny {operation} (literal {}))", quote(path)));
        }

        if strict {
            self.write_allowances(context, &mut out);
        }
        let rules = self.file_rules(context)?;
        let preferences = resolve(&context.home.join("Library/Preferences"))?;
        self.write_file_rules(context, &rules, &preferences, &mut out)?;
        self.write_network_rules(&mut out);
        self.write_app_rules(context, effective(&rules, &preferences), &mut out);
        self.write_identity_rules(context, &mut out)?;

        out.section("Ways out of the sandbox");
        if self.permissions.leave_sandbox {
            // macOS refuses to run setuid programs in a sandbox, so they can only run without one.
            out.line(&format!("(allow process-exec* (with no-sandbox) {SETUID})"));
            if strict {
                out.allow("file-read-data file-write-data", TERMINALS);
                out.allow("file-mount file-unmount", "");
            }
        } else {
            // Refused anyway, but this way it shows up in the log.
            out.block(Setting::LeaveSandbox, "process-exec*", SETUID);
            // Typing into the terminal that started the app would run commands without restrictions.
            out.block(Setting::LeaveSandbox, "file-ioctl", "(ioctl-command TIOCSTI)");
            out.block(Setting::LeaveSandbox, "file-read-data file-write-data", TERMINALS);
            // macOS marks the terminals an app opened itself.
            out.allow(
                "file-read-data file-write-data",
                &format!("(require-all {TERMINALS} (extension \"com.apple.sandbox.pty\"))"),
            );
            // A disk mounted over a folder replaces its contents.
            out.block(Setting::LeaveSandbox, "file-mount", "");
        }

        if self.permissions.own_sandbox == OwnSandbox::Helpers {
            out.section("Helpers with a sandbox of their own");
            for helper in &context.sandboxing_helpers {
                let helper = out.param(resolve(helper)?);
                out.line(&format!("(allow process-exec* (with no-sandbox) (literal {helper}))"));
            }
        }

        if let Some(raw) = &self.raw_sbpl {
            out.section("Raw rules from the policy");
            out.line(raw.trim_end());
        }

        out.section("buckle's own files");
        for path in &context.protected {
            let param = out.param(resolve(path)?);
            let (inside, parents) = (format!("(subpath {param})"), parents(&param));
            out.block(Setting::Always, WRITE_OPERATIONS, &inside);
            out.block(Setting::Always, "file-write-unlink", &parents);
            out.block(Setting::Always, "file-mount", &format!("{inside} {parents}"));
        }
        Ok(Profile { sbpl: out.sbpl, params: out.params })
    }

    /// For deny-by-default policies: what a program can't do without, and what the switches open. Comes
    /// first, so that the rules of all other settings win.
    fn write_allowances(&self, context: &Context, out: &mut Builder) {
        out.section("Allowed by default");
        for (operations, filter) in strict::BASE {
            out.allow(operations, filter);
        }
        for (setting, allowances) in strict::ALLOWANCES {
            if self.clone().switch_mut(setting).is_some_and(|on| *on) {
                for (operations, filter) in allowances {
                    out.allow(operations, filter);
                }
            }
        }
        for (operations, filter) in strict::QUIET {
            out.block_quietly(operations, filter);
        }
        if !self.experimental.system_services {
            out.block_quietly("mach-lookup", strict::QUIET_SERVICES);
        }
        let (permissions, sensitive) = (&self.permissions, &self.sensitive);
        let mut allow = |allowed: bool, operations: &str, filter: &str| {
            if allowed {
                out.allow(operations, filter);
            }
        };
        allow(permissions.network == Network::Full, "network*", "");
        allow(permissions.network != Network::Off, "system-socket", "");
        allow(permissions.network != Network::Off, "mach-lookup", strict::NETWORK_SERVICES);
        allow(permissions.open_other_apps, "lsopen", "");
        allow(permissions.open_other_apps, "mach-lookup", strict::LAUNCH_SERVICES);
        allow(permissions.control_other_apps, "appleevent-send signal", "");
        allow(permissions.run_at_login, "job-creation", "");
        allow(sensitive.clipboard, "mach-lookup", CLIPBOARD_SERVICES);
        let settings = "user-preference-read user-preference-write";
        allow(sensitive.other_app_data, settings, "");
        if permissions.background_helpers {
            for service in &context.bundled_services {
                out.allow("mach-lookup", &format!("(xpc-service-name {})", quote(service)));
            }
        }
    }

    fn write_file_rules(
        &self,
        context: &Context,
        rules: &FileRules,
        preferences: &Path,
        out: &mut Builder,
    ) -> Result<()> {
        let strict = self.experimental.deny_by_default;
        if rules.values().all(|&(access, _)| access == Access::ReadWrite) {
            return Ok(());
        }
        out.section("Files");
        let library = resolve(&context.home.join("Library"))?;
        // Path order puts every folder before its contents.
        for (path, &(access, setting)) in rules {
            let start = if strict { Access::None } else { Access::ReadWrite };
            let outer = path.parent().map_or(start, |p| effective(rules, p));
            if access == Access::None && outer == access {
                // Closed by the default rule already, unless the app is in a folder the user closed.
                let by_default = setting == Setting::DenyByDefault
                    && path.parent().is_none_or(|p| closed_by_default(rules, p));
                // These only ask for read-only. What closes the folder is the setting around it.
                if by_default
                    || matches!(setting, Setting::RunAtLogin | Setting::ChangeInstalledApps)
                {
                    continue;
                }
            }
            if access == outer {
                // Same effect as the outer folder, but the log should name the inner setting.
                if access == Access::ReadWrite || (setting == Setting::Home && !strict) {
                    continue;
                }
            }
            let param = out.param(path.clone());
            let inside = format!("(subpath {param})");
            if setting == Setting::OtherAppData && path == preferences {
                self.write_settings_rules(path, &param, out);
                if outer == Access::None {
                    out.allow(
                        "file-read-metadata",
                        &format!("(literal {param}) {}", parents(&param)),
                    );
                }
                continue;
            }
            if access == Access::None {
                out.block(setting, "file-read*", &inside);
            } else {
                out.allow("file-read*", &inside);
            }
            if access == Access::ReadWrite {
                out.allow("file-write*", &inside);
            } else {
                out.block(setting, "file-write*", &inside);
                // Otherwise renaming a parent moves the folder out from under its rule. `/` has none,
                // and macOS rejects a rule about the parents of nothing.
                if path.parent().is_some() {
                    out.block(setting, "file-write-unlink", &parents(&param));
                }
            }
            if outer == Access::None && access != Access::None {
                // Without this, resolving a path inside the reopened folder fails.
                out.allow("file-read-metadata", &parents(&param));
            }
            // A folder blocked from further out stays blocked completely.
            if strict && setting == Setting::DenyByDefault && *path == library {
                for folder in strict::OWN_FOLDERS {
                    let folder = resolve(&context.home.join(folder))?;
                    let param = out.param(folder.clone());
                    self.reopen_own_data(context, &folder, &param, out);
                }
            }
            if setting == Setting::OtherAppData && chosen_around(rules, path) == Access::ReadWrite {
                self.reopen_own_data(context, path, &param, out);
            }
        }
        self.keep_folders_in_place(context, rules, out)
    }

    /// Protects the settings files in the preferences folder at `path`. An app changes its own through
    /// macOS, not in the file.
    fn write_settings_rules(&self, path: &Path, param: &str, out: &mut Builder) {
        let setting = Setting::OtherAppData;
        let inside = |files: &str| format!("(require-all (subpath {param}) {files})");
        out.block(setting, "file-read*", &inside(SETTINGS_FILES));
        let mut readable = vec![inside(APPLE_SETTINGS_FILES)];
        if let Some(id) = self.app.bundle_id.as_ref().filter(|id| !id.contains('/')) {
            for folder in [path.to_owned(), path.join("ByHost")] {
                readable.push(format!("(prefix {})", out.param(folder.join(format!("{id}.")))));
            }
        }
        out.allow("file-read*", &readable.join(" "));
        out.block(setting, "file-write*", &inside(PREFERENCE_FILES));
        // Otherwise renaming the folder or a parent moves the files out from under their rule.
        let folders = format!("(literal {param}) {}", parents(param));
        out.block(setting, "file-write-unlink", &folders);
    }

    /// Allows the app's own entries in the data folder at `path`.
    fn reopen_own_data(&self, context: &Context, path: &Path, param: &str, out: &mut Builder) {
        let own = context.own_data.iter().filter(|own| own.parent() == Some(path));
        let mut filters: Vec<_> =
            own.map(|own| format!("(subpath {})", out.param(own.clone()))).collect();
        // Such as `<id>.binarycookies`, which may not exist yet.
        if let Some(id) = self.app.bundle_id.as_ref().filter(|id| !id.contains('/')) {
            let prefix = out.param(path.join(format!("{id}.")));
            filters.push(format!("(prefix {prefix})"));
        }
        if !filters.is_empty() {
            out.allow("file-read* file-write*", &filters.join(" "));
            out.allow("file-read-metadata", &format!("(literal {param}) {}", parents(param)));
        }
    }

    /// Stops the app from replacing a folder it may use with a link to one it may not. Rules follow
    /// links when a profile is made, so the next launch would allow the other folder.
    ///
    /// Custom paths themselves may be replaced, which is how many apps save files. A link in their
    /// place is refused by [`Policy::file_rules`].
    fn keep_folders_in_place(
        &self,
        context: &Context,
        rules: &FileRules,
        out: &mut Builder,
    ) -> Result<()> {
        let mut filters = Vec::new();
        for (path, &(access, setting)) in rules {
            let folder = FOLDER_SETTINGS.contains(&setting);
            let named = folder || setting == Setting::CustomPath;
            if access == Access::None || !named || path.parent().is_none() {
                continue;
            }
            let param = out.param(path.clone());
            if folder {
                filters.push(format!("(literal {param})"));
            }
            filters.push(parents(&param));
        }
        for link in links(&context.home)? {
            let param = out.param(link);
            filters.push(format!("(literal {param})"));
        }
        if !filters.is_empty() {
            let filters = filters.join(" ");
            out.block(Setting::Always, "file-write-unlink", &filters);
            let links = format!("(require-all (vnode-type SYMLINK) (require-any {filters}))");
            out.block(Setting::Always, "file-write-create", &links);
        }
        Ok(())
    }

    /// The access level of each restricted or reopened folder, by real path.
    fn file_rules(&self, context: &Context) -> Result<FileRules> {
        let home = &context.home;
        let files = &self.files;
        let strict = self.experimental.deny_by_default;
        let library = if strict {
            (Access::None, Setting::DenyByDefault)
        } else {
            (Access::ReadWrite, Setting::Home)
        };
        let mut rules: Vec<(PathBuf, Access, Setting)> = vec![
            (home.clone(), files.home, Setting::Home),
            (home.join("Library"), library.0, library.1),
            (home.join("Documents"), files.documents, Setting::Documents),
            (home.join("Desktop"), files.desktop, Setting::Desktop),
            (home.join("Downloads"), files.downloads, Setting::Downloads),
            (home.join("Music"), files.music, Setting::Music),
            (home.join("Movies"), files.movies, Setting::Movies),
            (home.join("Pictures"), files.pictures, Setting::Pictures),
            (PathBuf::from("/Volumes"), files.external_volumes, Setting::ExternalVolumes),
        ];
        if strict {
            rules.push(("/".into(), Access::None, Setting::DenyByDefault));
            let readable = strict::READABLE.map(PathBuf::from);
            rules.extend(readable.map(|p| (p, Access::ReadOnly, Setting::DenyByDefault)));
            rules.push((strict::WRITABLE.into(), Access::ReadWrite, Setting::DenyByDefault));
            if self.experimental.windows {
                let folders = strict::WINDOW_FOLDERS.map(|p| home.join(p));
                rules.extend(folders.map(|p| (p, Access::ReadOnly, Setting::DenyByDefault)));
            }
        }
        for folder in CLOUD_FOLDERS {
            rules.push((home.join(folder), files.cloud_storage, Setting::CloudStorage));
        }
        let mut block = |setting: Setting, allowed: bool, access: Access, paths: &[&str]| {
            if !allowed {
                rules.extend(paths.iter().map(|p| (home.join(p), access, setting)));
            } else if strict {
                // Elsewhere in the home folder, allowing something leaves it to the folder settings.
                let outside =
                    paths.iter().filter(|p| p.starts_with('/') || p.starts_with("Library/"));
                rules.extend(outside.map(|p| (home.join(p), Access::ReadWrite, setting)));
            }
        };
        let sensitive = &self.sensitive;
        block(Setting::Ssh, sensitive.ssh, Access::None, &[".ssh"]);
        block(Setting::Gnupg, sensitive.gnupg, Access::None, &[".gnupg"]);
        block(Setting::Keychains, sensitive.keychains, Access::None, &["Library/Keychains"]);
        block(
            Setting::BrowserProfiles,
            sensitive.browser_profiles,
            Access::None,
            &BROWSER_PROFILES,
        );
        block(Setting::OtherAppData, sensitive.other_app_data, Access::None, &DATA_FOLDERS);
        // Read-only, unless the home folder is stricter: these must never reopen anything.
        let read_only = Access::ReadOnly.min(files.home);
        let permissions = &self.permissions;
        block(Setting::RunAtLogin, permissions.run_at_login, read_only, &LOGIN_FILES);
        let settings = &["Library/Preferences"];
        block(Setting::OtherAppData, sensitive.other_app_data, Access::ReadOnly, settings);
        let change = permissions.change_installed_apps;
        block(Setting::ChangeInstalledApps, change, read_only, &HOME_PROGRAM_FOLDERS);
        // Absolute paths replace the home folder in `join`.
        block(Setting::ChangeInstalledApps, change, Access::ReadOnly, &PROGRAM_FOLDERS);

        let mut resolved = FileRules::new();
        for (path, access, setting) in rules {
            // Two names for one folder: the stricter setting wins.
            let rule = resolved.entry(resolve(&path)?).or_insert((access, setting));
            if access < rule.0 {
                *rule = (access, setting);
            }
        }
        // Paths the user chose one by one win over the settings for the same folder.
        let mut chosen = BTreeMap::new();
        // Read-only at least, because an app in a blocked folder still has to load itself.
        let itself = if permissions.change_itself { Access::ReadWrite } else { Access::ReadOnly };
        let app = &self.app;
        if itself == Access::ReadWrite && app.bundle_id.is_some() && app.path.is_symlink() {
            return Err(Error::new(format!("{} is now a link", app.path.display())));
        }
        resolved.insert(resolve(&app.path)?, (itself, Setting::ChangeItself));
        for custom in &files.custom {
            if custom.access != Access::None && custom.path.is_symlink() {
                return Err(Error::new(format!(
                    "{} is now a link to somewhere else; remove its rule and add it again",
                    custom.path.display()
                )));
            }
            let access = chosen.entry(resolve(&custom.path)?).or_insert(custom.access);
            *access = custom.access.min(*access);
        }
        resolved.extend(chosen.into_iter().map(|(p, access)| (p, (access, Setting::CustomPath))));
        // Other settings only add to what the user blocked, and never reopen a part of it.
        let paths: Vec<_> = resolved.keys().cloned().collect();
        for path in paths {
            let (access, setting) = resolved[&path];
            let reopens = FOLDER_SETTINGS.contains(&setting)
                || matches!(setting, Setting::CustomPath | Setting::ChangeItself);
            if !reopens && chosen_around(&resolved, &path) < access {
                resolved.remove(&path);
            }
        }
        if sensitive.browser_profiles {
            for folder in DATA_FOLDERS {
                let folder = resolve(&home.join(folder))?;
                let blocked = resolved.get(&folder).is_some_and(|r| r.1 == Setting::OtherAppData);
                let outer = chosen_around(&resolved, &folder);
                // Reopened only from this setting's own block, never from one further out.
                if !blocked || outer != Access::ReadWrite {
                    continue;
                }
                for path in BROWSER_PROFILES {
                    let path = resolve(&home.join(path))?;
                    if path.starts_with(&folder) {
                        let rule = (Access::ReadWrite, Setting::BrowserProfiles);
                        resolved.entry(path).or_insert(rule);
                    }
                }
            }
        }
        Ok(resolved)
    }

    fn write_network_rules(&self, out: &mut Builder) {
        let network = self.permissions.network;
        if network != Network::Full {
            out.section("Network");
            out.block(Setting::Network, "network*", "");
            // Local sockets in the per-user temporary folder; apps use them to talk to themselves.
            out.allow("network*", r#"(subpath "/private/var/folders")"#);
            // The local log, which many apps write to.
            out.allow("network-outbound", r#"(literal "/private/var/run/syslog")"#);
            if network == Network::ThisMac {
                out.allow("network-outbound", r#"(remote ip "localhost:*")"#);
                out.allow("network-bind network-inbound", r#"(local ip "localhost:*")"#);
            }
            // Web views and background downloads run in Apple's processes, outside this sandbox.
            for service in [
                r#"(xpc-service-name "com.apple.WebKit.Networking")"#,
                r#"(global-name "com.apple.nsurlsessiond")"#,
            ] {
                out.block(Setting::Network, "mach-lookup", service);
            }
        }
    }

    fn write_identity_rules(&self, context: &Context, out: &mut Builder) -> Result<()> {
        if !self.sensitive.clipboard {
            out.section("Clipboard");
            out.block(Setting::Clipboard, "mach-lookup", CLIPBOARD_SERVICES);
        }
        if !self.sensitive.identify_mac {
            out.section("Hardware IDs");
            out.block(Setting::IdentifyMac, "iokit-get-properties", HARDWARE_IDS);
            out.block(Setting::IdentifyMac, "syscall-unix", GETHOSTUUID);
            let mut folders = Vec::new();
            for folder in FOLDERS_NAMING_THE_MAC {
                let folder = out.param(resolve(&context.home.join(folder))?);
                folders.push(format!("(literal {folder})"));
            }
            out.block(Setting::IdentifyMac, "file-read-data", &folders.join(" "));
        }
        Ok(())
    }

    /// `preferences` is the access to the folder with every app's settings.
    fn write_app_rules(&self, context: &Context, preferences: Access, out: &mut Builder) {
        let permissions = &self.permissions;
        out.section("Other apps and services");
        if !self.sensitive.ssh {
            out.block(Setting::Ssh, "network-outbound", SSH_AGENT_SOCKET);
        }
        if !permissions.open_other_apps {
            out.block(Setting::OpenOtherApps, "lsopen", "");
            out.block(Setting::OpenOtherApps, "network-outbound", COMMAND_SOCKETS);
        }
        if !permissions.control_other_apps {
            out.block(Setting::ControlOtherApps, "appleevent-send", "");
            out.block(Setting::ControlOtherApps, "signal", "");
            out.allow("signal", "(target same-sandbox)");
        }
        if !permissions.run_at_login {
            out.block(Setting::RunAtLogin, "job-creation", "");
        }
        // These work together with the file rules for the preferences folder: macOS refuses only if both
        // do, so a path the user allows there is enough.
        let own =
            self.app.bundle_id.as_ref().map(|id| format!("(preference-domain {})", quote(id)));
        if !self.sensitive.other_app_data {
            out.block(Setting::OtherAppData, "user-preference-read", "");
            let own = own.as_deref().unwrap_or_default();
            out.allow("user-preference-read", format!("{APPLE_SETTINGS} {own}").trim_end());
        }
        if preferences != Access::ReadWrite {
            out.block(Setting::OtherAppData, "user-preference-write", "");
            if let Some(own) = &own {
                out.allow("user-preference-write", own);
            }
        }
        if !permissions.background_helpers {
            for service in &context.bundled_services {
                let service = format!("(xpc-service-name {})", quote(service));
                out.block(Setting::BackgroundHelpers, "mach-lookup", &service);
            }
        }
    }
}

/// The access level that applies to `path`: the one of the innermost folder containing it.
fn effective(rules: &FileRules, path: &Path) -> Access {
    path.ancestors().find_map(|p| rules.get(p)).map_or(Access::ReadWrite, |&(access, _)| access)
}

/// Whether `path` is closed only because nothing allows it.
fn closed_by_default(rules: &FileRules, path: &Path) -> bool {
    let rule = path.ancestors().find_map(|p| rules.get(p));
    rule.is_some_and(|rule| *rule == (Access::None, Setting::DenyByDefault))
}

/// The access around `path` that the user chose. What is only blocked by default doesn't count.
fn chosen_around(rules: &FileRules, path: &Path) -> Access {
    match path.ancestors().skip(1).find_map(|p| rules.get(p)) {
        None | Some((_, Setting::DenyByDefault)) => Access::ReadWrite,
        Some(&(access, _)) => access,
    }
}

/// Links on the way to the files and folders that settings are about, such as a `.zshrc` kept in a
/// dotfiles folder. Rules apply to what they point to, so the links need protection as well.
fn links(home: &Path) -> Result<BTreeSet<PathBuf>> {
    let folders = [
        ".ssh",
        ".gnupg",
        "Desktop",
        "Documents",
        "Downloads",
        "Library/Keychains",
        "Library/Preferences",
        "Movies",
        "Music",
        "Pictures",
    ];
    let all = folders
        .iter()
        .chain(&CLOUD_FOLDERS)
        .chain(&DATA_FOLDERS)
        .chain(&BROWSER_PROFILES)
        .chain(&LOGIN_FILES)
        .chain(&HOME_PROGRAM_FOLDERS);
    let mut links = BTreeSet::new();
    for name in all {
        let path = home.join(name);
        for part in path.ancestors().take_while(|part| *part != home) {
            if part.is_symlink() {
                let folder = resolve(part.parent().expect("inside the home folder"))?;
                links.insert(folder.join(part.file_name().expect("a name")));
            }
        }
    }
    Ok(links)
}

fn parents(param: &str) -> String {
    format!("(path-ancestors {param})")
}

/// An SBPL string literal. Used only for identifiers; paths are always parameters.
fn quote(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

struct Builder {
    mode: Mode,
    tag: String,
    sbpl: String,
    params: Vec<(String, PathBuf)>,
}

impl Builder {
    fn line(&mut self, text: &str) {
        self.sbpl.push_str(text);
        self.sbpl.push('\n');
    }

    fn section(&mut self, title: &str) {
        write!(self.sbpl, "\n; {title}\n").expect("writing to a string");
    }

    fn allow(&mut self, operations: &str, filter: &str) {
        self.line(&format!("(allow {operations} {filter})"));
    }

    /// Denies the operations, or only reports them in learning mode. An empty filter matches all.
    ///
    /// The error number is there for the log: with the default one, macOS withholds up to eight
    /// entries a minute. See "Denials in the log" in `docs/findings.md`.
    fn block(&mut self, setting: Setting, operations: &str, filter: &str) {
        let action = match self.mode {
            Mode::Learn if !matches!(setting, Setting::Always | Setting::LeaveSandbox) => {
                ("allow", " (with report)")
            }
            _ => ("deny", " (with errno EACCES)"),
        };
        let message = quote(&format!("{}{}", self.tag, setting.name()));
        let space = if filter.is_empty() { "" } else { " " };
        self.line(&format!(
            "({} {operations}{} (with message {message}){space}{filter})",
            action.0, action.1
        ));
    }

    /// Denies the operations without a log entry. In learning mode they are allowed, also without one.
    fn block_quietly(&mut self, operations: &str, filter: &str) {
        let action = match self.mode {
            Mode::Learn => "allow",
            Mode::Enforce => "deny",
        };
        let space = if filter.is_empty() { "" } else { " " };
        self.line(&format!("({action} {operations} (with no-report){space}{filter})"));
    }

    fn param(&mut self, path: PathBuf) -> String {
        let key = match self.params.iter().find(|(_, p)| *p == path) {
            Some((key, _)) => key.clone(),
            None => {
                let key = format!("PATH_{}", self.params.len() + 1);
                self.params.push((key.clone(), path));
                key
            }
        };
        format!("(param \"{key}\")")
    }
}

impl Profile {
    /// The value of parameter `key`, for display.
    pub fn param(&self, key: &str) -> Option<&Path> {
        self.params.iter().find(|(k, _)| k == key).map(|(_, p)| p.as_path())
    }
}
