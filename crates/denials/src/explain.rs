use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use policy::{Access, DATA_FOLDERS, Network, Policy, Setting};

use crate::Denial;

/// A change to a policy that would allow a denied action.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Change {
    /// A setting and its new value, as accepted by `buckle set`.
    Set(Setting, &'static str),
    /// A new level for a custom path.
    Path(PathBuf, Access),
}

impl Denial {
    fn is_file(&self) -> bool {
        self.operation.starts_with("file-") && self.target.starts_with('/')
    }

    fn writes(&self) -> bool {
        self.operation.starts_with("file-write")
    }
}

/// A plain description, such as "read /Users/me/Documents/a.txt".
impl fmt::Display for Denial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let action = match self.operation.as_str() {
            "file-read-metadata" => "look up",
            "file-write-create" => "create",
            "file-write-unlink" => "delete or move",
            "file-ioctl" => "type into a terminal",
            "file-mount" => "mount a disk at",
            "network-outbound" => "connect to",
            "network-bind" | "network-inbound" => "accept connections at",
            "lsopen" => "open another app",
            "appleevent-send" => "control another app",
            "job-creation" => "create a background job",
            "user-preference-read" => "read the settings of",
            "user-preference-write" => "change the settings of",
            "mach-lookup" => "use the service",
            op if op.starts_with("iokit-open") => "open the hardware",
            "iokit-get-properties" => "read the hardware detail",
            "syscall-unix" => "ask for the hardware UUID, system call",
            "signal" => "stop or signal another process",
            // The full name is `forbidden-link-priv<file-write*>`, followed by both paths.
            op if op.starts_with("forbidden-link") => "hard-link",
            op if op.starts_with("file-read") => "read",
            op if op.starts_with("file-write") => "change",
            op => op,
        };
        f.write_str(action)?;
        match self.target.as_str() {
            "" => Ok(()),
            target if self.operation == "network-outbound" => {
                // Seatbelt doesn't log addresses, only the port.
                match target.strip_prefix("remote:*:") {
                    Some(port) => write!(f, " the network on port {port}"),
                    None if target.ends_with("/mDNSResponder") => write!(f, " the DNS service"),
                    None => write!(f, " {target}"),
                }
            }
            _ if self.operation == "file-ioctl" => Ok(()),
            target => write!(f, " {target}"),
        }
    }
}

impl Change {
    pub fn apply(&self, policy: &mut Policy) {
        match self {
            Change::Set(setting, value) => {
                policy.set(setting.name(), value).expect("suggestions are valid settings");
            }
            Change::Path(path, access) => {
                policy.set_path(path, Some(*access));
            }
        }
    }
}

/// The smallest change that would allow this. `None` if no setting can, or if `policy` already does.
pub fn suggestion(denial: &Denial, policy: &Policy) -> Option<Change> {
    let writes = denial.writes() || denial.operation == "user-preference-write";
    let level = if writes { Access::ReadWrite } else { Access::ReadOnly };
    let setting = denial.setting;
    let mut policy = policy.clone();
    let value = match setting {
        Setting::Always => return None,
        Setting::DenyByDefault => return blocked_by_default(denial, &policy, level),
        Setting::CustomPath => return custom_path(denial, &policy, level),
        Setting::OtherAppData => {
            if let Some(folder) = settings_file(denial).or_else(|| data_folder(&denial.target)) {
                let mut rules = policy.files.custom.iter();
                let allowed = policy.sensitive.other_app_data
                    || rules.any(|rule| rule.path == folder && rule.access >= level);
                return (!allowed).then_some(Change::Path(folder, level));
            }
            (!policy.sensitive.other_app_data).then_some("allow")
        }
        // The log doesn't say whether the address was on this Mac.
        Setting::Network => (policy.permissions.network != Network::Full).then_some("full"),
        _ => match policy.access_mut(setting) {
            Some(access) => (*access < level).then(|| level.name()),
            None => (!*policy.switch_mut(setting)?).then_some("allow"),
        },
    };
    value.map(|value| Change::Set(setting, value))
}

/// Files are allowed one by one, because the folder around them could hold anything. In the user's
/// Library, it is the folder of one app.
fn blocked_by_default(denial: &Denial, policy: &Policy, level: Access) -> Option<Change> {
    if !policy.experimental.deny_by_default {
        return None;
    }
    if denial.is_file() {
        let target = library_folder(&denial.target);
        let target = target.unwrap_or_else(|| PathBuf::from(&denial.target));
        let mut rules = policy.files.custom.iter();
        let allowed = rules.any(|rule| target.starts_with(&rule.path) && rule.access >= level);
        // `/` would be the whole disk.
        let usable = target.parent().is_some() && !denial.target.contains(char::is_control);
        return (usable && !allowed).then_some(Change::Path(target, level));
    }
    let setting = policy::switch_for(&denial.operation, &denial.target)?;
    let on = *policy.clone().switch_mut(setting)?;
    (!on).then_some(Change::Set(setting, "allow"))
}

/// The folder in `~/Library`, or in its folders for logs and settings, that `target` is inside.
fn library_folder(target: &str) -> Option<PathBuf> {
    let mut parts = Path::new(target).components();
    let start: PathBuf = parts.by_ref().take(4).collect();
    if !start.starts_with("/Users") || !start.ends_with("Library") {
        return None;
    }
    let mut folder = start.join(parts.next()?);
    if folder.ends_with("Logs") || folder.ends_with("Preferences") {
        folder.push(parts.next()?);
    }
    Some(folder)
}

/// The file with the settings of one app, whether the app opened it or asked macOS for its contents.
fn settings_file(denial: &Denial) -> Option<PathBuf> {
    const FOLDER: &str = "/Library/Preferences/";
    let target = &denial.target;
    let path = if denial.operation.starts_with("user-preference-") {
        let plain = !target.is_empty() && !target.contains(|c: char| c == '/' || c.is_control());
        let home = std::env::home_dir().filter(|_| plain)?;
        home.join(&FOLDER[1..]).join(format!("{target}.plist"))
    } else {
        let name = &target[target.find(FOLDER)? + FOLDER.len()..];
        let name = name.strip_prefix("ByHost/").unwrap_or(name);
        if !name.ends_with(".plist") || name.contains(|c: char| c == '/' || c.is_control()) {
            return None;
        }
        PathBuf::from(target)
    };
    Some(path)
}

/// The folder of one app that `target` is in, such as `~/Library/Caches/Name`.
fn data_folder(target: &str) -> Option<PathBuf> {
    let (start, name) = DATA_FOLDERS.iter().find_map(|folder| {
        let start = target.find(&format!("/{folder}/"))? + folder.len() + 2;
        Some((start, target[start..].split('/').next()?))
    })?;
    // The name comes from the app and would end up in a command to copy.
    let plain = !name.is_empty() && !name.contains(char::is_control);
    plain.then(|| PathBuf::from(&target[..start + name.len()]))
}

/// Loosens the custom rule that caused the denial: the innermost one around the target.
fn custom_path(denial: &Denial, policy: &Policy, level: Access) -> Option<Change> {
    if !denial.is_file() {
        return None;
    }
    let target = Path::new(&denial.target);
    let rules = policy.files.custom.iter().filter_map(|rule| {
        let real = policy::resolve(&rule.path).ok()?;
        // Moving a parent of the folder is denied too, by the same rule.
        (target.starts_with(&real) || real.starts_with(target)).then_some((real, rule))
    });
    let (_, rule) = rules.max_by_key(|(real, _)| real.components().count())?;
    (rule.access < level).then(|| Change::Path(rule.path.clone(), level))
}

/// Entries that share an effect, a setting and a remedy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    /// `false` in learning mode, where nothing was stopped.
    pub blocked: bool,
    pub setting: Setting,
    pub change: Option<Change>,
    /// What was tried and how often, most frequent first.
    pub actions: Vec<(String, u32)>,
}

/// Groups entries for display. Real blocks come before those from learning mode.
pub fn group(denials: &[Denial], policy: &Policy) -> Vec<Group> {
    let mut groups: BTreeMap<_, BTreeMap<String, u32>> = BTreeMap::new();
    for denial in denials {
        let key = (!denial.blocked, denial.setting, suggestion(denial, policy));
        // Names come from the app, so control characters must not reach the screen.
        let action = denial.to_string().escape_debug().to_string();
        *groups.entry(key).or_default().entry(action).or_default() += denial.count;
    }
    let groups = groups.into_iter().map(|((learned, setting, change), actions)| {
        let mut actions: Vec<_> = actions.into_iter().collect();
        actions.sort_by_key(|&(_, count)| std::cmp::Reverse(count));
        Group { blocked: !learned, setting, change, actions }
    });
    groups.collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use policy::AppRef;

    fn denial(setting: Setting, operation: &str) -> Denial {
        Denial {
            time: "2026-12-28 07:53:11".into(),
            process: "app".into(),
            setting,
            operation: operation.into(),
            target: "/x/file".into(),
            blocked: true,
            count: 1,
        }
    }

    #[test]
    fn other_apps_data_is_suggested_folder_by_folder() {
        let app = AppRef { bundle_id: None, path: "/x/app".into() };
        let mut policy = Policy::new(app);
        let mut read = denial(Setting::OtherAppData, "file-read-data");
        read.target = "/Users/x/Library/Application Support/Other App/deep/file".into();
        let folder = PathBuf::from("/Users/x/Library/Application Support/Other App");
        let change = suggestion(&read, &policy).unwrap();
        assert_eq!(change, Change::Path(folder.clone(), Access::ReadOnly));
        change.apply(&mut policy);
        assert_eq!(suggestion(&read, &policy), None);
        read.operation = "file-write-data".into();
        assert_eq!(suggestion(&read, &policy), Some(Change::Path(folder, Access::ReadWrite)));
        read.operation = "file-read-data".into();
        read.target = "/Users/x/Library/Preferences/com.example.plist".into();
        let file = Change::Path(PathBuf::from(&read.target), Access::ReadOnly);
        assert_eq!(suggestion(&read, &policy), Some(file));
        read.operation = "user-preference-write".into();
        read.target = "com.example".into();
        let Some(Change::Path(file, Access::ReadWrite)) = suggestion(&read, &policy) else {
            panic!("only the settings of that app");
        };
        assert!(file.ends_with("Library/Preferences/com.example.plist"));
        // Listing the whole folder can't be allowed for one app.
        read.operation = "file-read-data".into();
        read.target = "/Users/x/Library/Application Support".into();
        let all = Change::Set(Setting::OtherAppData, "allow");
        assert_eq!(suggestion(&read, &policy), Some(all));
    }

    #[test]
    fn what_is_blocked_by_default_has_a_switch() {
        let mut policy = Policy::new(AppRef { bundle_id: None, path: "/x/app".into() });
        let suggest = |operation: &str, target: &str, policy: &Policy| {
            let mut entry = denial(Setting::DenyByDefault, operation);
            entry.target = target.into();
            suggestion(&entry, policy)
        };
        let service = "com.apple.windowserver.active";
        assert_eq!(suggest("mach-lookup", service, &policy), None, "the mode is off");
        policy.set_deny_by_default(true);
        for (operation, target, setting) in [
            ("mach-lookup", service, Setting::Windows),
            ("mach-lookup", "com.apple.hiservices-xpcservice (xpc)", Setting::Windows),
            ("mach-lookup", "com.apple.MenuBarAgent.systemservices", Setting::Windows),
            ("mach-lookup", "com.apple.MTLCompilerService (xpc)", Setting::Gpu),
            ("mach-lookup", "com.apple.audio.audiohald", Setting::Sound),
            ("mach-lookup", "com.apple.midiserver", Setting::Sound),
            ("mach-lookup", "com.example.other", Setting::SystemServices),
            ("iokit-open-user-client", "AGXDeviceUserClient", Setting::Gpu),
            ("iokit-open-service", "IOUSBHostDevice", Setting::Devices),
        ] {
            let change = Change::Set(setting, "allow");
            assert_eq!(suggest(operation, target, &policy), Some(change), "{target}");
        }
        let folder = Change::Path("/Users/x/Library/Logs/App".into(), Access::ReadOnly);
        let file = "/Users/x/Library/Logs/App/today/log";
        assert_eq!(suggest("file-read-data", file, &policy), Some(folder));
        let file = Change::Path("/Library/Logs/App/log".into(), Access::ReadOnly);
        assert_eq!(suggest("file-read-data", "/Library/Logs/App/log", &policy), Some(file));
        assert_eq!(suggest("nvram-set", "x", &policy), None);
        assert_eq!(suggest("file-read-data", "/", &policy), None, "never the whole disk");
    }

    #[test]
    fn suggestions_never_tighten_and_stop_once_applied() {
        let app = AppRef { bundle_id: None, path: "/x/app".into() };
        for setting in Setting::ALL {
            for operation in ["file-read-data", "file-write-data"] {
                let mut policy = Policy::new(app.clone());
                if policy.access_mut(setting).is_some() {
                    // An old entry must not turn a since loosened folder read-only.
                    assert_eq!(suggestion(&denial(setting, operation), &policy), None);
                    let access = policy.access_mut(setting).unwrap();
                    *access = Access::None;
                }
                if let Some(allowed) = policy.switch_mut(setting) {
                    *allowed = false;
                }
                policy.permissions.network = Network::Off;
                policy.set_deny_by_default(true);
                policy.set_path(Path::new("/x"), Some(Access::None));
                let suggested = suggestion(&denial(setting, operation), &policy);
                assert_eq!(suggested.is_none(), setting == Setting::Always, "{setting:?}");
                if let Some(change) = suggested {
                    change.apply(&mut policy);
                    assert_eq!(suggestion(&denial(setting, operation), &policy), None);
                }
            }
        }
    }
}
