use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use toml::{Table, Value};

use crate::{Error, Result};

const VERSION: u32 = 4;

/// Everything stored about one app.
///
/// A missing setting is an error, or blocked if older versions didn't have it, so a damaged file can't
/// silently loosen a policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    version: u32,
    pub app: AppRef,
    pub permissions: Permissions,
    pub sensitive: Sensitive,
    pub files: Files,
    /// Missing in older policies, which had none of it.
    #[serde(default)]
    pub experimental: Experimental,
    /// Appended to the generated profile, where it can loosen the settings above. To override a
    /// generated rule it must name the same operation and a path; see `docs/findings.md`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_sbpl: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppRef {
    /// Absent for command-line tools.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    /// The `.app` bundle, or the executable of a command-line tool.
    pub path: PathBuf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Permissions {
    pub network: Network,
    /// Launch Services, tmux and Docker. What they start runs without any of these restrictions.
    pub open_other_apps: bool,
    /// Apple Events, and signals to other processes.
    pub control_other_apps: bool,
    /// XPC services inside the app's own bundle, which macOS starts outside the sandbox.
    pub background_helpers: bool,
    /// Launch agents and shell startup files.
    pub run_at_login: bool,
    /// Its own bundle or program. A changed app runs its changes without restrictions when opened from
    /// Finder.
    pub change_itself: bool,
    /// Program folders such as `/Applications`.
    pub change_installed_apps: bool,
    /// Programs that macOS only runs outside a sandbox, such as `login` and `sudo`, other terminals,
    /// and mounting disks. Newer than the rest; policies without it keep it blocked.
    #[serde(default)]
    pub leave_sandbox: bool,
    /// Newer than the rest, too.
    #[serde(default)]
    pub own_sandbox: OwnSandbox,
}

/// Blocks everything that no setting allows, instead of allowing what no setting blocks. The other
/// fields only matter then.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Experimental {
    pub deny_by_default: bool,
    #[serde(default)]
    pub windows: bool,
    #[serde(default)]
    pub gpu: bool,
    #[serde(default)]
    pub sound: bool,
    /// Hardware other than the GPU.
    #[serde(default)]
    pub devices: bool,
    /// Every service of macOS and of other apps, except those that other settings block.
    #[serde(default)]
    pub system_services: bool,
}

/// `true` means the app may use the location.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sensitive {
    /// Keys, configuration, and the agent that signs with loaded keys.
    pub ssh: bool,
    pub gnupg: bool,
    /// Keychain files only; asking macOS for a keychain item is unaffected.
    pub keychains: bool,
    pub browser_profiles: bool,
    /// What other apps keep in the user's Library, including browsers that `browser_profiles`
    /// doesn't know, and their settings. The app's own are recognised by name. Apple's settings stay
    /// readable, because many apps need them.
    pub other_app_data: bool,
    /// Copy, paste, and drag and drop; macOS has one service for all of them.
    pub clipboard: bool,
    /// Serial numbers and other permanent IDs of the hardware. Licenses are often tied to them.
    pub identify_mac: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Files {
    /// The home folder except `~/Library`, see [`Sensitive::other_app_data`].
    pub home: Access,
    pub documents: Access,
    pub desktop: Access,
    pub downloads: Access,
    pub music: Access,
    pub movies: Access,
    pub pictures: Access,
    /// iCloud Drive, and services such as Dropbox that show up in Finder.
    pub cloud_storage: Access,
    pub external_volumes: Access,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom: Vec<CustomPath>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomPath {
    pub path: PathBuf,
    pub access: Access,
}

/// Ordered from strictest to loosest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Access {
    None,
    ReadOnly,
    ReadWrite,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Network {
    Off,
    /// Only connections within this Mac. Seatbelt can't filter by domain or by local network.
    ThisMac,
    Full,
}

/// What to do about the sandbox an app sets up for itself. macOS refuses to combine it with ours.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OwnSandbox {
    /// Nothing. Right for apps without one; others usually don't work.
    #[default]
    Keep,
    /// Start the app with its sandbox turned off. All of it stays inside ours.
    Off,
    /// Start its helpers outside our sandbox, so they can set up their own. **None of the rules apply
    /// to them**, and the app can use them to get around its rules.
    Helpers,
}

/// The part of a policy that a generated rule comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Setting {
    Home,
    Documents,
    Desktop,
    Downloads,
    Music,
    Movies,
    Pictures,
    CloudStorage,
    ExternalVolumes,
    CustomPath,
    Ssh,
    Gnupg,
    Keychains,
    BrowserProfiles,
    OtherAppData,
    Clipboard,
    IdentifyMac,
    Network,
    OpenOtherApps,
    ControlOtherApps,
    BackgroundHelpers,
    RunAtLogin,
    ChangeItself,
    ChangeInstalledApps,
    LeaveSandbox,
    Windows,
    Gpu,
    Sound,
    Devices,
    SystemServices,
    /// Blocked because nothing allows it, see [`Experimental`].
    DenyByDefault,
    /// Blocked whatever the policy says.
    Always,
}

impl Setting {
    pub const ALL: [Setting; 32] = [
        Setting::Home,
        Setting::Documents,
        Setting::Desktop,
        Setting::Downloads,
        Setting::Music,
        Setting::Movies,
        Setting::Pictures,
        Setting::CloudStorage,
        Setting::ExternalVolumes,
        Setting::CustomPath,
        Setting::Ssh,
        Setting::Gnupg,
        Setting::Keychains,
        Setting::BrowserProfiles,
        Setting::OtherAppData,
        Setting::Clipboard,
        Setting::IdentifyMac,
        Setting::Network,
        Setting::OpenOtherApps,
        Setting::ControlOtherApps,
        Setting::BackgroundHelpers,
        Setting::RunAtLogin,
        Setting::ChangeItself,
        Setting::ChangeInstalledApps,
        Setting::LeaveSandbox,
        Setting::Windows,
        Setting::Gpu,
        Setting::Sound,
        Setting::Devices,
        Setting::SystemServices,
        Setting::DenyByDefault,
        Setting::Always,
    ];

    /// The name used on the command line and in log entries.
    pub fn name(self) -> &'static str {
        match self {
            Setting::Home => "home",
            Setting::Documents => "documents",
            Setting::Desktop => "desktop",
            Setting::Downloads => "downloads",
            Setting::Music => "music",
            Setting::Movies => "movies",
            Setting::Pictures => "pictures",
            Setting::CloudStorage => "cloud-storage",
            Setting::ExternalVolumes => "external-volumes",
            Setting::CustomPath => "path",
            Setting::Ssh => "ssh",
            Setting::Gnupg => "gnupg",
            Setting::Keychains => "keychains",
            Setting::BrowserProfiles => "browser-profiles",
            Setting::OtherAppData => "other-app-data",
            Setting::Clipboard => "clipboard",
            Setting::IdentifyMac => "identify-mac",
            Setting::Network => "network",
            Setting::OpenOtherApps => "open-other-apps",
            Setting::ControlOtherApps => "control-other-apps",
            Setting::BackgroundHelpers => "background-helpers",
            Setting::RunAtLogin => "run-at-login",
            Setting::ChangeItself => "change-itself",
            Setting::ChangeInstalledApps => "change-installed-apps",
            Setting::LeaveSandbox => "leave-sandbox",
            Setting::Windows => "windows",
            Setting::Gpu => "gpu",
            Setting::Sound => "sound",
            Setting::Devices => "devices",
            Setting::SystemServices => "system-services",
            Setting::DenyByDefault => "deny-by-default",
            Setting::Always => "always",
        }
    }

    pub fn from_name(name: &str) -> Option<Setting> {
        Setting::ALL.into_iter().find(|setting| setting.name() == name)
    }
}

impl AppRef {
    /// Identifies the app in file names and log entries. The start is readable; the hash separates
    /// copies at different paths.
    pub fn key(&self) -> String {
        let name = match &self.bundle_id {
            Some(id) => id.clone(),
            None => self.path.file_name().unwrap_or_default().to_string_lossy().into_owned(),
        };
        let safe: String = name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || "-_.".contains(c) { c } else { '_' })
            .collect();
        format!("{safe}-{:016x}", fnv1a(self.path.as_os_str().as_bytes()))
    }

    /// Starts the marker in every log entry about this app; a [`Setting`] name follows.
    pub fn log_tag(&self) -> String {
        format!("buckle:{}:", self.key())
    }
}

/// Each brings a policy file to the next version, starting with version 1.
const UPGRADES: [fn(&mut Table); 3] = [upgrade_from_1, upgrade_from_2, upgrade_from_3];

/// Adds what version 1 didn't have. The new folders used to follow the home folder. Other apps' data was
/// always allowed, and stays so: blocking it could break an app that works.
fn upgrade_from_1(table: &mut Table) {
    if let Some(Value::Table(files)) = table.get_mut("files")
        && let Some(home) = files.get("home").cloned()
    {
        for name in ["music", "movies", "pictures", "cloud_storage"] {
            files.entry(name).or_insert_with(|| home.clone());
        }
    }
    if let Some(Value::Table(sensitive)) = table.get_mut("sensitive") {
        sensitive.entry("other_app_data").or_insert(Value::Boolean(true));
    }
}

/// Adds what version 2 didn't have. Changing itself used to be part of changing other apps.
fn upgrade_from_2(table: &mut Table) {
    if let Some(Value::Table(permissions)) = table.get_mut("permissions")
        && let Some(other) = permissions.get("change_other_apps").cloned()
    {
        permissions.entry("change_itself").or_insert(other);
    }
}

/// Adds what version 3 didn't have and always allowed. Changing other apps also covered their settings,
/// now part of their data, and signals, now part of controlling them.
fn upgrade_from_3(table: &mut Table) {
    if let Some(Value::Table(sensitive)) = table.get_mut("sensitive") {
        for name in ["clipboard", "identify_mac"] {
            sensitive.entry(name).or_insert(Value::Boolean(true));
        }
    }
    if let Some(Value::Table(permissions)) = table.get_mut("permissions")
        && let Some(change) = permissions.remove("change_other_apps")
    {
        permissions.insert("change_installed_apps".into(), change);
    }
}

/// Stable across releases, unlike the standard library's hasher.
fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, &byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

impl Policy {
    /// The starting point for an app: sensitive locations and ways out of the sandbox are blocked,
    /// everything else is allowed.
    pub fn new(app: AppRef) -> Self {
        Policy {
            version: VERSION,
            app,
            permissions: Permissions {
                network: Network::Full,
                open_other_apps: false,
                control_other_apps: false,
                background_helpers: false,
                run_at_login: false,
                change_itself: false,
                change_installed_apps: false,
                leave_sandbox: false,
                own_sandbox: OwnSandbox::Keep,
            },
            sensitive: Sensitive {
                ssh: false,
                gnupg: false,
                keychains: false,
                browser_profiles: false,
                other_app_data: false,
                clipboard: true,
                identify_mac: true,
            },
            files: Files {
                home: Access::ReadWrite,
                documents: Access::ReadWrite,
                desktop: Access::ReadWrite,
                downloads: Access::ReadWrite,
                music: Access::ReadWrite,
                movies: Access::ReadWrite,
                pictures: Access::ReadWrite,
                cloud_storage: Access::ReadWrite,
                external_volumes: Access::ReadWrite,
                custom: Vec::new(),
            },
            experimental: Experimental::default(),
            raw_sbpl: None,
        }
    }

    pub fn from_toml(text: &str) -> Result<Self> {
        let mut table: Table = toml::from_str(text).map_err(|e| Error::new(e.to_string()))?;
        if let Some(version @ 1..=3) = table.get("version").and_then(Value::as_integer) {
            for upgrade in &UPGRADES[version as usize - 1..] {
                upgrade(&mut table);
            }
            table.insert("version".into(), VERSION.into());
        }
        let policy: Policy =
            table.try_into().map_err(|e: toml::de::Error| Error::new(e.to_string()))?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn to_toml(&self) -> Result<String> {
        self.validate()?;
        toml::to_string_pretty(self).map_err(|e| Error::new(e.to_string()))
    }

    fn validate(&self) -> Result<()> {
        if self.version != VERSION {
            return Err(Error::new(format!(
                "policy version {} is not supported; expected {VERSION}",
                self.version
            )));
        }
        if !self.app.path.is_absolute() {
            return Err(Error::new("app path must be absolute"));
        }
        for custom in &self.files.custom {
            if !custom.path.is_absolute() {
                return Err(Error::new(format!(
                    "custom path {} must be absolute",
                    custom.path.display()
                )));
            }
        }
        Ok(())
    }
}
