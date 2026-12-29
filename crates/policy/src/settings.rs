//! Settings by name, as used on the command line, in the log and in the policy file.

use std::path::Path;

use serde::Deserialize;
use toml::Value;

use crate::{Access, CustomPath, Error, Policy, Result, Setting};

impl Policy {
    /// Changes the setting called `name`, such as `network` to `off`.
    pub fn set(&mut self, name: &str, value: &str) -> Result<()> {
        // Not a `Setting`, because it doesn't block anything.
        if name == "own-sandbox" {
            self.permissions.own_sandbox =
                parse(value).map_err(|e| Error::new(format!("{name}: {e}")))?;
            return Ok(());
        }
        if name == Setting::DenyByDefault.name() {
            let on = match value {
                "on" => true,
                "off" => false,
                _ => return Err(Error::new(format!("{name}: expected on or off, not {value}"))),
            };
            self.set_deny_by_default(on);
            return Ok(());
        }
        let setting = Setting::from_name(name)
            .filter(|s| !matches!(s, Setting::CustomPath | Setting::Always))
            .ok_or_else(|| Error::new(format!("{name}: unknown setting")))?;
        let result = match setting {
            Setting::Network => parse(value).map(|v| self.permissions.network = v),
            _ => {
                if let Some(access) = self.access_mut(setting) {
                    parse(value).map(|v| *access = v)
                } else {
                    let allowed =
                        self.switch_mut(setting).expect("every other setting is a switch");
                    switch(value).map(|v| *allowed = v)
                }
            }
        };
        result.map_err(|e| Error::new(format!("{name}: {e}")))
    }

    /// Turning it on lets apps show windows, because they can't start without. Command-line tools can.
    pub fn set_deny_by_default(&mut self, on: bool) {
        let experimental = &mut self.experimental;
        if on && !experimental.deny_by_default && self.app.bundle_id.is_some() {
            experimental.windows = true;
        }
        experimental.deny_by_default = on;
    }

    /// The level of a folder setting; `None` for other settings.
    pub fn access_mut(&mut self, setting: Setting) -> Option<&mut Access> {
        let files = &mut self.files;
        Some(match setting {
            Setting::Home => &mut files.home,
            Setting::Documents => &mut files.documents,
            Setting::Desktop => &mut files.desktop,
            Setting::Downloads => &mut files.downloads,
            Setting::Music => &mut files.music,
            Setting::Movies => &mut files.movies,
            Setting::Pictures => &mut files.pictures,
            Setting::CloudStorage => &mut files.cloud_storage,
            Setting::ExternalVolumes => &mut files.external_volumes,
            _ => return None,
        })
    }

    /// Whether an on/off setting allows its access; `None` for other settings.
    pub fn switch_mut(&mut self, setting: Setting) -> Option<&mut bool> {
        let (permissions, sensitive) = (&mut self.permissions, &mut self.sensitive);
        let experimental = &mut self.experimental;
        Some(match setting {
            Setting::Ssh => &mut sensitive.ssh,
            Setting::Gnupg => &mut sensitive.gnupg,
            Setting::Keychains => &mut sensitive.keychains,
            Setting::BrowserProfiles => &mut sensitive.browser_profiles,
            Setting::Clipboard => &mut sensitive.clipboard,
            Setting::IdentifyMac => &mut sensitive.identify_mac,
            Setting::OtherAppData => &mut sensitive.other_app_data,
            Setting::OpenOtherApps => &mut permissions.open_other_apps,
            Setting::ControlOtherApps => &mut permissions.control_other_apps,
            Setting::BackgroundHelpers => &mut permissions.background_helpers,
            Setting::RunAtLogin => &mut permissions.run_at_login,
            Setting::ChangeItself => &mut permissions.change_itself,
            Setting::ChangeInstalledApps => &mut permissions.change_installed_apps,
            Setting::LeaveSandbox => &mut permissions.leave_sandbox,
            Setting::Windows => &mut experimental.windows,
            Setting::Gpu => &mut experimental.gpu,
            Setting::Sound => &mut experimental.sound,
            Setting::Devices => &mut experimental.devices,
            Setting::SystemServices => &mut experimental.system_services,
            _ => return None,
        })
    }

    /// Makes the whole disk read-only, except for what is blocked completely. Changes through other
    /// apps are blocked too.
    ///
    /// `/dev` stays writable: nearly every tool needs `/dev/null` or the terminal.
    pub fn make_read_only(&mut self, home: &Path) {
        for setting in Setting::ALL {
            if let Some(access) = self.access_mut(setting) {
                *access = Access::ReadOnly.min(*access);
            }
        }
        self.permissions.control_other_apps = false;
        self.set_path(Path::new("/"), Some(Access::ReadOnly));
        // Not part of the home folder setting.
        self.set_path(&home.join("Library"), Some(Access::ReadOnly));
        self.set_path(Path::new("/dev"), Some(Access::ReadWrite));
    }

    /// Sets the level of one file or folder. `None` drops its rule; returns whether there was one.
    ///
    /// The path should be resolved: a rule that allows something through a link is refused later.
    pub fn set_path(&mut self, path: &Path, access: Option<Access>) -> bool {
        let custom = &mut self.files.custom;
        let existing = custom.iter().position(|c| c.path == path);
        match (existing, access) {
            (Some(i), Some(access)) => custom[i].access = access,
            (Some(i), None) => drop(custom.remove(i)),
            (None, Some(access)) => custom.push(CustomPath { path: path.to_owned(), access }),
            (None, None) => {}
        }
        existing.is_some()
    }
}

impl Access {
    pub const ALL: [Access; 3] = [Access::None, Access::ReadOnly, Access::ReadWrite];

    pub fn name(self) -> &'static str {
        match self {
            Access::None => "none",
            Access::ReadOnly => "read-only",
            Access::ReadWrite => "read-write",
        }
    }

    pub fn from_name(name: &str) -> Result<Access> {
        parse(name).map_err(Error::new)
    }
}

/// Parses a value the way the policy file does, so both accept the same words.
fn parse<T: for<'de> Deserialize<'de>>(value: &str) -> std::result::Result<T, String> {
    Value::String(value.to_owned()).try_into().map_err(|e: toml::de::Error| e.message().to_owned())
}

fn switch(value: &str) -> std::result::Result<bool, String> {
    match value {
        "allow" => Ok(true),
        "block" => Ok(false),
        _ => Err(format!("expected allow or block, not {value}")),
    }
}
