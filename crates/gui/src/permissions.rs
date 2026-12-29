use gpui::{AnyElement, Context, div, prelude::*, text};
use policy::{Access, Network, Policy, Setting};

use crate::controls::{button, on_click, row, section, segments, switch};
use crate::main_window::{MainWindow, Page};
use crate::theme::Theme;

const FOLDERS: [(Setting, &str, &str); 9] = [
    (Setting::Home, "Home folder", "Except Library"),
    (Setting::Documents, "Documents", ""),
    (Setting::Desktop, "Desktop", ""),
    (Setting::Downloads, "Downloads", ""),
    (Setting::Music, "Music", ""),
    (Setting::Movies, "Movies", ""),
    (Setting::Pictures, "Pictures", ""),
    (Setting::CloudStorage, "Cloud storage", "iCloud Drive and others"),
    (Setting::ExternalVolumes, "Other disks", ""),
];

const PRIVATE: [(Setting, &str, &str); 5] = [
    (Setting::Ssh, "SSH keys", ""),
    (Setting::Gnupg, "GnuPG keys", ""),
    (Setting::Keychains, "Keychain files", "Apps can still ask macOS for keychain items"),
    (Setting::Clipboard, "Clipboard", "Also covers drag and drop"),
    (
        Setting::IdentifyMac,
        "Identify this Mac",
        "Serial numbers and hardware IDs. Some licenses need them",
    ),
];

const OTHER_APPS: [(Setting, &str, &str); 5] = [
    (Setting::OtherAppData, "Data and settings", ""),
    (
        Setting::BrowserProfiles,
        "Browser data",
        "Safari, Chrome, Firefox and 7 others. Unlisted browsers count as other apps",
    ),
    (Setting::OpenOtherApps, "Open apps and links", "They run without restrictions"),
    (Setting::ControlOtherApps, "Control and quit", ""),
    (Setting::ChangeInstalledApps, "Change installed apps", ""),
];

const THIS_APP: [(Setting, &str, &str); 4] = [
    (Setting::ChangeItself, "Change itself", "Some apps need this to update"),
    (Setting::BackgroundHelpers, "Background helpers", "They run without restrictions"),
    (Setting::RunAtLogin, "Run at login", ""),
    (
        Setting::LeaveSandbox,
        "Leave the sandbox",
        "Terminals need this for login and sudo. Their shell then runs without restrictions",
    ),
];

const EXPERIMENTAL: [(Setting, &str, &str); 5] = [
    (Setting::Windows, "Windows", "Nearly every app needs this"),
    (Setting::Gpu, "GPU", ""),
    (Setting::Sound, "Sound", "And MIDI"),
    (Setting::Devices, "Other hardware", ""),
    (
        Setting::SystemServices,
        "All system services",
        "Including those of other apps, except what is blocked above",
    ),
];

const LEVELS: [&str; 3] = ["Blocked", "Read only", "Read & write"];
const NETWORK: [(Network, &str); 3] =
    [(Network::Off, "Off"), (Network::ThisMac, "This Mac"), (Network::Full, "Full")];

impl MainWindow {
    pub(crate) fn render_permissions(
        &self,
        page: &Page,
        policy: &Policy,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let mut current = policy.clone();
        let mut files = Vec::new();
        for (setting, title, detail) in FOLDERS {
            let access = *current.access_mut(setting).expect("a folder setting");
            files.push(self.level_row(setting.name(), title, detail, access, theme, cx, {
                move |policy, access| {
                    *policy.access_mut(setting).expect("a folder setting") = access;
                }
            }));
        }
        for (i, custom) in policy.files.custom.iter().enumerate() {
            files.push(self.custom_row(i, custom, theme, cx));
        }
        let entity = cx.entity();
        files.push(
            div()
                .flex()
                .px_4()
                .py_2()
                .child(button("add-path", "Add File or Folder…", false, theme, {
                    on_click(move |_, _, cx| entity.update(cx, |this, cx| this.add_paths(cx)))
                }))
                .into_any_element(),
        );

        let network = {
            let entity = cx.entity();
            let selected = NETWORK.iter().position(|&(n, _)| n == policy.permissions.network);
            let control = segments(
                "network",
                "Network",
                &NETWORK.map(|(_, name)| name),
                selected.expect("all levels listed"),
                theme,
                |i| {
                    let entity = entity.clone();
                    on_click(move |_, _, cx| {
                        entity.update(cx, |this, cx| {
                            this.change(cx, |policy| policy.permissions.network = NETWORK[i].0);
                        });
                    })
                },
            );
            row("network", "Network", "", theme, control).into_any_element()
        };
        let mut switches = |settings: &[(Setting, &'static str, &'static str)]| {
            let rows = settings.iter().map(|&(setting, title, detail)| {
                let on = *current.switch_mut(setting).expect("a switch");
                let entity = cx.entity();
                let control = switch(setting.name(), title, on, theme, {
                    on_click(move |_, _, cx| {
                        entity.update(cx, |this, cx| {
                            this.change(cx, |policy| {
                                *policy.switch_mut(setting).expect("a switch") = !on;
                            });
                        });
                    })
                });
                let detail = match (setting, &page.own_data) {
                    (Setting::OtherAppData, Some(own)) if own.is_empty() => {
                        "Found no folders of its own".into()
                    }
                    (Setting::OtherAppData, Some(own)) => format!("Its own: {}", own.join(", ")),
                    _ => detail.to_owned(),
                };
                row(setting.name(), title, detail, theme, control).into_any_element()
            });
            rows.collect::<Vec<_>>()
        };
        let private = switches(&PRIVATE);
        let other_apps = switches(&OTHER_APPS);
        let mut this_app = vec![network];
        this_app.extend(switches(&THIS_APP));
        let deny_switches = switches(&EXPERIMENTAL);

        let on = policy.experimental.deny_by_default;
        let mut experimental = vec![{
            let entity = cx.entity();
            let control = switch("deny-by-default", "Deny by default", on, theme, {
                on_click(move |_, _, cx| {
                    entity.update(cx, |this, cx| {
                        this.change(cx, |policy| policy.set_deny_by_default(!on));
                    });
                })
            });
            let detail = "Blocks everything that isn't allowed here. Many apps won't work";
            row("deny-by-default", "Deny by default", detail, theme, control).into_any_element()
        }];
        if on {
            experimental.extend(deny_switches);
        }

        let own_sandbox = self.render_own_sandbox(page, policy, theme, cx);
        let entity = cx.entity();
        div()
            .flex()
            .flex_col()
            .gap_5()
            .children(own_sandbox)
            .child(section("Files and folders", theme, files))
            .child(section("Private data", theme, private))
            .child(section("Other apps", theme, other_apps))
            .child(section("This app", theme, this_app))
            .child(section("Experimental", theme, experimental))
            .child(div().text_xs().text_color(theme.secondary).child(text!(
                "Camera, microphone, screen recording and similar permissions are in System Settings."
            )))
            .child(div().flex().child(button(
                "remove",
                "Remove All Restrictions…",
                false,
                theme,
                on_click(move |_, window, cx| {
                    entity.update(cx, |this, cx| this.ask_to_remove(window, cx));
                }),
            )))
            .into_any_element()
    }

    #[allow(clippy::too_many_arguments)]
    fn level_row(
        &self,
        id: &str,
        title: &'static str,
        detail: &'static str,
        access: Access,
        theme: Theme,
        cx: &mut Context<Self>,
        set: impl Fn(&mut Policy, Access) + Copy + 'static,
    ) -> AnyElement {
        let control = self.level(id, title, access, theme, cx, set);
        row(id.to_owned(), title, detail, theme, control).into_any_element()
    }

    fn level(
        &self,
        id: &str,
        label: impl Into<gpui::SharedString>,
        access: Access,
        theme: Theme,
        cx: &mut Context<Self>,
        set: impl Fn(&mut Policy, Access) + Clone + 'static,
    ) -> AnyElement {
        let entity = cx.entity();
        let selected = Access::ALL.iter().position(|&a| a == access).expect("all levels listed");
        segments(id, label, &LEVELS, selected, theme, |i| {
            let (entity, set) = (entity.clone(), set.clone());
            on_click(move |_, _, cx| {
                entity.update(cx, |this, cx| this.change(cx, |p| set(p, Access::ALL[i])));
            })
        })
        .into_any_element()
    }

    fn custom_row(
        &self,
        i: usize,
        custom: &policy::CustomPath,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let path = custom.path.clone();
        let shown = path.display().to_string();
        let id = format!("custom-{i}");
        let level = self.level(&id, shown.clone(), custom.access, theme, cx, {
            let path = path.clone();
            move |policy, access| {
                policy.set_path(&path, Some(access));
            }
        });
        let entity = cx.entity();
        let remove = button(format!("remove-{i}"), "Remove", false, theme, {
            on_click(move |_, _, cx| {
                entity.update(cx, |this, cx| {
                    this.change(cx, |policy| {
                        policy.set_path(&path, None);
                    });
                });
            })
        })
        .aria_label(format!("Remove the rule for {shown}"));
        let controls = div().flex().flex_none().gap_2().child(level).child(remove);
        row(id, shown, "", theme, controls).into_any_element()
    }
}
