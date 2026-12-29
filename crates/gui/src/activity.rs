use std::path::Path;

use denials::{Change, Group};
use gpui::{AnyElement, Context, FontWeight, Role, SharedString, div, prelude::*, text};
use policy::{Access, Setting};

use crate::controls::{button, on_click, segments};
use crate::main_window::{MainWindow, Page, Period};
use crate::theme::Theme;

/// Targets listed per group before the rest is only counted.
const SHOWN: usize = 8;

impl MainWindow {
    pub(crate) fn render_activity(
        &self,
        page: &Page,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let entity = cx.entity();
        let periods = [Period::Hour, Period::Day];
        let selected = periods.iter().position(|&p| p == self.period).expect("all listed");
        let period = segments("period", "Period", &["Last hour", "Last day"], selected, theme, {
            let entity = entity.clone();
            move |i| {
                let entity = entity.clone();
                on_click(move |_, _, cx| {
                    entity.update(cx, |this, cx| this.set_period(periods[i], cx));
                })
            }
        });
        let empty = match page.reading {
            true => "Reading the log…",
            false => "Nothing recorded",
        };
        let groups = page.groups.iter().enumerate();
        let groups: Vec<_> = groups.map(|(i, g)| self.render_group(i, g, theme, cx)).collect();
        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(div().flex().items_center().justify_between().gap_4().child(period).when(
                page.app.bundle_id.is_some() && !page.busy,
                |el| {
                    el.child(button("learn", "Run in Learning Mode…", false, theme, {
                        on_click(move |_, window, cx| {
                            entity.update(cx, |this, cx| this.ask_to_learn(window, cx));
                        })
                    }))
                },
            ))
            .when(groups.is_empty(), |el| {
                el.child(div().text_color(theme.secondary).child(text!(empty)))
            })
            .children(groups)
            .child(
                div()
                    .text_xs()
                    .text_color(theme.secondary)
                    .child(text!("macOS drops some entries when an app does a lot at once.")),
            )
            .into_any_element()
    }

    fn render_group(
        &self,
        i: usize,
        group: &Group,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let effect = if group.blocked { "Blocked" } else { "Would be blocked" };
        let title = SharedString::from(format!("{effect}: {}", title(group.setting)));
        let more = group.actions.len().saturating_sub(SHOWN);
        let actions = group.actions.iter().take(SHOWN).enumerate().map(|(i, (action, count))| {
            div()
                .id(("action", i))
                .flex()
                .gap_3()
                .text_xs()
                .child(div().flex_1().min_w_0().child(text!(id = "action", action.clone())))
                .child(
                    div()
                        .flex_none()
                        .text_color(theme.secondary)
                        .child(text!(id = "count", format!("{count}×"))),
                )
        });
        let remedy = match &group.change {
            Some(change) => {
                let entity = cx.entity();
                let edit = change.clone();
                button(format!("allow-{}", group.setting.name()), label(change), false, theme, {
                    on_click(move |_, _, cx| {
                        entity.update(cx, |this, cx| this.change(cx, |policy| edit.apply(policy)));
                    })
                })
                .into_any_element()
            }
            None => {
                let note = match group.setting {
                    Setting::Always => "Always blocked",
                    Setting::DenyByDefault => "Allowed now, or no setting for it",
                    _ => "Allowed now",
                };
                div().text_xs().text_color(theme.secondary).child(text!(note)).into_any_element()
            }
        };
        div()
            .id(("group", i))
            .role(Role::Group)
            .aria_label(title.clone())
            .flex()
            .flex_col()
            .gap_2()
            .px_4()
            .py_3()
            .rounded_xl()
            .shadow_xs()
            .bg(theme.card)
            .border_1()
            .border_color(theme.border)
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(text!(title)),
                    )
                    .child(remedy),
            )
            .children(actions)
            .when(more > 0, |el| {
                el.child(
                    div()
                        .text_xs()
                        .text_color(theme.secondary)
                        .child(text!(format!("and {more} more"))),
                )
            })
            .into_any_element()
    }
}

/// What a setting is about, as a heading for blocked actions.
fn title(setting: Setting) -> &'static str {
    match setting {
        Setting::Home => "home folder",
        Setting::Documents => "Documents",
        Setting::Desktop => "Desktop",
        Setting::Downloads => "Downloads",
        Setting::Music => "Music",
        Setting::Movies => "Movies",
        Setting::Pictures => "Pictures",
        Setting::CloudStorage => "cloud storage",
        Setting::ExternalVolumes => "other disks",
        Setting::CustomPath => "a file or folder you added",
        Setting::Ssh => "SSH keys",
        Setting::Gnupg => "GnuPG keys",
        Setting::Keychains => "keychain files",
        Setting::BrowserProfiles => "browser data",
        Setting::Clipboard => "clipboard",
        Setting::IdentifyMac => "identifying this Mac",
        Setting::OtherAppData => "other apps' data and settings",
        Setting::Network => "network",
        Setting::OpenOtherApps => "opening other apps",
        Setting::ControlOtherApps => "controlling or quitting other apps",
        Setting::BackgroundHelpers => "its background helpers",
        Setting::RunAtLogin => "running at login",
        Setting::ChangeItself => "changing itself",
        Setting::ChangeInstalledApps => "changing installed apps",
        Setting::LeaveSandbox => "leaving the sandbox",
        Setting::Windows => "showing windows",
        Setting::Gpu => "the GPU",
        Setting::Sound => "sound",
        Setting::Devices => "other hardware",
        Setting::SystemServices => "system services",
        Setting::DenyByDefault => "blocked by default",
        Setting::Always => "changing buckle or its rules",
    }
}

/// Says exactly how much a click allows, which is often more than the one blocked action.
fn label(change: &Change) -> String {
    let access = |access: Access| match access {
        Access::ReadWrite => "Read & Write",
        _ => "Reading",
    };
    match change {
        Change::Set(Setting::Network, _) => "Allow Full Network".into(),
        Change::Set(Setting::LeaveSandbox, _) => "Allow Leaving the Sandbox".into(),
        Change::Set(Setting::Windows, _) => "Allow Windows".into(),
        Change::Set(Setting::Gpu, _) => "Allow GPU".into(),
        Change::Set(Setting::Sound, _) => "Allow Sound".into(),
        Change::Set(Setting::Devices, _) => "Allow Other Hardware".into(),
        Change::Set(Setting::SystemServices, _) => "Allow All System Services".into(),
        Change::Set(setting, value) => match Access::from_name(value) {
            Ok(level) => format!("Allow {} in {}", access(level), place(*setting)),
            Err(_) => "Allow This".into(),
        },
        Change::Path(path, level) => {
            let name = path.file_name().map_or(path.as_path(), Path::new).display();
            format!("Allow {} in {name}", access(*level))
        }
    }
}

fn place(setting: Setting) -> &'static str {
    match setting {
        Setting::Home => "All of Home",
        Setting::ExternalVolumes => "Other Disks",
        Setting::CloudStorage => "Cloud Storage",
        other => title(other),
    }
}
