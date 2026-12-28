//! Apps that sandbox themselves: macOS allows only one sandbox, so the user decides what gives.

use gpui::{AnyElement, Context, div, prelude::*, text};
use policy::{OwnSandbox, Policy};

use crate::controls::{button, on_click, row, section, segments};
use crate::main_window::{MainWindow, Page};
use crate::theme::Theme;

const TITLE: &str = "Its own sandbox";

/// What can be done about the app's own sandbox, best first.
fn choices(own: &apps::OwnSandbox, browser: bool) -> Vec<OwnSandbox> {
    let mut choices = Vec::new();
    if own.off.is_some() {
        choices.push(OwnSandbox::Off);
    }
    if !own.helpers.is_empty() {
        // A browser without its own sandbox is worse off than one that ignores some rules.
        choices.insert(if browser { 0 } else { choices.len() }, OwnSandbox::Helpers);
    }
    choices.push(OwnSandbox::Keep);
    choices
}

fn name(choice: OwnSandbox) -> &'static str {
    match choice {
        OwnSandbox::Off => "Turn off",
        OwnSandbox::Helpers => "Let helpers out",
        OwnSandbox::Keep => "Leave as is",
    }
}

fn detail(choice: OwnSandbox, browser: bool) -> &'static str {
    match choice {
        OwnSandbox::Off if browser => {
            "Not recommended for browsers: a malicious page could reach everything you allow"
        }
        OwnSandbox::Off => {
            "Your rules cover the whole app, but it is less protected from malicious web content"
        }
        OwnSandbox::Helpers => {
            "Its helpers ignore your rules, and the app can use them to get around the rules"
        }
        OwnSandbox::Keep => "Only works if the app doesn't use its own sandbox",
    }
}

impl MainWindow {
    /// Offers the ways to restrict an app that sandboxes itself.
    pub(crate) fn render_choices(
        &self,
        page: &Page,
        own: &apps::OwnSandbox,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let browser = page.app.browser;
        let rows = choices(own, browser).into_iter().map(|choice| {
            let entity = cx.entity();
            let id = format!("restrict-{}", name(choice).to_lowercase().replace(' ', "-"));
            let control = button(id.clone(), "Restrict", false, theme, {
                on_click(move |_, _, cx| entity.update(cx, |this, cx| this.restrict(choice, cx)))
            })
            .aria_label(format!("Restrict: {}", name(choice)));
            row(id, name(choice), detail(choice, browser), theme, control).into_any_element()
        });
        let rows = rows.collect();
        div()
            .flex()
            .flex_col()
            .gap_5()
            .child(text!(format!(
                "{} is not restricted. It sandboxes itself, and macOS allows only one sandbox.",
                page.app.name
            )))
            .child(section(TITLE, theme, rows))
            .into_any_element()
    }

    /// Changes the choice later on. Nothing for apps without a sandbox of their own.
    pub(crate) fn render_own_sandbox(
        &self,
        page: &Page,
        policy: &Policy,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let current = policy.permissions.own_sandbox;
        let own = page.own_sandbox.clone().flatten();
        if own.is_none() && current == OwnSandbox::Keep {
            return None;
        }
        let browser = page.app.browser;
        let mut choices = choices(&own.unwrap_or_default(), browser);
        // An update of the app may have removed the chosen way.
        if !choices.contains(&current) {
            choices.insert(0, current);
        }
        let names: Vec<_> = choices.iter().map(|&choice| name(choice)).collect();
        let selected = choices.iter().position(|&c| c == current).expect("just added");
        let entity = cx.entity();
        let control = segments("own-sandbox", TITLE, &names, selected, theme, |i| {
            let (entity, choice) = (entity.clone(), choices[i]);
            on_click(move |_, _, cx| {
                entity.update(cx, |this, cx| {
                    this.change(cx, |policy| policy.permissions.own_sandbox = choice);
                });
            })
        });
        let row = row("own-sandbox", TITLE, detail(current, browser), theme, control);
        Some(section("App", theme, vec![row.into_any_element()]).into_any_element())
    }
}
