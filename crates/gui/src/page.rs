//! The window's layout and the part around the tabs.

use std::sync::Arc;

use apps::Verdict;
use gpui::{
    AnyElement, Context, Focusable, Image, Pixels, Role, ScrollHandle, Window, div, img,
    prelude::*, px, text,
};
use manager::State;
use policy::{Mode, OwnSandbox};

use crate::controls::{button, heading, on_click, scroll_bar, segments};
use crate::main_window::{Loaded, MainWindow, Page, Tab};
use crate::theme::Theme;
use crate::{CloseWindow, FocusNext, FocusPrevious, Launch, Search};

/// Room at the top for the window's own buttons, which are drawn over the content.
pub(crate) const TITLE_BAR: Pixels = px(40.);

impl Render for MainWindow {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = Theme::of(window);
        div()
            .id("window")
            .size_full()
            .flex()
            .text_sm()
            .bg(theme.background)
            .text_color(theme.text)
            .on_action(cx.listener(|_, _: &FocusNext, window, cx| window.focus_next(cx)))
            .on_action(cx.listener(|_, _: &FocusPrevious, window, cx| window.focus_prev(cx)))
            .on_action(cx.listener(|_, _: &CloseWindow, window, _| window.remove_window()))
            .on_action(cx.listener(|this, _: &Launch, _, cx| this.launch(Mode::Enforce, cx)))
            .on_action(cx.listener(|this, _: &Search, window, cx| {
                window.focus(&this.search.focus_handle(cx), cx);
            }))
            .child(self.render_sidebar(theme, cx))
            .child(self.render_page(theme, cx))
    }
}

impl MainWindow {
    fn render_page(&self, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let column = div().flex_1().min_w_0().h_full().flex().flex_col();
        let Some(page) = &self.page else {
            let hint = if self.loading { "Looking for apps…" } else { "Select an app" };
            return column
                .items_center()
                .justify_center()
                .gap_2()
                .text_color(theme.secondary)
                .child(text!(hint))
                .children(self.render_notice(theme, cx))
                .into_any_element();
        };
        let body = match &page.policy {
            _ if page.app.compatibility.verdict == Verdict::Unsupported => {
                self.render_unsupported(page, theme)
            }
            Loaded::Loading => div().into_any_element(),
            Loaded::Free => match &page.own_sandbox {
                None => div().into_any_element(),
                Some(None) => self.render_free(page, theme, cx),
                Some(Some(own)) => self.render_choices(page, own, theme, cx),
            },
            Loaded::Damaged(reason) => self.render_damaged(reason, theme, cx),
            Loaded::Policy(policy) => match self.tab {
                Tab::Permissions => self.render_permissions(page, policy, theme, cx),
                Tab::Activity => self.render_activity(page, theme, cx),
                Tab::Advanced => self.render_advanced(page, policy, theme, cx),
            },
        };
        let tabs = page.policy().is_some().then(|| {
            let tabs = [Tab::Permissions, Tab::Activity, Tab::Advanced];
            let selected = tabs.iter().position(|&tab| tab == self.tab).expect("all tabs listed");
            let entity = cx.entity();
            segments(
                "tab",
                "View",
                &["Permissions", "Activity", "Advanced"],
                selected,
                theme,
                |i| {
                    let entity = entity.clone();
                    on_click(move |_, _, cx| {
                        entity.update(cx, |this, cx| {
                            this.tab = tabs[i];
                            this.page_scroll = ScrollHandle::new();
                            cx.notify();
                        });
                    })
                },
            )
        });
        column
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_none()
                    .gap_3()
                    .px_6()
                    .pt(TITLE_BAR)
                    .pb_3()
                    .border_b_1()
                    .border_color(theme.border)
                    .child(self.render_header(page, theme, cx))
                    .children(self.render_notice(theme, cx))
                    .children(tabs.map(|tabs| div().flex().child(tabs))),
            )
            .child(
                div()
                    .relative()
                    .flex_1()
                    .min_h_0()
                    .child(
                        div()
                            .id("page")
                            .size_full()
                            .overflow_y_scroll()
                            .track_scroll(&self.page_scroll)
                            .px_6()
                            .py_5()
                            .child(div().w_full().max_w(px(760.)).mx_auto().child(body)),
                    )
                    .child(scroll_bar(self.page_scroll.clone(), theme)),
            )
            .into_any_element()
    }

    fn render_header(&self, page: &Page, theme: Theme, cx: &mut Context<Self>) -> impl IntoElement {
        let app = &page.app;
        let mut facts = vec![app.bundle_id.clone().unwrap_or_else(|| "Command-line tool".into())];
        facts.extend(app.version.as_ref().map(|version| format!("Version {version}")));
        let (state, color) = match page.running.iter().map(|r| r.state).min() {
            _ if page.busy => ("Starting…", theme.secondary),
            None if page.policy().is_some() => {
                ("Rules only apply when launched from buckle", theme.secondary)
            }
            None => ("Not running", theme.secondary),
            Some(_) if page.app.compatibility.verdict == Verdict::Unsupported => {
                ("Running", theme.secondary)
            }
            Some(State::Unrestricted) => ("Running without restrictions", theme.warning),
            Some(State::Learning) => ("Running in learning mode", theme.warning),
            Some(State::Restricted) if page.outdated => {
                ("Relaunch to apply your changes", theme.warning)
            }
            Some(State::Restricted) => ("Running with restrictions", theme.good),
        };
        let launch = if page.running.is_empty() { "Launch" } else { "Relaunch" };
        div()
            .flex()
            .items_center()
            .gap_4()
            .child(icon(page.icon.clone(), &app.name, 48., theme))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(div().text_lg().child(heading(app.name.clone(), 1)))
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme.secondary)
                            .truncate()
                            .child(text!(facts.join(" · "))),
                    )
                    .when(app.bundle_id.is_some(), |el| {
                        el.child(div().text_xs().text_color(color).child(text!(state)))
                    }),
            )
            .when(self.can_launch(), |el| {
                el.child(button("launch", launch, true, theme, {
                    let entity = cx.entity();
                    on_click(move |_, _, cx| {
                        entity.update(cx, |this, cx| this.launch(Mode::Enforce, cx));
                    })
                }))
            })
    }

    fn render_notice(&self, theme: Theme, cx: &mut Context<Self>) -> Option<impl IntoElement> {
        let notice = self.notice.as_ref()?;
        let entity = cx.entity();
        Some(
            div()
                .id("notice")
                .role(Role::Alert)
                .aria_label(notice.text.clone())
                .flex()
                .items_center()
                .gap_3()
                .px_3()
                .py_2()
                .rounded_md()
                .bg(theme.card)
                .border_1()
                .border_color(if notice.error { theme.error } else { theme.border })
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .when(notice.error, |el| el.text_color(theme.error))
                        .child(notice.text.clone()),
                )
                .child(button("dismiss", "Dismiss", false, theme, {
                    on_click(move |_, _, cx| {
                        entity.update(cx, |this, cx| {
                            this.notice = None;
                            cx.notify();
                        });
                    })
                })),
        )
    }

    fn render_free(&self, page: &Page, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let entity = cx.entity();
        let compatibility = &page.app.compatibility;
        div()
            .flex()
            .flex_col()
            .items_start()
            .gap_3()
            .child(text!(format!("{} is not restricted.", page.app.name)))
            .when(compatibility.verdict == Verdict::MayBreak, |el| {
                el.child(
                    div().text_color(theme.warning).child(text!(format!(
                        "It may not work fully: it {}.",
                        compatibility.reason
                    ))),
                )
            })
            .child(button("restrict", "Restrict This App", true, theme, {
                on_click(move |_, _, cx| {
                    entity.update(cx, |this, cx| this.restrict(OwnSandbox::Keep, cx))
                })
            }))
            .into_any_element()
    }

    fn render_damaged(&self, reason: &str, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let entity = cx.entity();
        div()
            .flex()
            .flex_col()
            .items_start()
            .gap_3()
            .child(text!("This app's policy is damaged."))
            .child(div().text_color(theme.error).child(text!(reason.to_owned())))
            .child(button("remove", "Delete the Policy…", false, theme, {
                on_click(move |_, window, cx| {
                    entity.update(cx, |this, cx| this.ask_to_remove(window, cx));
                })
            }))
            .into_any_element()
    }
}

/// The app's icon, or its first letter.
pub(crate) fn icon(
    image: Option<Arc<Image>>,
    name: &str,
    side: f32,
    theme: Theme,
) -> impl IntoElement {
    let tile = div().size(px(side)).flex_none();
    match image {
        Some(image) => tile.child(img(image).size_full()),
        None => tile
            .flex()
            .items_center()
            .justify_center()
            .rounded(px(side / 4.5))
            .bg(theme.control_hover)
            .text_color(theme.secondary)
            .text_size(px(side / 2.))
            .child(name.chars().next().unwrap_or('?').to_uppercase().to_string()),
    }
}
