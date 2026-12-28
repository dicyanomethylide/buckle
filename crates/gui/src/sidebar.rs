use apps::Verdict;
use gpui::{
    AnyElement, Context, FontWeight, Pixels, Role, SharedString, div, prelude::*, px, text,
    uniform_list,
};

use crate::controls::{button, on_click, scroll_bar};
use crate::main_window::{MainWindow, Row, Status};
use crate::page::{TITLE_BAR, icon};
use crate::theme::Theme;
use crate::{SelectNext, SelectPrevious};

const ROW: Pixels = px(34.);

fn render_title(title: &'static str, theme: Theme) -> AnyElement {
    div()
        .h(ROW)
        .px_2()
        .pb_1()
        .flex()
        .items_end()
        .text_xs()
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(theme.secondary)
        .child(title)
        .into_any_element()
}

impl MainWindow {
    pub(crate) fn render_sidebar(
        &self,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let rows = self.rows(cx);
        let is_app = |row: &&Row| matches!(row, Row::App(_));
        let count = rows.iter().filter(is_app).count();
        let length = rows.len();
        let selected = self.page.as_ref().map(|page| page.app.name.clone()).unwrap_or_default();
        let entity = cx.entity();
        div()
            .w(px(264.))
            .h_full()
            .flex_none()
            .flex()
            .flex_col()
            .bg(theme.sidebar)
            .border_r_1()
            .border_color(theme.border)
            .child(div().px_3().pb_2().pt(TITLE_BAR).child(self.search.clone()))
            .child(
                // One stop for Tab; the arrow keys move within the list.
                div()
                    .id("apps")
                    .key_context("Apps")
                    .track_focus(&self.list_focus)
                    .role(Role::ListBox)
                    .aria_label("Apps")
                    .aria_value(selected)
                    .on_action(cx.listener(|this, _: &SelectNext, _, cx| this.step(true, cx)))
                    .on_action(cx.listener(|this, _: &SelectPrevious, _, cx| this.step(false, cx)))
                    .relative()
                    .flex_1()
                    .min_h_0()
                    .mx_1()
                    .rounded_md()
                    .border_2()
                    .border_color(gpui::transparent_black())
                    .focus_visible(move |style| style.border_color(theme.accent))
                    .child(
                        uniform_list(
                            "app-rows",
                            length,
                            cx.processor(move |this, range: std::ops::Range<usize>, _, cx| {
                                let shown = range.filter_map(|at| {
                                    Some(match *rows.get(at)? {
                                        Row::Title(title) => render_title(title, theme),
                                        Row::App(index) => {
                                            // Titles don't count as options.
                                            let position = rows[..at].iter().filter(is_app).count();
                                            this.render_app(index, position, count, theme, cx)
                                        }
                                    })
                                });
                                shown.collect::<Vec<_>>()
                            }),
                        )
                        .track_scroll(&self.list_scroll)
                        .size_full(),
                    )
                    .child(scroll_bar(self.list_scroll.0.borrow().base_handle.clone(), theme)),
            )
            .child(div().p_3().flex().child(button("add-app", "Add App…", false, theme, {
                on_click(move |_, _, cx| entity.update(cx, |this, cx| this.add_app(cx)))
            })))
    }

    fn render_app(
        &self,
        index: usize,
        at: usize,
        count: usize,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let entry = &self.apps[index];
        let app = &entry.app;
        let selected = self.page.as_ref().is_some_and(|page| page.app.path == app.path);
        let unsupported = app.compatibility.verdict == Verdict::Unsupported;
        let note = match entry.status {
            _ if unsupported => "Can't be restricted",
            Status::Damaged => "Damaged policy",
            Status::Restricted => "Restricted",
            Status::Free => "Not restricted",
        };
        let selector = format!("app-{}", app.name);
        let path = app.path.clone();
        div()
            .id(SharedString::from(app.path.display().to_string()))
            .debug_selector(move || selector)
            .role(Role::ListBoxOption)
            .aria_label(format!("{}, {note}", app.name))
            .aria_selected(selected)
            .aria_position_in_set(at + 1)
            .aria_size_of_set(count)
            .w_full()
            .h(ROW)
            .px_2()
            .flex()
            .items_center()
            .gap_2()
            .rounded_lg()
            .cursor_pointer()
            .when(selected, |el| el.bg(theme.accent).text_color(theme.on_accent))
            .when(!selected, |el| el.hover(move |style| style.bg(theme.control)))
            .on_click(cx.listener(move |this, _, window, cx| {
                window.focus(&this.list_focus, cx);
                // The order may have changed since this row was drawn.
                if let Some(index) = this.apps.iter().position(|e| e.app.path == path) {
                    this.select(index, cx);
                }
            }))
            .child(div().when(unsupported && !selected, |el| el.opacity(0.5)).child(icon(
                entry.icon.clone(),
                &app.name,
                22.,
                theme,
            )))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .when(unsupported && !selected, |el| el.text_color(theme.secondary))
                    .child(app.name.clone()),
            )
            .when(entry.status == Status::Damaged, |el| {
                el.child(
                    div()
                        .flex_none()
                        .text_xs()
                        .when(!selected, |el| el.text_color(theme.error))
                        .child("Damaged"),
                )
            })
            .into_any_element()
    }

    /// Unsupported apps stay visible, with the reason and without any controls.
    pub(crate) fn render_unsupported(
        &self,
        page: &crate::main_window::Page,
        theme: Theme,
    ) -> AnyElement {
        let rows = page.entitlements.iter().enumerate().map(|(i, (name, value))| {
            div()
                .id(("entitlement", i))
                .px_3()
                .py_1p5()
                .text_xs()
                .child(text!(id = "name", name.clone()))
                .child(div().text_color(theme.secondary).child(text!(id = "value", value.clone())))
                .into_any_element()
        });
        let rows: Vec<_> = rows.collect();
        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(text!(format!("buckle can't restrict {}.", page.app.name)))
            .child(
                div()
                    .text_color(theme.secondary)
                    .child(text!(format!("Reason: {}.", page.app.compatibility.reason))),
            )
            .when(!rows.is_empty(), |el| {
                el.child(crate::controls::section("Entitlements", theme, rows))
            })
            .into_any_element()
    }
}
