use gpui::{AnyElement, ClipboardItem, Context, Role, div, prelude::*, text};
use policy::Policy;

use crate::controls::{button, heading, on_click};
use crate::main_window::{MainWindow, Page};
use crate::theme::Theme;

impl MainWindow {
    pub(crate) fn render_advanced(
        &self,
        page: &Page,
        policy: &Policy,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let entity = cx.entity();
        let saved = policy.raw_sbpl.as_deref().unwrap_or_default();
        let edited = self.raw.read(cx).text() != saved;
        let profile = page.profile.clone();
        let note = |note: &'static str| {
            div().text_xs().text_color(theme.secondary).child(gpui::SharedString::from(note))
        };
        div()
            .flex()
            .flex_col()
            .gap_5()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(heading("Raw rules", 2))
                    .child(note("Added last, so they can weaken the settings."))
                    .child(div().font_family("Menlo").text_xs().child(self.raw.clone()))
                    .child(div().flex().gap_2().when(edited, |el| {
                        let (apply, revert) = (entity.clone(), entity.clone());
                        let saved = saved.to_owned();
                        el.child(button("apply-raw", "Save Rules", true, theme, {
                            on_click(move |_, _, cx| {
                                apply.update(cx, |this, cx| this.apply_raw(cx));
                            })
                        }))
                        .child(button(
                            "revert-raw",
                            "Revert",
                            false,
                            theme,
                            {
                                on_click(move |_, _, cx| {
                                    let saved = saved.clone();
                                    revert.update(cx, |this, cx| {
                                        this.raw.update(cx, |raw, cx| raw.set_text(saved, cx));
                                        cx.notify();
                                    });
                                })
                            },
                        ))
                    })),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(heading("Generated profile", 2))
                            .child(button("copy-profile", "Copy", false, theme, {
                                let profile = profile.clone();
                                on_click(move |_, _, cx| {
                                    let item = ClipboardItem::new_string(profile.join("\n"));
                                    cx.write_to_clipboard(item);
                                    entity.update(cx, |this, cx| {
                                        this.show_info("Copied the profile.");
                                        cx.notify();
                                    });
                                })
                            })),
                    )
                    .child(
                        div()
                            .id("profile")
                            .role(Role::Document)
                            .aria_label("Generated profile")
                            .p_3()
                            .rounded_xl()
                            .bg(theme.card)
                            .border_1()
                            .border_color(theme.border)
                            .font_family("Menlo")
                            .text_xs()
                            .children(profile.iter().enumerate().map(|(i, line)| {
                                div()
                                    .id(("line", i))
                                    .min_h(gpui::px(16.))
                                    .when(line.starts_with(';'), |el| {
                                        el.text_color(theme.secondary)
                                    })
                                    .child(text!(line.clone()))
                            })),
                    ),
            )
            .into_any_element()
    }

    /// Saves the text in the raw rules field. macOS checks it first; see [`manager::Buckle::save`].
    fn apply_raw(&mut self, cx: &mut Context<Self>) {
        let text = self.raw.read(cx).text().to_owned();
        self.change(cx, |policy| policy.raw_sbpl = (!text.trim().is_empty()).then_some(text));
    }
}
