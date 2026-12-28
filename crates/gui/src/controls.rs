//! Buttons, switches and the like. GPUI has no ready-made ones.
//!
//! Every control can be reached with Tab, pressed with Space or Return, and has a role and a name for
//! VoiceOver.

use gpui::{
    AnyElement, App, Bounds, ClickEvent, Div, FontWeight, Pixels, Role, ScrollHandle, SharedString,
    Stateful, Toggled, Window, canvas, div, fill, point, prelude::*, px, size, text,
};

use crate::theme::Theme;

/// The shared behaviour. `id` also names the control in tests.
fn control(id: impl Into<SharedString>, theme: Theme) -> Stateful<Div> {
    let id = id.into();
    div()
        .id(id.clone())
        .debug_selector(move || id.to_string())
        .focusable()
        .tab_stop(true)
        .cursor_pointer()
        .border_2()
        .border_color(gpui::transparent_black())
        .focus_visible(move |style| style.border_color(theme.accent))
}

type OnClick = Box<dyn Fn(&ClickEvent, &mut Window, &mut App)>;

pub fn on_click(f: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static) -> OnClick {
    Box::new(f)
}

pub fn button(
    id: impl Into<SharedString>,
    label: impl Into<SharedString>,
    primary: bool,
    theme: Theme,
    click: OnClick,
) -> Stateful<Div> {
    let label = label.into();
    let (background, hover, color) = if primary {
        (theme.accent, theme.accent.opacity(0.85), theme.on_accent)
    } else {
        (theme.control, theme.control_hover, theme.text)
    };
    control(id, theme)
        .role(Role::Button)
        .aria_label(label.clone())
        .flex_none()
        .px_3()
        .py_1()
        .rounded_lg()
        .bg(background)
        .text_color(color)
        .hover(move |style| style.bg(hover))
        .when(primary, |el| el.focus_visible(move |style| style.border_color(theme.text)))
        .on_click(click)
        .child(label)
}

pub fn switch(
    id: impl Into<SharedString>,
    label: impl Into<SharedString>,
    on: bool,
    theme: Theme,
    click: OnClick,
) -> impl IntoElement {
    control(id, theme)
        .role(Role::Switch)
        .aria_label(label)
        .aria_toggled(if on { Toggled::True } else { Toggled::False })
        .flex_none()
        .rounded_full()
        .on_click(click)
        .child(
            div()
                .w(px(38.))
                .h(px(22.))
                .p(px(2.))
                .rounded_full()
                .flex()
                .when(on, |el| el.justify_end().bg(theme.accent))
                .when(!on, |el| el.bg(theme.control_hover))
                .child(div().size(px(18.)).rounded_full().bg(gpui::white()).shadow_sm()),
        )
}

/// One choice out of a few. `choose` makes the click handler for the option at an index.
pub fn segments(
    id: &str,
    label: impl Into<SharedString>,
    options: &[&'static str],
    selected: usize,
    theme: Theme,
    choose: impl Fn(usize) -> OnClick,
) -> AnyElement {
    div()
        .id(SharedString::from(id.to_owned()))
        .role(Role::RadioGroup)
        .aria_label(label)
        .flex()
        .flex_none()
        .p(px(1.))
        .rounded_lg()
        .bg(theme.control)
        .children(options.iter().enumerate().map(|(i, &option)| {
            let on = i == selected;
            control(format!("{id}-{i}"), theme)
                .role(Role::RadioButton)
                .aria_label(option)
                .aria_toggled(if on { Toggled::True } else { Toggled::False })
                .aria_position_in_set(i + 1)
                .aria_size_of_set(options.len())
                .px_2()
                .py_0p5()
                .rounded(px(7.))
                .text_color(if on { theme.text } else { theme.secondary })
                .when(on, |el| el.bg(theme.segment).shadow_sm())
                .on_click(choose(i))
                .child(option)
        }))
        .into_any_element()
}

/// A titled card holding rows.
pub fn section(title: &'static str, theme: Theme, rows: Vec<AnyElement>) -> impl IntoElement {
    div()
        .id(title)
        .role(Role::Group)
        .aria_label(title)
        .flex()
        .flex_col()
        .flex_none()
        .gap_1p5()
        .child(heading(title, 2))
        .child(
            div()
                .flex()
                .flex_col()
                .rounded_xl()
                .shadow_xs()
                .bg(theme.card)
                .border_1()
                .border_color(theme.border)
                .children(rows.into_iter().enumerate().map(|(i, row)| {
                    div().when(i > 0, |el| el.border_t_1().border_color(theme.border)).child(row)
                })),
        )
}

/// A name and explanation on the left, a control on the right.
pub fn row(
    id: impl Into<SharedString>,
    title: impl Into<SharedString>,
    detail: impl Into<SharedString>,
    theme: Theme,
    control: impl IntoElement,
) -> impl IntoElement {
    let (title, detail) = (title.into(), detail.into());
    div()
        .id(SharedString::from(format!("row-{}", id.into())))
        .flex()
        .items_center()
        .gap_4()
        .min_h(px(46.))
        .px_4()
        .py_2()
        .child(div().flex_1().min_w_0().child(div().child(text!(id = "title", title))).when(
            !detail.is_empty(),
            |el| {
                el.child(
                    div().text_xs().text_color(theme.secondary).child(text!(id = "detail", detail)),
                )
            },
        ))
        .child(control)
}

pub fn heading(title: impl Into<SharedString>, level: usize) -> impl IntoElement {
    let title = title.into();
    div()
        .id(SharedString::from(format!("heading-{title}")))
        .role(Role::Heading)
        .aria_level(level)
        .aria_label(title.clone())
        .font_weight(FontWeight::SEMIBOLD)
        .child(title)
}

/// Shows how far something is scrolled. Drawn over it, and only if there is more than fits.
pub fn scroll_bar(handle: ScrollHandle, theme: Theme) -> impl IntoElement {
    // Measured while drawing, because only then is the current size known.
    let draw = move |area: Bounds<Pixels>, _: (), window: &mut Window, _: &mut App| {
        let (seen, hidden) = (area.size.height, handle.max_offset().y);
        if hidden <= px(1.) {
            return;
        }
        let length = (seen * (seen / (seen + hidden))).max(px(24.));
        let top = (seen - length) * (-handle.offset().y / hidden).clamp(0., 1.);
        let bar = Bounds::new(area.origin + point(px(0.), top), size(area.size.width, length));
        window.paint_quad(fill(bar, theme.scroll_bar).corner_radii(area.size.width / 2.));
    };
    canvas(|_, _, _| (), draw).absolute().top_1().bottom_1().right(px(3.)).w(px(5.))
}
