//! An editable text field. GPUI only provides the plumbing for one.

use std::ops::Range;

use gpui::{
    App, Bounds, ClipboardItem, Context, CursorStyle, ElementId, ElementInputHandler, Entity,
    EntityInputHandler, EventEmitter, FocusHandle, Focusable, GlobalElementId, KeyBinding,
    LayoutId, MouseButton, MouseDownEvent, MouseMoveEvent, PaintQuad, Pixels, Point, Role,
    ShapedLine, SharedString, Style, TextAlign, TextRun, UTF16Selection, UnderlineStyle, Window,
    actions, div, fill, point, prelude::*, px, relative, size,
};
use unicode_segmentation::UnicodeSegmentation;

use crate::theme::Theme;

actions!(
    text_field,
    [
        Backspace,
        Delete,
        DeleteToStart,
        Left,
        Right,
        Up,
        Down,
        SelectLeft,
        SelectRight,
        SelectUp,
        SelectDown,
        LineStart,
        LineEnd,
        SelectAll,
        Newline,
        Cut,
        Copy,
        Paste,
    ]
);

pub fn init(cx: &mut App) {
    let field = Some("TextField");
    cx.bind_keys([
        KeyBinding::new("backspace", Backspace, field),
        KeyBinding::new("delete", Delete, field),
        KeyBinding::new("cmd-backspace", DeleteToStart, field),
        KeyBinding::new("left", Left, field),
        KeyBinding::new("right", Right, field),
        KeyBinding::new("up", Up, field),
        KeyBinding::new("down", Down, field),
        KeyBinding::new("shift-left", SelectLeft, field),
        KeyBinding::new("shift-right", SelectRight, field),
        KeyBinding::new("shift-up", SelectUp, field),
        KeyBinding::new("shift-down", SelectDown, field),
        KeyBinding::new("cmd-left", LineStart, field),
        KeyBinding::new("cmd-right", LineEnd, field),
        KeyBinding::new("home", LineStart, field),
        KeyBinding::new("end", LineEnd, field),
        KeyBinding::new("cmd-a", SelectAll, field),
        KeyBinding::new("enter", Newline, field),
        KeyBinding::new("cmd-x", Cut, field),
        KeyBinding::new("cmd-c", Copy, field),
        KeyBinding::new("cmd-v", Paste, field),
    ]);
}

/// Sent after every edit by the user.
pub struct Edited;

pub struct TextField {
    label: SharedString,
    placeholder: SharedString,
    multiline: bool,
    focus: FocusHandle,
    text: String,
    /// The fixed end of the selection. Equal to `cursor` if nothing is selected.
    anchor: usize,
    cursor: usize,
    /// Text an input method is still composing.
    marked: Option<Range<usize>>,
    selecting: bool,
    layout: Vec<ShapedLine>,
    bounds: Bounds<Pixels>,
    line_height: Pixels,
}

impl EventEmitter<Edited> for TextField {}

impl Focusable for TextField {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl TextField {
    pub fn new(
        label: impl Into<SharedString>,
        placeholder: impl Into<SharedString>,
        multiline: bool,
        cx: &mut Context<Self>,
    ) -> Self {
        TextField {
            label: label.into(),
            placeholder: placeholder.into(),
            multiline,
            focus: cx.focus_handle().tab_stop(true),
            text: String::new(),
            anchor: 0,
            cursor: 0,
            marked: None,
            selecting: false,
            layout: Vec::new(),
            bounds: Bounds::default(),
            line_height: px(0.),
        }
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn set_text(&mut self, text: impl Into<String>, cx: &mut Context<Self>) {
        self.text = text.into();
        self.marked = None;
        self.cursor = self.text.len();
        self.anchor = self.cursor;
        cx.notify();
    }

    fn selection(&self) -> Range<usize> {
        self.anchor.min(self.cursor)..self.anchor.max(self.cursor)
    }

    fn move_to(&mut self, offset: usize, select: bool, window: &Window, cx: &mut Context<Self>) {
        self.cursor = offset;
        if !select {
            self.anchor = offset;
        }
        window.notify_text_selection_changed(&self.focus);
        cx.notify();
    }

    fn replace(&mut self, range: Range<usize>, new: &str, window: &Window, cx: &mut Context<Self>) {
        self.text.replace_range(range.clone(), new);
        self.cursor = range.start + new.len();
        self.anchor = self.cursor;
        self.marked = None;
        window.notify_text_input_changed(&self.focus);
        cx.emit(Edited);
        cx.notify();
    }

    /// Deletes the selection, or up to `offset` if nothing is selected.
    fn delete_to(&mut self, offset: usize, window: &Window, cx: &mut Context<Self>) {
        let selection = self.selection();
        let range = if selection.is_empty() {
            offset.min(self.cursor)..offset.max(self.cursor)
        } else {
            selection
        };
        if !range.is_empty() {
            self.replace(range, "", window, cx);
        }
    }

    fn previous(&self) -> usize {
        self.text[..self.cursor].grapheme_indices(true).next_back().map_or(0, |(i, _)| i)
    }

    fn next(&self) -> usize {
        let rest = &self.text[self.cursor..];
        self.cursor + rest.graphemes(true).next().map_or(0, str::len)
    }

    fn line_start(&self) -> usize {
        self.text[..self.cursor].rfind('\n').map_or(0, |i| i + 1)
    }

    fn line_end(&self) -> usize {
        self.text[self.cursor..].find('\n').map_or(self.text.len(), |i| self.cursor + i)
    }

    /// The line containing `offset`, and the position within it.
    fn locate(&self, offset: usize) -> (usize, usize) {
        let before = &self.text[..offset];
        let line = before.matches('\n').count();
        (line, offset - before.rfind('\n').map_or(0, |i| i + 1))
    }

    /// The offset on `line` closest to `x`.
    fn offset_at(&self, line: usize, x: Pixels) -> usize {
        let start: usize = self.text.split('\n').take(line).map(|l| l.len() + 1).sum();
        // The layout is from the last frame, so the text may have become shorter since.
        let length = self.text.split('\n').nth(line).map_or(0, str::len);
        let within = self.layout.get(line).map_or(0, |l| l.closest_index_for_x(x)).min(length);
        let mut offset = (start + within).min(self.text.len());
        while !self.text.is_char_boundary(offset) {
            offset -= 1;
        }
        offset
    }

    fn offset_at_point(&self, position: Point<Pixels>) -> usize {
        if self.text.is_empty() || self.layout.is_empty() {
            return 0;
        }
        let y = (position.y - self.bounds.top()).max(px(0.));
        let line = ((y / self.line_height) as usize).min(self.layout.len() - 1);
        self.offset_at(line, position.x - self.bounds.left())
    }

    /// The offset one line up or down; the start or end of the text beyond the edge.
    fn vertical(&self, down: bool) -> usize {
        let (line, within) = self.locate(self.cursor);
        let x = self.layout.get(line).map_or(px(0.), |l| l.x_for_index(within));
        match (down, line) {
            (false, 0) => 0,
            (true, _) if line + 1 >= self.text.split('\n').count() => self.text.len(),
            (true, _) => self.offset_at(line + 1, x),
            (false, _) => self.offset_at(line - 1, x),
        }
    }

    fn copy(&self, cx: &mut Context<Self>) {
        let selection = self.selection();
        if !selection.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(self.text[selection].to_owned()));
        }
    }

    fn paste(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
            let text = text.replace("\r\n", "\n").replace('\r', "\n");
            let text = if self.multiline { text } else { text.replace('\n', " ") };
            self.replace(self.selection(), &text, window, cx);
        }
    }

    fn offset_from_utf16(&self, offset: usize) -> usize {
        let mut units = 0;
        for (i, c) in self.text.char_indices() {
            if units >= offset {
                return i;
            }
            units += c.len_utf16();
        }
        self.text.len()
    }

    fn range_to_utf16(&self, range: &Range<usize>) -> Range<usize> {
        let units = |end: usize| self.text[..end].encode_utf16().count();
        units(range.start)..units(range.end)
    }

    /// The range an input method means: the one it gives, its unfinished text, or the selection.
    fn input_range(&self, range: Option<Range<usize>>) -> Range<usize> {
        range
            .map(|r| self.offset_from_utf16(r.start)..self.offset_from_utf16(r.end))
            .or_else(|| self.marked.clone())
            .unwrap_or_else(|| self.selection())
    }
}

/// What macOS uses for typing, input methods and dictation. Offsets are in UTF-16 units.
impl EntityInputHandler for TextField {
    fn text_for_range(
        &mut self,
        range: Range<usize>,
        actual: &mut Option<Range<usize>>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<String> {
        let range = self.offset_from_utf16(range.start)..self.offset_from_utf16(range.end);
        *actual = Some(self.range_to_utf16(&range));
        self.text.get(range).map(str::to_owned)
    }

    fn selected_text_range(
        &mut self,
        _: bool,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        Some(UTF16Selection {
            range: self.range_to_utf16(&self.selection()),
            reversed: self.cursor < self.anchor,
        })
    }

    fn set_selected_text_range(
        &mut self,
        range: Range<usize>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (start, end) = (self.offset_from_utf16(range.start), self.offset_from_utf16(range.end));
        self.move_to(start, false, window, cx);
        self.move_to(end, true, window, cx);
    }

    fn text_length_utf16(&mut self, _: &mut Window, _: &mut Context<Self>) -> Option<usize> {
        Some(self.text.encode_utf16().count())
    }

    fn marked_text_range(&self, _: &mut Window, _: &mut Context<Self>) -> Option<Range<usize>> {
        self.marked.as_ref().map(|range| self.range_to_utf16(range))
    }

    fn unmark_text(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.marked = None;
        window.notify_text_input_changed(&self.focus);
        cx.notify();
    }

    fn replace_text_in_range(
        &mut self,
        range: Option<Range<usize>>,
        text: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.replace(self.input_range(range), text, window, cx);
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range: Option<Range<usize>>,
        text: &str,
        selected: Option<Range<usize>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = self.input_range(range);
        let start = range.start;
        self.replace(range, text, window, cx);
        self.marked = (!text.is_empty()).then(|| start..start + text.len());
        if let Some(selected) = selected {
            let base = self.range_to_utf16(&(0..start)).end;
            self.anchor = self.offset_from_utf16(base + selected.start);
            self.cursor = self.offset_from_utf16(base + selected.end);
        }
    }

    fn bounds_for_range(
        &mut self,
        range: Range<usize>,
        bounds: Bounds<Pixels>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let (line, start) = self.locate(self.offset_from_utf16(range.start));
        let (end_line, end) = self.locate(self.offset_from_utf16(range.end));
        let shaped = self.layout.get(line)?;
        let left = shaped.x_for_index(start);
        let right = if end_line == line { shaped.x_for_index(end) } else { shaped.width };
        let top = self.line_height * line as f32;
        Some(Bounds::new(bounds.origin + point(left, top), size(right - left, self.line_height)))
    }

    fn character_index_for_point(
        &mut self,
        position: Point<Pixels>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<usize> {
        let offset = self.offset_at_point(position);
        Some(self.range_to_utf16(&(0..offset)).end)
    }
}

impl Render for TextField {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = Theme::of(window);
        let focused = self.focus.is_focused(window);
        let role = if self.multiline { Role::MultilineTextInput } else { Role::SearchInput };
        let selector = self.label.clone();
        div()
            .id(self.label.clone())
            .debug_selector(move || selector.to_string())
            .key_context("TextField")
            .track_focus(&self.focus)
            .role(role)
            .aria_label(self.label.clone())
            .aria_placeholder(self.placeholder.clone())
            .aria_value(self.text.clone())
            .on_action(cx.listener(|this, _: &Backspace, window, cx| {
                this.delete_to(this.previous(), window, cx);
            }))
            .on_action(cx.listener(|this, _: &Delete, window, cx| {
                this.delete_to(this.next(), window, cx);
            }))
            .on_action(cx.listener(|this, _: &DeleteToStart, window, cx| {
                this.delete_to(this.line_start(), window, cx);
            }))
            .on_action(cx.listener(|this, _: &Left, window, cx| {
                let selection = this.selection();
                let to = if selection.is_empty() { this.previous() } else { selection.start };
                this.move_to(to, false, window, cx);
            }))
            .on_action(cx.listener(|this, _: &Right, window, cx| {
                let selection = this.selection();
                let to = if selection.is_empty() { this.next() } else { selection.end };
                this.move_to(to, false, window, cx);
            }))
            .on_action(cx.listener(|this, _: &Up, window, cx| {
                this.move_to(this.vertical(false), false, window, cx);
            }))
            .on_action(cx.listener(|this, _: &Down, window, cx| {
                this.move_to(this.vertical(true), false, window, cx);
            }))
            .on_action(cx.listener(|this, _: &SelectLeft, window, cx| {
                this.move_to(this.previous(), true, window, cx);
            }))
            .on_action(cx.listener(|this, _: &SelectRight, window, cx| {
                this.move_to(this.next(), true, window, cx);
            }))
            .on_action(cx.listener(|this, _: &SelectUp, window, cx| {
                this.move_to(this.vertical(false), true, window, cx);
            }))
            .on_action(cx.listener(|this, _: &SelectDown, window, cx| {
                this.move_to(this.vertical(true), true, window, cx);
            }))
            .on_action(cx.listener(|this, _: &LineStart, window, cx| {
                this.move_to(this.line_start(), false, window, cx);
            }))
            .on_action(cx.listener(|this, _: &LineEnd, window, cx| {
                this.move_to(this.line_end(), false, window, cx);
            }))
            .on_action(cx.listener(|this, _: &SelectAll, window, cx| {
                this.move_to(0, false, window, cx);
                this.move_to(this.text.len(), true, window, cx);
            }))
            .on_action(cx.listener(|this, _: &Newline, window, cx| {
                if this.multiline {
                    this.replace(this.selection(), "\n", window, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &Copy, _, cx| this.copy(cx)))
            .on_action(cx.listener(|this, _: &Cut, window, cx| {
                this.copy(cx);
                if !this.selection().is_empty() {
                    this.replace(this.selection(), "", window, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &Paste, window, cx| this.paste(window, cx)))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, event: &MouseDownEvent, window, cx| {
                    this.selecting = true;
                    let offset = this.offset_at_point(event.position);
                    this.move_to(offset, event.modifiers.shift, window, cx);
                }),
            )
            .on_mouse_move(cx.listener(|this, event: &MouseMoveEvent, window, cx| {
                if this.selecting && event.dragging() {
                    this.move_to(this.offset_at_point(event.position), true, window, cx);
                }
            }))
            .on_mouse_up(MouseButton::Left, cx.listener(|this, _, _, _| this.selecting = false))
            .on_mouse_up_out(MouseButton::Left, cx.listener(|this, _, _, _| this.selecting = false))
            .cursor(CursorStyle::IBeam)
            .w_full()
            .px_2()
            .py_1()
            .when(self.multiline, |el| el.min_h(px(96.)).overflow_x_scroll())
            .when(!self.multiline, |el| el.overflow_hidden())
            .rounded_md()
            .bg(theme.card)
            .border_2()
            .border_color(if focused { theme.accent } else { theme.border })
            .child(TextLines { field: cx.entity(), theme })
    }
}

/// Lays out and paints the lines, the selection and the cursor.
struct TextLines {
    field: Entity<TextField>,
    theme: Theme,
}

struct Painted {
    lines: Vec<ShapedLine>,
    quads: Vec<PaintQuad>,
    cursor: Option<PaintQuad>,
}

impl TextLines {
    fn shape(&self, window: &mut Window, cx: &App) -> Vec<ShapedLine> {
        let field = self.field.read(cx);
        let style = window.text_style();
        let (text, color) = if field.text.is_empty() {
            (field.placeholder.as_ref(), self.theme.secondary)
        } else {
            (field.text.as_str(), style.color)
        };
        let font_size = style.font_size.to_pixels(window.rem_size());
        let mut start = 0;
        let lines = text.split('\n').map(|line| {
            let marked = field.marked.clone().unwrap_or(0..0);
            let clamp = |offset: usize| offset.clamp(start, start + line.len()) - start;
            let (from, to) = (clamp(marked.start), clamp(marked.end));
            start += line.len() + 1;
            let run = |len, underlined: bool| TextRun {
                len,
                font: style.font(),
                color,
                background_color: None,
                underline: underlined.then(|| UnderlineStyle {
                    color: Some(color),
                    thickness: px(1.),
                    wavy: false,
                }),
                strikethrough: None,
            };
            let runs: Vec<_> =
                [run(from, false), run(to - from, true), run(line.len() - to, false)]
                    .into_iter()
                    .filter(|run| run.len > 0)
                    .collect();
            let line = SharedString::from(line.to_owned());
            window.text_system().shape_line(line, font_size, &runs, None)
        });
        lines.collect()
    }
}

impl Element for TextLines {
    type RequestLayoutState = Vec<ShapedLine>;
    type PrepaintState = Painted;

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static std::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&gpui::InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let lines = self.shape(window, cx);
        let widest = lines.iter().map(|l| l.width).fold(px(0.), Pixels::max);
        let mut style = Style::default();
        style.min_size.width = relative(1.).into();
        // Room for the cursor behind the last character.
        style.size.width = (widest + px(2.)).into();
        style.size.height = (window.line_height() * lines.len() as f32).into();
        style.flex_shrink = 0.;
        (window.request_layout(style, [], cx), lines)
    }

    fn prepaint(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        lines: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) -> Painted {
        let lines = std::mem::take(lines);
        let field = self.field.read(cx);
        let height = window.line_height();
        let quad = |line: usize, from: Pixels, to: Pixels, color| {
            let origin = bounds.origin + point(from, height * line as f32);
            fill(Bounds::new(origin, size(to - from, height)), color)
        };
        let selection = field.selection();
        let mut quads = Vec::new();
        if !selection.is_empty() {
            let (first, from) = field.locate(selection.start);
            let (last, to) = field.locate(selection.end);
            for (line, shaped) in lines.iter().enumerate().take(last + 1).skip(first) {
                let left = if line == first { shaped.x_for_index(from) } else { px(0.) };
                // Shows that the line break is selected as well.
                let right =
                    if line == last { shaped.x_for_index(to) } else { shaped.width + px(4.) };
                quads.push(quad(line, left, right, self.theme.selection));
            }
        }
        let (line, within) = field.locate(field.cursor);
        let cursor = (field.focus.is_focused(window) && selection.is_empty()).then(|| {
            let x = if field.text.is_empty() { px(0.) } else { lines[line].x_for_index(within) };
            quad(line, x, x + px(1.5), self.theme.accent)
        });
        Painted { lines, quads, cursor }
    }

    fn paint(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _: &mut Self::RequestLayoutState,
        painted: &mut Painted,
        window: &mut Window,
        cx: &mut App,
    ) {
        let focus = self.field.read(cx).focus.clone();
        window.handle_input(&focus, ElementInputHandler::new(bounds, self.field.clone()), cx);
        for quad in painted.quads.drain(..) {
            window.paint_quad(quad);
        }
        let height = window.line_height();
        for (i, line) in painted.lines.iter().enumerate() {
            let origin = bounds.origin + point(px(0.), height * i as f32);
            // A line that can't be painted is left blank; the text itself is unaffected.
            let _ = line.paint(origin, height, TextAlign::Left, None, window, cx);
        }
        if let Some(cursor) = painted.cursor.take() {
            window.paint_quad(cursor);
        }
        let lines = std::mem::take(&mut painted.lines);
        self.field.update(cx, |field, _| {
            field.layout = lines;
            field.bounds = bounds;
            field.line_height = height;
        });
    }
}
