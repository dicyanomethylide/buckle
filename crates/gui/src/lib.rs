//! The buckle window. Everything that knows about GPUI stays in this crate.

mod activity;
mod advanced;
mod controls;
mod main_window;
mod own_sandbox;
mod page;
mod permissions;
mod process;
mod sidebar;
mod text_field;
mod theme;

pub use main_window::MainWindow;

use gpui::{App, KeyBinding, Menu, MenuItem, OsAction, TitlebarOptions, actions, point, px};

actions!(
    buckle,
    [Quit, CloseWindow, FocusNext, FocusPrevious, Search, Launch, SelectNext, SelectPrevious]
);

/// The window's buttons sit on the sidebar, without a separate bar.
pub fn title_bar() -> TitlebarOptions {
    TitlebarOptions {
        title: Some("buckle".into()),
        appears_transparent: true,
        traffic_light_position: Some(point(px(14.), px(13.))),
    }
}

/// Registers shortcuts and the menu bar.
pub fn init(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("cmd-q", Quit, None),
        KeyBinding::new("cmd-w", CloseWindow, None),
        KeyBinding::new("tab", FocusNext, None),
        KeyBinding::new("shift-tab", FocusPrevious, None),
        KeyBinding::new("cmd-f", Search, None),
        KeyBinding::new("cmd-r", Launch, None),
        KeyBinding::new("down", SelectNext, Some("Apps")),
        KeyBinding::new("up", SelectPrevious, Some("Apps")),
    ]);
    text_field::init(cx);
    cx.on_action(|_: &Quit, cx| cx.quit());
    cx.set_menus([
        Menu::new("buckle").items([MenuItem::action("Quit buckle", Quit)]),
        Menu::new("App").items([
            MenuItem::action("Launch or Relaunch", Launch),
            MenuItem::action("Find App", Search),
        ]),
        Menu::new("Edit").items([
            MenuItem::os_action("Cut", text_field::Cut, OsAction::Cut),
            MenuItem::os_action("Copy", text_field::Copy, OsAction::Copy),
            MenuItem::os_action("Paste", text_field::Paste, OsAction::Paste),
            MenuItem::os_action("Select All", text_field::SelectAll, OsAction::SelectAll),
        ]),
        Menu::new("Window").items([MenuItem::action("Close", CloseWindow)]),
    ]);
}
