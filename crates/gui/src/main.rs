//! The buckle app.

use std::process::ExitCode;
use std::sync::Arc;

use gpui::{App, AppContext, Bounds, QuitMode, WindowBounds, WindowOptions, px, size};
use gui::MainWindow;
use manager::Buckle;

fn main() -> ExitCode {
    let store = std::env::var_os("BUCKLE_STORE").map(Into::into);
    let buckle = match Buckle::new(store) {
        Ok(buckle) => Arc::new(buckle),
        Err(reason) => {
            eprintln!("buckle: {reason}");
            return ExitCode::FAILURE;
        }
    };
    gpui_platform::application().with_quit_mode(QuitMode::LastWindowClosed).run(
        move |cx: &mut App| {
            gui::init(cx);
            let bounds = Bounds::centered(None, size(px(980.), px(700.)), cx);
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(760.), px(480.))),
                titlebar: Some(gui::title_bar()),
                ..Default::default()
            };
            let window = cx.open_window(options, |window, cx| {
                cx.new(|cx| MainWindow::new(buckle, window, cx))
            });
            cx.spawn(async move |cx| {
                if let Err(e) = window.await {
                    eprintln!("buckle: cannot open a window: {e}");
                    cx.update(|cx| cx.quit());
                }
            })
            .detach();
            cx.activate(true);
        },
    );
    ExitCode::SUCCESS
}
