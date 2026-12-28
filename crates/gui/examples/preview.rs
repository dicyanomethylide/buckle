//! Opens the window on one page, for screenshots: `preview "App Name" TAB`, with tabs 0 to 2.
//!
//! Uses the policies in `BUCKLE_STORE`, which has to be set. Add
//! `-NSRequiresAquaSystemAppearance YES` for the light appearance.

use std::sync::Arc;
use std::time::Duration;

use gpui::{AppContext, Bounds, WindowBounds, WindowOptions, px, size};
use gui::MainWindow;
use manager::Buckle;

fn main() {
    let store = std::env::var_os("BUCKLE_STORE").expect("BUCKLE_STORE must be set");
    let args: Vec<String> = std::env::args().collect();
    let (name, tab) = (args[1].clone(), args[2].parse().expect("a tab number"));
    let launcher = std::env::current_exe().unwrap().with_file_name("../launcher");
    let buckle = Arc::new(Buckle::with_launcher(Some(store.into()), launcher).unwrap());
    gpui_platform::application().run(move |cx| {
        gui::init(cx);
        let bounds = Bounds::centered(None, size(px(980.), px(700.)), cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: Some(gui::title_bar()),
            ..Default::default()
        };
        let window =
            cx.open_window(options, |window, cx| cx.new(|cx| MainWindow::new(buckle, window, cx)));
        cx.spawn(async move |cx| {
            let window = window.await.expect("a window");
            loop {
                cx.background_executor().timer(Duration::from_millis(100)).await;
                let shown = window.update(cx, |view, _, cx| view.preview(&name, tab, cx));
                if shown.unwrap_or(true) {
                    break;
                }
            }
        })
        .detach();
    });
}
