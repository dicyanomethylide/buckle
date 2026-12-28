//! Shows which installed apps sandbox themselves, and how long finding out takes.

fn main() {
    let home = std::env::var_os("HOME").expect("a home folder");
    for app in apps::installed(home.as_ref()) {
        if app.path.starts_with("/System") {
            continue;
        }
        let start = std::time::Instant::now();
        let own = app.own_sandbox();
        println!("{} ({} ms, browser: {})", app.name, start.elapsed().as_millis(), app.browser);
        match own {
            Ok(None) => {}
            Ok(Some(own)) => {
                println!("    off: {:?}", own.off);
                for helper in own.helpers {
                    println!("    {}", helper.strip_prefix(&app.path).unwrap().display());
                }
            }
            Err(e) => println!("    {e}"),
        }
    }
}
