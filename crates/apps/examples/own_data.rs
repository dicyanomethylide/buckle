//! Shows which folders in the user's Library count as each installed app's own.

fn main() {
    let home = std::path::PathBuf::from(std::env::var_os("HOME").expect("a home folder"));
    for app in apps::installed(&home).iter().filter(|app| !app.path.starts_with("/System")) {
        let own = app.own_data();
        println!("{}", app.name);
        for folder in std::env::args().skip(1) {
            for path in own.existing(&home.join(folder)) {
                println!("    {}", path.display());
            }
        }
    }
}
