//! Finds installed apps, reads their signatures and judges whether buckle can restrict them.

mod classify;
mod entitlements;
mod icon;
mod macho;
mod own_data;
mod own_sandbox;

pub use classify::{Compatibility, Verdict};
pub use own_data::OwnData;
pub use own_sandbox::{OffSwitch, OwnSandbox};

use std::path::{Path, PathBuf};
use std::{fs, io};

/// An app bundle or a command-line tool.
#[derive(Clone, Debug)]
pub struct App {
    pub name: String,
    /// `None` for command-line tools.
    pub bundle_id: Option<String>,
    pub version: Option<String>,
    /// The `.app` bundle, or the tool itself.
    pub path: PathBuf,
    pub executable: PathBuf,
    /// Opens web links, so it shows pages from anyone.
    pub browser: bool,
    pub compatibility: Compatibility,
}

impl App {
    /// Reads the app or tool at `path`.
    pub fn open(path: &Path) -> io::Result<App> {
        let path = std::path::absolute(path)?;
        if path.is_dir() { Self::open_bundle(path) } else { Self::open_tool(path) }
    }

    /// Its entitlements by name, with their values as short text.
    pub fn entitlements(&self) -> io::Result<Vec<(String, String)>> {
        let entitlements = entitlements::read(&fs::canonicalize(&self.executable)?)?;
        Ok(entitlements.iter().map(|(key, value)| (key.clone(), describe(value))).collect())
    }

    fn open_bundle(path: PathBuf) -> io::Result<App> {
        let path = fs::canonicalize(path)?;
        if path.join("Wrapper").is_dir() {
            return Err(invalid("iPhone and iPad apps are not supported"));
        }
        let info = info_plist(&path.join("Contents"))?;
        let text = |key: &str| info.get(key)?.as_string().map(str::to_owned);
        let executable =
            text("CFBundleExecutable").ok_or_else(|| invalid("Info.plist names no executable"))?;
        let executable = path.join("Contents/MacOS").join(executable);
        let entitlements = entitlements::read(&executable)?;
        Ok(App {
            name: path.file_stem().unwrap_or_default().to_string_lossy().into_owned(),
            bundle_id: Some(
                text("CFBundleIdentifier")
                    .ok_or_else(|| invalid("Info.plist has no bundle identifier"))?,
            ),
            version: text("CFBundleShortVersionString"),
            browser: opens_web_links(&info),
            compatibility: classify::bundle(&path, &entitlements),
            executable,
            path,
        })
    }

    /// The tool keeps the name it was given: some tools behave differently per name.
    fn open_tool(path: PathBuf) -> io::Result<App> {
        if !fs::metadata(&path)?.is_file() {
            return Err(invalid("not an app or a program"));
        }
        let entitlements = entitlements::read(&fs::canonicalize(&path)?)?;
        Ok(App {
            name: path.file_name().unwrap_or_default().to_string_lossy().into_owned(),
            bundle_id: None,
            version: None,
            browser: false,
            compatibility: classify::tool(&entitlements),
            executable: path.clone(),
            path,
        })
    }
}

/// All apps in the usual folders, sorted by name. Unreadable bundles are skipped.
pub fn installed(home: &Path) -> Vec<App> {
    let mut apps = Vec::new();
    for folder in
        [Path::new("/Applications"), &home.join("Applications"), Path::new("/System/Applications")]
    {
        collect(folder, 2, &mut apps);
    }
    apps.sort_by_key(|app| app.name.to_lowercase());
    apps
}

fn collect(folder: &Path, depth: u32, apps: &mut Vec<App>) {
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "app") {
            apps.extend(App::open(&path));
        } else if depth > 1 && entry.file_type().is_ok_and(|t| t.is_dir()) {
            collect(&path, depth - 1, apps);
        }
    }
}

/// Identifiers of the XPC services inside a bundle. macOS starts these itself, so they don't
/// inherit the app's sandbox.
pub fn bundled_services(bundle: &Path) -> io::Result<Vec<String>> {
    let mut services = Vec::new();
    let mut folders = vec![bundle.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(folder)? {
            let entry = entry?;
            // Symlinks are skipped, so framework versions aren't visited twice.
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let path = entry.path();
            if path.extension().is_some_and(|e| e == "xpc") {
                let info = info_plist(&path.join("Contents"))?;
                let id = info
                    .get("CFBundleIdentifier")
                    .and_then(|v| v.as_string())
                    .ok_or_else(|| invalid("an XPC service has no identifier"))?;
                services.push(id.to_owned());
            }
            folders.push(path);
        }
    }
    services.sort();
    services.dedup();
    Ok(services)
}

fn info_plist(contents: &Path) -> io::Result<plist::Dictionary> {
    plist::from_file(contents.join("Info.plist")).map_err(io::Error::other)
}

fn opens_web_links(info: &plist::Dictionary) -> bool {
    let types = info.get("CFBundleURLTypes").and_then(|v| v.as_array()).into_iter().flatten();
    let schemes = types.filter_map(|t| t.as_dictionary()?.get("CFBundleURLSchemes")?.as_array());
    schemes.flatten().any(|scheme| scheme.as_string() == Some("https"))
}

fn describe(value: &plist::Value) -> String {
    match value {
        plist::Value::Boolean(true) => "yes".into(),
        plist::Value::Boolean(false) => "no".into(),
        plist::Value::String(text) => text.clone(),
        plist::Value::Array(items) => items.iter().map(describe).collect::<Vec<_>>().join(", "),
        plist::Value::Integer(number) => number.to_string(),
        other => format!("{other:?}"),
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
