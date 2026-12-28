//! Finds out whether an app sandboxes itself, by looking for programs that call macOS's sandbox
//! functions. This needs no list of frameworks: whatever an app is built with, it has to call them.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use memchr::memmem;

use crate::App;
use crate::macho::{self, Kind};

/// What an app brings for sandboxing itself. macOS refuses to combine that with buckle's sandbox.
///
/// Having it doesn't mean using it: some apps ship a browser engine with its sandbox turned off.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnSandbox {
    /// Programs besides the main one that sandbox themselves.
    pub helpers: Vec<PathBuf>,
    /// How to start the app with its sandbox turned off, if known.
    pub off: Option<OffSwitch>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OffSwitch {
    Argument(&'static str),
    /// Name and value.
    Variable(&'static str, &'static str),
}

/// Switches to look for, in order of preference. These belong to browser engines, not to apps, so the
/// list stays short. Without a match the app's sandbox just can't be turned off.
const SWITCHES: [OffSwitch; 2] = [
    // Qt also knows the argument below, but apps built with Qt may reject arguments they don't expect.
    OffSwitch::Variable("QTWEBENGINE_DISABLE_SANDBOX", "1"),
    // Chromium, and so Electron and CEF.
    OffSwitch::Argument("--no-sandbox"),
];

impl App {
    /// `None` if nothing in the app sandboxes itself. Reads every program in the bundle, which can
    /// take a second for huge apps.
    pub fn own_sandbox(&self) -> io::Result<Option<OwnSandbox>> {
        let main = fs::canonicalize(&self.executable)?;
        let mut files = Vec::new();
        match self.bundle_id {
            Some(_) => collect(&self.path, &mut files)?,
            None => files.push(main.clone()),
        }
        let (mut applying, mut others, mut engines) = (Vec::new(), Vec::new(), Vec::new());
        for path in files {
            // A damaged file can't run either.
            let Ok(Some(binary)) = macho::read(&path, "_sandbox_") else { continue };
            let calls = |prefix: &str| binary.imports.iter().any(|name| name.starts_with(prefix));
            let applies = calls("_sandbox_init") || calls("_sandbox_apply");
            if applies || calls("_sandbox_compile") {
                engines.push(path.clone());
            }
            if applies {
                applying.push((path, binary.kind));
            } else if binary.kind == Kind::Program {
                others.push(path);
            }
        }
        let (programs, libraries): (Vec<_>, Vec<_>) =
            applying.into_iter().partition(|(_, kind)| *kind == Kind::Program);
        let mut users: Vec<_> = programs.into_iter().map(|(path, _)| path).collect();
        // Others leave the calls to a library, which they link or load by name.
        let names: Vec<_> = libraries.iter().filter_map(|(path, _)| ending(path)).collect();
        for path in others {
            let contents = if names.is_empty() { Vec::new() } else { fs::read(&path)? };
            if names.iter().any(|name| memmem::find(&contents, name).is_some()) {
                users.push(path);
            }
        }
        // A library alone means nothing: some apps ship one that no program uses.
        if users.is_empty() {
            return Ok(None);
        }
        users.retain(|path| *path != main);
        users.sort();
        Ok(Some(OwnSandbox { helpers: users, off: find_switch(&engines)? }))
    }
}

/// How a library's path ends inside a program that uses it.
fn ending(library: &Path) -> Option<Vec<u8>> {
    Some(format!("/{}\0", library.file_name()?.to_str()?).into_bytes())
}

fn find_switch(engines: &[PathBuf]) -> io::Result<Option<OffSwitch>> {
    let mut found = [false; SWITCHES.len()];
    for path in engines {
        let contents = fs::read(path)?;
        for (switch, found) in SWITCHES.iter().zip(&mut found) {
            let name = match switch {
                OffSwitch::Argument(name) => name.trim_start_matches('-'),
                OffSwitch::Variable(name, _) => name,
            };
            *found |= memmem::find(&contents, format!("\0{name}\0").as_bytes()).is_some();
        }
    }
    Ok(SWITCHES.into_iter().zip(found).find(|(_, found)| *found).map(|(switch, _)| switch))
}

/// All files in a folder that could be programs or libraries. Symlinks are skipped, so nothing is
/// visited twice.
fn collect(folder: &Path, files: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            collect(&entry.path(), files)?;
        } else if kind.is_file() {
            // Opening every file would take seconds. Programs need the executable flag; libraries
            // usually have it, but don't need it.
            let path = entry.path();
            let library =
                path.extension().is_some_and(|e| e == "dylib" || e == "so" || e == "node");
            if library || entry.metadata()?.permissions().mode() & 0o111 != 0 {
                files.push(path);
            }
        }
    }
    Ok(())
}
