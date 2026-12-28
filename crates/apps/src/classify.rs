use std::fs;
use std::path::Path;

use plist::Dictionary;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Supported,
    MayBreak,
    Unsupported,
}

/// Whether buckle can restrict an app, and why not if it can't. See also [`crate::OwnSandbox`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Compatibility {
    pub verdict: Verdict,
    pub reason: String,
}

const APP_SANDBOX: &str = "com.apple.security.app-sandbox";

pub fn bundle(path: &Path, entitlements: &Dictionary) -> Compatibility {
    if path.starts_with("/System") {
        return unsupported("Apple's own app; macOS refuses to start it from another program");
    }
    if uses_app_sandbox(entitlements) {
        return unsupported(
            "already uses Apple's App Sandbox, which can't be combined with another",
        );
    }
    if contains_app(&path.join("Contents/MacOS")) {
        return may_break("starts helper apps, which are blocked unless it may open other apps");
    }
    supported()
}

pub fn tool(entitlements: &Dictionary) -> Compatibility {
    if uses_app_sandbox(entitlements) {
        return unsupported(
            "already uses Apple's App Sandbox, which can't be combined with another",
        );
    }
    supported()
}

fn uses_app_sandbox(entitlements: &Dictionary) -> bool {
    entitlements.get(APP_SANDBOX).and_then(|v| v.as_boolean()) == Some(true)
}

fn contains_app(folder: &Path) -> bool {
    children(folder).iter().any(|name| name.ends_with(".app"))
}

fn children(folder: &Path) -> Vec<String> {
    let entries = fs::read_dir(folder).into_iter().flatten().flatten();
    entries.filter_map(|e| e.file_name().into_string().ok()).collect()
}

fn supported() -> Compatibility {
    Compatibility { verdict: Verdict::Supported, reason: "no known conflicts".into() }
}

fn may_break(reason: &str) -> Compatibility {
    Compatibility { verdict: Verdict::MayBreak, reason: reason.into() }
}

fn unsupported(reason: &str) -> Compatibility {
    Compatibility { verdict: Verdict::Unsupported, reason: reason.into() }
}
