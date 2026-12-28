//! Starting and quitting apps, and asking macOS for their icons.

use std::ffi::{CString, c_void};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};
use std::{ptr, slice, thread};

use apps::App;
use manager::Buckle;
use objc2::rc::{Allocated, Retained, autoreleasepool};
use objc2::runtime::AnyObject;
use objc2::{class, msg_send};
use objc2_core_foundation::{CGPoint, CGRect, CGSize};
use objc2_core_graphics::CGImage;
use policy::Mode;

#[link(name = "AppKit", kind = "framework")]
unsafe extern "C" {}

/// Long enough to answer a "save changes?" question.
const QUIT_TIMEOUT: Duration = Duration::from_secs(30);
/// An app that fails to start usually does so within this time.
const STARTUP: Duration = Duration::from_millis(1500);
const POLL: Duration = Duration::from_millis(100);

/// Quits every running copy of `app` and waits until they are closed.
pub fn quit(app: &App) -> Result<(), String> {
    // Looked up now, because an old process ID may belong to something else by now.
    for running in manager::running(app)? {
        ask_to_quit(running.pid);
    }
    let deadline = Instant::now() + QUIT_TIMEOUT;
    while !manager::running(app)?.is_empty() {
        if Instant::now() > deadline {
            return Err(format!("{} is still open. Quit it, then try again.", app.name));
        }
        thread::sleep(POLL);
    }
    Ok(())
}

/// Like the app's own Quit command: it may refuse, or ask to save first.
fn ask_to_quit(pid: i32) {
    // SAFETY: documented AppKit methods with matching types, usable on any thread. The first may
    // return nil.
    unsafe {
        let app: Option<Retained<AnyObject>> = msg_send![
            class!(NSRunningApplication),
            runningApplicationWithProcessIdentifier: pid
        ];
        match app {
            Some(app) => {
                let _: bool = msg_send![&*app, terminate];
            }
            // Never became a regular app, so it has no Quit command.
            None => {
                libc::kill(pid, libc::SIGTERM);
            }
        }
    }
}

/// Starts `app` under its saved policy, and waits a moment to see that it stays open.
pub fn start(buckle: &Buckle, app: &App, mode: Mode) -> Result<Child, String> {
    // The app inherits no output, so find out beforehand why a policy can't be enforced.
    buckle.check(&buckle.store().file(&manager::app_ref(app)))?;
    let mut child = buckle
        .launch_command(app, mode)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .current_dir("/")
        .process_group(0)
        .spawn()
        .map_err(|e| format!("cannot start {}: {e}", app.name))?;
    let deadline = Instant::now() + STARTUP;
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(status)) if !status.success() => {
                return Err(format!(
                    "{} closed right after starting ({status}). Activity may show why.",
                    app.name
                ));
            }
            Ok(Some(_)) => break,
            Ok(None) => thread::sleep(POLL),
            Err(e) => return Err(format!("cannot watch {}: {e}", app.name)),
        }
    }
    Ok(child)
}

/// The icon Finder shows, as PNG data. Slower than reading the bundle, but works for every app.
pub fn icon(path: &Path) -> Option<Vec<u8>> {
    let path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut area = CGRect::new(CGPoint::new(0., 0.), CGSize::new(128., 128.));
    // SAFETY: the types match the documented methods, and only the copied bytes outlive the pool.
    autoreleasepool(|_| unsafe {
        let path: Option<Retained<AnyObject>> =
            msg_send![class!(NSString), stringWithUTF8String: path.as_ptr()];
        let workspace: Retained<AnyObject> = msg_send![class!(NSWorkspace), sharedWorkspace];
        let image: Option<Retained<AnyObject>> = msg_send![&*workspace, iconForFile: &*path?];
        let image: *mut CGImage = msg_send![
            &*image?,
            CGImageForProposedRect: &mut area,
            context: ptr::null::<AnyObject>(),
            hints: ptr::null::<AnyObject>()
        ];
        let image = image.as_ref()?;
        let bitmap: Allocated<AnyObject> = msg_send![class!(NSBitmapImageRep), alloc];
        let bitmap: Option<Retained<AnyObject>> = msg_send![bitmap, initWithCGImage: image];
        let options: Retained<AnyObject> = msg_send![class!(NSDictionary), dictionary];
        let png: Option<Retained<AnyObject>> =
            msg_send![&*bitmap?, representationUsingType: PNG, properties: &*options];
        let png = png?;
        let bytes: *const c_void = msg_send![&*png, bytes];
        let length: usize = msg_send![&*png, length];
        (!bytes.is_null()).then(|| slice::from_raw_parts(bytes.cast::<u8>(), length).to_vec())
    })
}

/// `NSBitmapImageFileTypePNG`
const PNG: usize = 4;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_icons_that_are_only_in_an_asset_catalogue() {
        let png = icon(Path::new("/System/Applications/Calculator.app")).unwrap();
        assert!(png.starts_with(b"\x89PNG"));
    }
}
