//! Minimal safe wrappers around the system calls buckle needs, most of them undocumented.
//!
//! The declarations were confirmed by disassembly on macOS 27.3.1 (26C91); see
//! `docs/findings.md`.

mod process;

pub use process::{
    close_inherited_descriptors, home_dir, replace_process, use_up_withheld_reports,
};

use std::ffi::{CStr, CString, NulError, OsStr, c_char, c_int};
use std::os::unix::ffi::OsStrExt;
use std::{fmt, io, ptr};

/// `flags` value meaning "`profile` is SBPL source text".
const PROFILE_IS_STRING: u64 = 0;

const FILTER_NONE: c_int = 0;
const FILTER_PATH: c_int = 1;
/// Keeps our own queries out of the violation log.
const CHECK_NO_REPORT: c_int = 0x4000_0000;

unsafe extern "C" {
    fn sandbox_init_with_parameters(
        profile: *const c_char,
        flags: u64,
        parameters: *const *const c_char,
        errorbuf: *mut *mut c_char,
    ) -> c_int;
    fn sandbox_free_error(errorbuf: *mut c_char);
    fn sandbox_check(pid: c_int, operation: *const c_char, filter: c_int, ...) -> c_int;
}

#[derive(Debug)]
pub enum Error {
    /// The profile, a parameter or an operation contains a NUL byte.
    Nul(NulError),
    /// Seatbelt rejected the profile or refused to apply it.
    Sandbox(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Nul(e) => write!(f, "sandbox input contains a NUL byte: {e}"),
            Error::Sandbox(message) => write!(f, "{}", message.trim_end()),
        }
    }
}

impl std::error::Error for Error {}

impl From<NulError> for Error {
    fn from(e: NulError) -> Self {
        Error::Nul(e)
    }
}

/// Compiles `profile` and irrevocably applies it to the current process.
///
/// Each parameter is available in the profile as `(param "KEY")`.
pub fn apply(profile: &str, params: &[(&str, &OsStr)]) -> Result<(), Error> {
    let profile = CString::new(profile)?;
    let mut strings = Vec::with_capacity(params.len() * 2);
    for (key, value) in params {
        strings.push(CString::new(*key)?);
        strings.push(CString::new(value.as_bytes())?);
    }
    let mut pointers: Vec<*const c_char> = strings.iter().map(|s| s.as_ptr()).collect();
    pointers.push(ptr::null());

    let mut errorbuf = ptr::null_mut();
    // SAFETY: `profile` and `strings` outlive the call, `pointers` is a NULL-terminated list of
    // key/value pairs, and `errorbuf` is a valid out-pointer.
    let status = unsafe {
        sandbox_init_with_parameters(
            profile.as_ptr(),
            PROFILE_IS_STRING,
            pointers.as_ptr(),
            &mut errorbuf,
        )
    };

    let message = (!errorbuf.is_null()).then(|| {
        // SAFETY: a non-null `errorbuf` is a NUL-terminated string that we must release once.
        unsafe {
            let message = CStr::from_ptr(errorbuf).to_string_lossy().into_owned();
            sandbox_free_error(errorbuf);
            message
        }
    });
    if status == 0 {
        Ok(())
    } else {
        Err(Error::Sandbox(message.unwrap_or_else(|| "unknown sandbox error".into())))
    }
}

/// Whether process `pid` is sandboxed at all.
pub fn is_sandboxed(pid: i32) -> io::Result<bool> {
    // SAFETY: a null operation with no filter is the documented-by-use "is sandboxed" query.
    check_result(unsafe { sandbox_check(pid, ptr::null(), FILTER_NONE | CHECK_NO_REPORT) })
}

/// Whether the sandbox of process `pid` denies `operation`, optionally on `path`.
///
/// `path` must exist: macOS answers "denied" for any missing path, whatever the rules say.
pub fn is_denied(pid: i32, operation: &str, path: Option<&OsStr>) -> io::Result<bool> {
    let operation = CString::new(operation)?;
    let status = match path {
        // SAFETY: both strings are NUL-terminated and outlive the call; the path filter takes
        // exactly one variadic string.
        Some(path) => {
            let path = CString::new(path.as_bytes())?;
            unsafe {
                sandbox_check(pid, operation.as_ptr(), FILTER_PATH | CHECK_NO_REPORT, path.as_ptr())
            }
        }
        // SAFETY: `operation` is NUL-terminated and no filter means no variadic arguments.
        None => unsafe { sandbox_check(pid, operation.as_ptr(), FILTER_NONE | CHECK_NO_REPORT) },
    };
    check_result(status)
}

fn check_result(status: c_int) -> io::Result<bool> {
    match status {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(io::Error::last_os_error()),
    }
}
