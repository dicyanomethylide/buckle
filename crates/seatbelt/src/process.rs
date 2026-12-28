use std::convert::Infallible;
use std::ffi::{CStr, CString, OsStr, OsString, c_char, c_int};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::{fs, io, mem, ptr};

unsafe extern "C" {
    /// Undocumented. Makes the spawned process responsible for itself.
    fn responsibility_spawnattrs_setdisclaim(
        attributes: *mut libc::posix_spawnattr_t,
        disclaim: c_int,
    ) -> c_int;
}

/// The user's home folder from the account database. `$HOME` can be changed by anyone.
pub fn home_dir() -> io::Result<PathBuf> {
    // SAFETY: an all-zero `passwd` is valid, and the buffer outlives every pointer into it.
    unsafe {
        let mut entry: libc::passwd = mem::zeroed();
        let mut buffer = vec![0 as c_char; 16 * 1024];
        let mut found = ptr::null_mut();
        let status = libc::getpwuid_r(
            libc::getuid(),
            &mut entry,
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut found,
        );
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status));
        }
        if found.is_null() || entry.pw_dir.is_null() {
            return Err(io::Error::other("this user has no home folder"));
        }
        let home = CStr::from_ptr(entry.pw_dir).to_bytes().to_vec();
        Ok(PathBuf::from(OsString::from_vec(home)))
    }
}

/// Closes everything except stdio. An already open descriptor bypasses path rules.
///
/// Call only from a single-threaded process that uses no other descriptor afterwards.
pub fn close_inherited_descriptors() -> io::Result<()> {
    let mut open: Vec<c_int> = Vec::new();
    for entry in fs::read_dir("/dev/fd")? {
        open.extend(entry?.file_name().to_str().and_then(|name| name.parse::<c_int>().ok()));
    }
    for fd in open.into_iter().filter(|&fd| fd > 2) {
        // SAFETY: the caller promises that nothing else uses these descriptors. The one used for
        // the listing is already closed, so an error for it is expected.
        unsafe { libc::close(fd) };
    }
    Ok(())
}

/// Uses up the log entries that macOS withholds, so that those of the program started next appear.
///
/// The sandbox has to deny reading the extended attributes of `path`. macOS withholds eight entries
/// a minute from all programs together, so this helps for the first minute.
pub fn use_up_withheld_reports(path: &Path) -> io::Result<()> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    for i in 0..8 {
        // The names differ because macOS merges equal entries.
        let name = CString::new(format!("local.buckle.{i}"))?;
        // SAFETY: both strings outlive the call, and a null buffer of size 0 only asks for the size.
        // The call is meant to fail.
        unsafe { libc::getxattr(path.as_ptr(), name.as_ptr(), ptr::null_mut(), 0, 0, 0) };
    }
    Ok(())
}

/// Turns this process into `program`, without passing on any `DYLD_*` variables.
///
/// With `own_identity`, macOS attributes privacy requests such as camera access to the program
/// itself. Otherwise they count as requests of whatever started this process.
pub fn replace_process(
    program: &Path,
    args: &[OsString],
    variables: &[(&str, &str)],
    own_identity: bool,
) -> io::Result<Infallible> {
    let c_string = |text: &OsStr| CString::new(text.as_bytes()).map_err(io::Error::other);
    let path = c_string(program.as_os_str())?;
    let mut argv = vec![path.clone()];
    for arg in args {
        argv.push(c_string(arg)?);
    }
    let mut environment = Vec::new();
    for (name, value) in std::env::vars_os() {
        let replaced = variables.iter().any(|(new, _)| name == *new);
        if !replaced && !name.as_bytes().starts_with(b"DYLD_") {
            environment.push(c_string(&[name, value].join(OsStr::new("=")))?);
        }
    }
    for (name, value) in variables {
        environment.push(c_string(format!("{name}={value}").as_ref())?);
    }
    let argv = pointers(&argv);
    let environment = pointers(&environment);

    // SAFETY: the attributes are initialised before use, both arrays are NULL-terminated, and all
    // strings outlive the call. SETEXEC makes a successful call never return.
    unsafe {
        let mut attributes: libc::posix_spawnattr_t = ptr::null_mut();
        check(libc::posix_spawnattr_init(&mut attributes))?;
        // The Rust runtime ignores SIGPIPE; programs expect the default.
        let mut default_signals: libc::sigset_t = 0;
        libc::sigemptyset(&mut default_signals);
        libc::sigaddset(&mut default_signals, libc::SIGPIPE);
        check(libc::posix_spawnattr_setsigdefault(&mut attributes, &default_signals))?;
        let flags = libc::POSIX_SPAWN_SETEXEC | libc::POSIX_SPAWN_SETSIGDEF;
        check(libc::posix_spawnattr_setflags(&mut attributes, flags as _))?;
        if own_identity {
            check(responsibility_spawnattrs_setdisclaim(&mut attributes, 1))?;
        }
        let status = libc::posix_spawn(
            ptr::null_mut(),
            path.as_ptr(),
            ptr::null(),
            &attributes,
            argv.as_ptr(),
            environment.as_ptr(),
        );
        Err(io::Error::from_raw_os_error(status))
    }
}

fn pointers(strings: &[CString]) -> Vec<*mut c_char> {
    strings.iter().map(|s| s.as_ptr().cast_mut()).chain([ptr::null_mut()]).collect()
}

fn check(status: c_int) -> io::Result<()> {
    if status == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(status)) }
}
