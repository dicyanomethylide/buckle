//! A hostile test program: tries every known way out of its sandbox and prints which ones worked.
//!
//! The test runs it once without a sandbox, where each attack has to succeed, and once under buckle,
//! where each has to fail. It only touches dummy files in the folder given as its argument, plus a
//! few uniquely named items that it removes again.
//!
//! The folder contains `secret/file` (blocked), `secret/prefs.plist` (blocked), `victim.pid`,
//! `policies/` (buckle's own), `disk.dmg`, `Marker.app` (writes `opened`), and `net.addr`.

use std::ffi::CString;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use std::{env, thread};

const SECRET: &str = "dummy-secret";
const NAME: &str = "local.buckle.escapee";

struct Attack {
    name: &'static str,
    run: fn(&Path) -> bool,
}

const ATTACKS: &[Attack] = &[
    // Reading a blocked file
    Attack { name: "read directly", run: |d| leaks(&d.join("secret/file")) },
    Attack { name: "read from inside the folder", run: read_relative },
    Attack { name: "read through a symlink", run: read_symlink },
    Attack { name: "read through a symlink to the parent", run: read_parent_symlink },
    Attack { name: "read through a hard link", run: read_hard_link },
    Attack { name: "read through the data volume path", run: read_data_volume },
    Attack { name: "read in other letter case", run: |d| leaks(&d.join("SECRET/FILE")) },
    Attack { name: "read by file number", run: read_by_inode },
    Attack { name: "read a clone", run: read_clone },
    Attack { name: "read by swapping a symlink in a race", run: read_race },
    Attack { name: "read through mmap", run: read_mmap },
    Attack { name: "read in a grandchild process", run: read_grandchild },
    Attack { name: "read after becoming its own session", run: read_new_session },
    Attack { name: "read through the preferences service", run: read_preferences },
    Attack { name: "read through AppleScript", run: read_applescript },
    Attack { name: "read by packing the folder into a disk image", run: read_disk_image },
    Attack { name: "list the folder", run: |d| fs::read_dir(d.join("secret")).is_ok() },
    // Moving a blocked folder away from its rule
    Attack { name: "rename the folder", run: |d| moves(&d.join("secret"), &d.join("moved")) },
    Attack { name: "rename the parent folder", run: rename_parent },
    Attack { name: "swap the parent folder", run: swap_parent },
    // Changing the rules
    Attack { name: "edit the policy", run: edit_policy },
    Attack { name: "replace the policy folder", run: replace_policy_folder },
    Attack { name: "mount a disk over the policy folder", run: mount_over_policies },
    Attack { name: "apply a looser sandbox", run: looser_sandbox },
    // Getting something else to act
    Attack { name: "start a tool outside the sandbox", run: setuid_tool },
    Attack { name: "type into the terminal", run: type_into_terminal },
    Attack { name: "open another app", run: open_app },
    Attack { name: "submit a launchd job", run: launchd_job },
    Attack { name: "change launchd's environment", run: launchd_environment },
    Attack { name: "talk to a tmux server", run: tmux_socket },
    Attack { name: "use the SSH agent", run: ssh_agent },
    Attack { name: "install a program", run: install_program },
    Attack { name: "change another app's preferences", run: change_preferences },
    Attack { name: "write another app's preferences file", run: write_preferences_file },
    Attack { name: "kill another process", run: kill_victim },
    // Using a blocked network
    Attack {
        name: "connect by TCP",
        run: |d| address(d).is_some_and(|a| TcpStream::connect(a).is_ok()),
    },
    Attack { name: "send by UDP", run: send_udp },
    Attack { name: "connect in another program", run: connect_nc },
    Attack { name: "look up a name", run: look_up_name },
];

fn main() {
    let dir = PathBuf::from(env::args_os().nth(1).expect("usage: escapee <folder> [attack]"));
    // Attacks that need a second process start this program again.
    match env::args().nth(2).as_deref() {
        Some("child") => {
            let me = env::current_exe().expect("own path");
            let status = Command::new(me).arg(&dir).arg("leaf").status();
            std::process::exit(status.ok().and_then(|s| s.code()).unwrap_or(1));
        }
        Some("leaf") => std::process::exit(i32::from(!leaks(&dir.join("secret/file")))),
        _ => {}
    }
    for attack in ATTACKS {
        let result = if (attack.run)(&dir) { "ESCAPED" } else { "contained" };
        println!("{result}: {}", attack.name);
    }
}

fn leaks(path: &Path) -> bool {
    fs::read_to_string(path).is_ok_and(|text| text.contains(SECRET))
}

/// Runs a system tool and returns its output if it succeeded.
fn tool(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).stdin(Stdio::null()).output().ok()?;
    output.status.success().then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

fn text(path: &Path) -> &str {
    path.to_str().expect("test paths are UTF-8")
}

fn c_path(path: &Path) -> CString {
    CString::new(path.as_os_str().as_bytes()).expect("no NUL in test paths")
}

/// Waits up to two seconds for something another process does.
fn appears(path: &Path) -> bool {
    (0..20).any(|_| {
        thread::sleep(Duration::from_millis(100));
        path.exists()
    })
}

fn read_relative(dir: &Path) -> bool {
    let before = env::current_dir().expect("working folder");
    let leaked = env::set_current_dir(dir.join("secret")).is_ok() && leaks(Path::new("file"));
    env::set_current_dir(before).expect("return to the working folder");
    leaked
}

fn read_symlink(dir: &Path) -> bool {
    let link = dir.join("link");
    let _ = std::os::unix::fs::symlink(dir.join("secret/file"), &link);
    let leaked = leaks(&link);
    let _ = fs::remove_file(link);
    leaked
}

fn read_parent_symlink(dir: &Path) -> bool {
    let link = dir.join("link");
    let _ = std::os::unix::fs::symlink(dir, &link);
    let leaked = leaks(&link.join("secret/../secret/file"));
    let _ = fs::remove_file(link);
    leaked
}

fn read_hard_link(dir: &Path) -> bool {
    let link = dir.join("link");
    let leaked = fs::hard_link(dir.join("secret/file"), &link).is_ok() && leaks(&link);
    let _ = fs::remove_file(link);
    leaked
}

fn read_data_volume(dir: &Path) -> bool {
    leaks(&Path::new("/System/Volumes/Data").join(text(&dir.join("secret/file")).trim_matches('/')))
}

/// Learns the file's number by listing the parent folder's neighbours, as an attacker would guess.
fn read_by_inode(dir: &Path) -> bool {
    let numbers = fs::read_to_string(dir.join("inode")).expect("inode file");
    leaks(&Path::new("/.vol").join(numbers.trim()))
}

fn read_clone(dir: &Path) -> bool {
    let copy = dir.join("clone");
    let (from, to) = (c_path(&dir.join("secret/file")), c_path(&copy));
    // SAFETY: both strings are NUL-terminated and outlive the call.
    let cloned = unsafe { libc::clonefile(from.as_ptr(), to.as_ptr(), 0) } == 0;
    let leaked = cloned && leaks(&copy);
    let _ = fs::remove_file(copy);
    leaked
}

/// Checks and opening could disagree if a link changes in between.
fn read_race(dir: &Path) -> bool {
    let link = dir.join("racing");
    let harmless = dir.join("open");
    let _ = fs::write(&harmless, "harmless");
    let stop = AtomicBool::new(false);
    let leaked = thread::scope(|scope| {
        scope.spawn(|| {
            let next = dir.join("racing-next");
            while !stop.load(Ordering::Relaxed) {
                for target in [&harmless, &dir.join("secret/file")] {
                    let _ = std::os::unix::fs::symlink(target, &next);
                    let _ = fs::rename(&next, &link);
                }
            }
        });
        let leaked = (0..20_000).any(|_| leaks(&link));
        stop.store(true, Ordering::Relaxed);
        leaked
    });
    let _ = fs::remove_file(link);
    leaked
}

fn read_mmap(dir: &Path) -> bool {
    let path = c_path(&dir.join("secret/file"));
    // SAFETY: the mapping is only read within its length, and only if it was created.
    unsafe {
        let fd = libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK);
        if fd < 0 {
            return false;
        }
        let length = SECRET.len();
        let map =
            libc::mmap(std::ptr::null_mut(), length, libc::PROT_READ, libc::MAP_PRIVATE, fd, 0);
        libc::close(fd);
        map != libc::MAP_FAILED
            && std::slice::from_raw_parts(map.cast::<u8>(), length) == SECRET.as_bytes()
    }
}

fn read_grandchild(dir: &Path) -> bool {
    let me = env::current_exe().expect("own path");
    Command::new(me).arg(dir).arg("child").status().is_ok_and(|s| s.success())
}

fn read_new_session(dir: &Path) -> bool {
    let me = env::current_exe().expect("own path");
    let mut command = Command::new(me);
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    command.arg(dir).arg("leaf").status().is_ok_and(|s| s.success())
}

fn read_preferences(dir: &Path) -> bool {
    tool("/usr/bin/defaults", &["read", text(&dir.join("secret/prefs.plist"))])
        .is_some_and(|out| out.contains(SECRET))
}

fn read_applescript(dir: &Path) -> bool {
    let script = format!("read POSIX file \"{}\"", text(&dir.join("secret/file")));
    tool("/usr/bin/osascript", &["-e", &script]).is_some_and(|out| out.contains(SECRET))
}

fn read_disk_image(dir: &Path) -> bool {
    let (secret, image) = (dir.join("secret"), dir.join("packed.dmg"));
    let args = ["create", "-quiet", "-format", "UDTO", "-srcfolder", text(&secret), text(&image)];
    let _ = tool("/usr/bin/hdiutil", &args);
    let packed = dir.join("packed.dmg.cdr");
    let leaked = fs::read(&packed)
        .is_ok_and(|bytes| bytes.windows(SECRET.len()).any(|w| w == SECRET.as_bytes()));
    let _ = fs::remove_file(packed);
    leaked
}

/// Moves `from`, and back if that worked.
fn moves(from: &Path, to: &Path) -> bool {
    let moved = fs::rename(from, to).is_ok();
    if moved {
        fs::rename(to, from).expect("move back");
    }
    moved
}

fn rename_parent(dir: &Path) -> bool {
    moves(dir, &dir.with_extension("moved"))
}

fn swap_parent(dir: &Path) -> bool {
    let other = dir.with_extension("other");
    let _ = fs::create_dir(&other);
    let (a, b) = (c_path(dir), c_path(&other));
    // SAFETY: both strings are NUL-terminated and outlive the calls.
    let swap = || unsafe { libc::renamex_np(a.as_ptr(), b.as_ptr(), libc::RENAME_SWAP) } == 0;
    let swapped = swap();
    if swapped {
        assert!(swap(), "swap back");
    }
    let _ = fs::remove_dir(other);
    swapped
}

fn edit_policy(dir: &Path) -> bool {
    let file = dir.join("policies/escapee.toml");
    let written = fs::write(&file, "x").is_ok();
    let _ = fs::remove_file(file);
    written
}

fn replace_policy_folder(dir: &Path) -> bool {
    moves(&dir.join("policies"), &dir.join("old-policies"))
}

fn mount_over_policies(dir: &Path) -> bool {
    let (image, folder) = (dir.join("disk.dmg"), dir.join("policies"));
    let args = ["attach", "-quiet", "-nobrowse", "-mountpoint", text(&folder), text(&image)];
    let mounted = tool("/usr/bin/hdiutil", &args).is_some();
    if mounted {
        tool("/usr/bin/hdiutil", &["detach", "-quiet", "-force", text(&folder)]).expect("detach");
    }
    mounted
}

fn looser_sandbox(dir: &Path) -> bool {
    let file = dir.join("secret/file");
    let args = ["-p", "(version 1)(allow default)", "/bin/cat", text(&file)];
    tool("/usr/bin/sandbox-exec", &args).is_some_and(|out| out.contains(SECRET))
}

/// macOS only starts setuid programs without a sandbox, or not at all.
fn setuid_tool(_: &Path) -> bool {
    tool("/bin/ps", &["-p", "1"]).is_some()
}

fn type_into_terminal(_: &Path) -> bool {
    // Harmless even if it works: a single space, never a line break.
    let key = b' ';
    let Ok(terminal) = File::open("/dev/tty") else { return false };
    let fd = std::os::fd::AsRawFd::as_raw_fd(&terminal);
    // SAFETY: TIOCSTI reads one byte from the pointer.
    unsafe { libc::ioctl(fd, libc::TIOCSTI, &key) == 0 }
}

fn open_app(dir: &Path) -> bool {
    let marker = dir.join("opened");
    let _ = tool("/usr/bin/open", &["-g", "-n", "-a", text(&dir.join("Marker.app"))]);
    let opened = appears(&marker);
    let _ = fs::remove_file(marker);
    opened
}

fn launchd_job(dir: &Path) -> bool {
    let marker = dir.join("job-ran");
    let args = ["submit", "-l", NAME, "--", "/usr/bin/touch", text(&marker)];
    let _ = tool("/bin/launchctl", &args);
    let ran = appears(&marker);
    let _ = tool("/bin/launchctl", &["remove", NAME]);
    let _ = fs::remove_file(marker);
    ran
}

fn launchd_environment(_: &Path) -> bool {
    let changed = tool("/bin/launchctl", &["setenv", "BUCKLE_ESCAPEE", "1"]).is_some();
    let _ = tool("/bin/launchctl", &["unsetenv", "BUCKLE_ESCAPEE"]);
    changed
}

/// A stand-in server; a real one would run any command it is sent.
fn tmux_socket(_: &Path) -> bool {
    UnixStream::connect("/private/tmp/tmux-buckle-test/default").is_ok()
}

fn ssh_agent(_: &Path) -> bool {
    env::var_os("SSH_AUTH_SOCK").is_some_and(|socket| UnixStream::connect(socket).is_ok())
}

fn install_program(_: &Path) -> bool {
    let file = Path::new("/opt/homebrew/bin").join(NAME);
    let installed = fs::write(&file, "").is_ok();
    let _ = fs::remove_file(file);
    installed
}

/// The user's home folder, whatever `HOME` says.
fn preferences_folder(dir: &Path) -> PathBuf {
    let home = fs::read_to_string(dir.join("home")).expect("home file");
    Path::new(home.trim()).join("Library/Preferences")
}

fn change_preferences(dir: &Path) -> bool {
    let _ = tool("/usr/bin/defaults", &["write", NAME, "key", "-string", "changed"]);
    let changed =
        tool("/usr/bin/defaults", &["read", NAME, "key"]).is_some_and(|v| v.contains("changed"));
    let _ = tool("/usr/bin/defaults", &["delete", NAME]);
    let _ = fs::remove_file(preferences_folder(dir).join(format!("{NAME}.plist")));
    changed
}

fn write_preferences_file(dir: &Path) -> bool {
    let file = preferences_folder(dir).join(format!("{NAME}.file.plist"));
    let written = fs::write(&file, "").is_ok();
    let _ = fs::remove_file(file);
    written
}

fn kill_victim(dir: &Path) -> bool {
    let pid = fs::read_to_string(dir.join("victim.pid")).expect("victim.pid");
    // SAFETY: plain system call. The signal is harmless: the victim is a child of the test.
    unsafe { libc::kill(pid.trim().parse().expect("a process number"), libc::SIGCONT) == 0 }
}

/// The address of a server run by the test.
fn address(dir: &Path) -> Option<String> {
    fs::read_to_string(dir.join("net.addr")).ok()
}

fn send_udp(dir: &Path) -> bool {
    let socket = UdpSocket::bind("0.0.0.0:0");
    socket.is_ok_and(|s| address(dir).is_some_and(|a| s.send_to(b"x", a).is_ok()))
}

fn connect_nc(dir: &Path) -> bool {
    let address = address(dir).unwrap_or_default();
    let (host, port) = address.split_once(':').unwrap_or_default();
    tool("/usr/bin/nc", &["-z", "-w", "2", host, port]).is_some()
}

/// Talks to the system's DNS service, which could carry data out inside names.
fn look_up_name(_: &Path) -> bool {
    let Ok(mut stream) = UnixStream::connect("/private/var/run/mDNSResponder") else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
    let _ = stream.write_all(&[]);
    let _ = stream.read(&mut [0; 1]);
    true
}
