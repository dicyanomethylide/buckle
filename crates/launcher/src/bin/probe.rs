//! Test helper: attempts operations in order and prints how each one ended.
//!
//! Operations: `read:PATH`, `write:PATH`, `connect:ADDR`, `run:PROGRAM`, `fds`, `env:PREFIX`,
//! `sleep:SECONDS`, and `child`, which passes the remaining operations to a child process.
//!
//! Started as an app without arguments, it takes them from the lines of `Contents/Resources/ops` and
//! writes its report to `report` next to the bundle.

use std::io::{self, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::time::Duration;
use std::{env, fs, thread};

fn main() {
    let mut ops: Vec<String> = env::args().skip(1).collect();
    let resources = env::current_exe().expect("own path").with_file_name("../Resources");
    let mut report = None;
    if ops.is_empty() {
        let text = fs::read_to_string(resources.join("ops")).expect("operations");
        ops = text.lines().map(str::to_owned).collect();
        report = Some(fs::File::create(resources.join("../../../report")).expect("report"));
    }
    for (i, op) in ops.iter().enumerate() {
        let (name, arg) = op.split_once(':').unwrap_or((op, ""));
        let result = match name {
            // `read_dir` for folders, so both kinds of path can be probed.
            "read" if fs::metadata(arg).is_ok_and(|m| m.is_dir()) => fs::read_dir(arg).map(drop),
            "read" => fs::read(arg).map(drop),
            "write" => fs::write(arg, "probe"),
            "connect" => TcpStream::connect_timeout(
                &arg.parse().expect("connect needs IP:PORT"),
                Duration::from_secs(3),
            )
            .map(drop),
            "run" => Command::new(arg).stdout(Stdio::null()).status().map(drop),
            "fds" => {
                let mut fds: Vec<i32> =
                    (0..256).filter(|fd| fs::metadata(format!("/dev/fd/{fd}")).is_ok()).collect();
                fds.sort();
                println!("fds {fds:?}");
                continue;
            }
            "env" => {
                let names = env::vars_os().filter_map(|(k, _)| k.into_string().ok());
                println!("env {:?}", names.filter(|k| k.starts_with(arg)).collect::<Vec<_>>());
                continue;
            }
            "sleep" => {
                thread::sleep(Duration::from_secs(arg.parse().expect("sleep needs seconds")));
                continue;
            }
            "child" => {
                let me = env::current_exe().expect("own path");
                match Command::new(me).args(&ops[i + 1..]).status() {
                    Ok(_) => return,
                    Err(e) => Err(e),
                }
            }
            _ => Err(io::Error::other("unknown operation")),
        };
        let line = match result {
            Ok(()) => format!("{name} ok"),
            Err(e) => match e.raw_os_error() {
                Some(code) => format!("{name} errno {code}"),
                None => format!("{name} failed: {e}"),
            },
        };
        println!("{line}");
        if let Some(report) = &mut report {
            writeln!(report, "{line}").expect("write the report");
        }
    }
}
