//! Asks the kernel what the sandbox of a running process denies.
//!
//! Usage: `sbcheck <pid> [<operation> [<path>]]`

fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let pid = args
        .first()
        .and_then(|a| a.to_str()?.parse().ok())
        .expect("usage: sbcheck <pid> [<operation> [<path>]]");
    let result = match args.get(1) {
        None => seatbelt::is_sandboxed(pid).map(|s| if s { "sandboxed" } else { "unsandboxed" }),
        Some(op) => {
            let op = op.to_str().expect("operation must be UTF-8");
            seatbelt::is_denied(pid, op, args.get(2).map(|p| p.as_os_str()))
                .map(|denied| if denied { "denied" } else { "allowed" })
        }
    };
    match result {
        Ok(answer) => println!("{answer}"),
        Err(e) => {
            eprintln!("sbcheck: {e}");
            std::process::exit(1);
        }
    }
}
