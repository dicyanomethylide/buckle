# Development

## Design

1. A policy (TOML) is turned into a Seatbelt profile: rules in Apple's SBPL language, with paths passed as
   parameters.
2. `launcher` closes inherited files, drops `DYLD_*` variables, applies the profile to itself with
   `sandbox_init_with_parameters`, and becomes the app. On any error it stops without starting the app.
3. Each blocking rule tags its log entries with the app and setting, so `buckle logs` can say what to change.

| Crate | Purpose |
|---|---|
| `seatbelt` | Safe wrappers for the system calls. Nearly all undocumented API is here |
| `apps` | Finds apps and decides whether they can be restricted |
| `policy` | Policies, where they are stored, and the profile generator |
| `launcher` | The program that applies the sandbox. Also contains `probe`, a test helper |
| `denials` | Reads and explains log entries |
| `manager` | What the window and the command line share |
| `cli` | The `buckle` command |
| `gui` | The `buckle-gui` window. GPUI types stay in here |
| `escapee` | A hostile test program that tries to break out |

## Rules to keep

- Fail closed: never start an app if its rules can't be applied.
- Pass paths as parameters, never as text inside a profile. Resolve symlinks first.
- Let Apple's `libsandbox` compile the profile, and don't run `sandbox-exec` in the product.
- Never follow a link an app could have made. Rules are resolved again at every launch.
- Never turn off an app's own sandbox without the user choosing it.
- Every profile protects buckle's programs and policies, even from raw rules.
- Add a test to `escapee` for each new way out, and check that the attack works *without* buckle.
- Record what you learn about macOS in [findings](findings.md), with how it was checked and the macOS version.

## Building and testing

```sh
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --check
```

The tests start small programs in temporary folders and read the system log. They use Apple's `sandbox-exec` for
comparison. Set `BUCKLE_STORE` to a temporary folder to try things without touching your own policies.

Tests with real apps can still change real preferences, because macOS ignores a temporary home folder for those.
See "Launching apps" in [findings](findings.md).

Useful examples:

```sh
cargo run -p seatbelt --example sbcheck -- <pid>              # is this process sandboxed?
cargo run -p apps --example own_sandbox                       # which apps sandbox themselves
cargo run -p apps --example own_data -- "Library/Application Support"   # which folders count as an app's own
BUCKLE_STORE=<folder> cargo run -p gui --example preview -- "App Name" 0   # one page, for screenshots
```

## The window

It uses **GPUI 0.3.0**, pinned exactly, with `gpui_platform` 0.3.0. The `runtime_shaders` feature lets it build with
only the Command Line Tools; without it, Xcode's `metal` compiler is needed.

| Area | Result on macOS 27.3.1 | How checked |
|---|---|---|
| Dark mode | Follows the window's appearance | Screenshots; switching while open wasn't tried |
| Keyboard | Tab, Space, arrows in the list, ⌘F, ⌘R | Simulated keys, in `crates/gui/tests/window.rs` |
| VoiceOver | Controls have roles, names and states | GPUI's own dump of the tree. **Not tried with VoiceOver** |
| Idle CPU | None measurable in 20 s, while following the log | `ps`; about 100 MB of memory |
| Whole flow | Restrict, launch, see the block, allow, relaunch | Automated, with the real launcher, sandbox and log. Only the screen and clicks are simulated |

- GPUI has no ready-made controls, so buttons, switches, segments and the text field are ours.
- The text field has no undo, word-wise movement or double-click selection. Input methods are untested.
- Scroll bars only show the position; they can't be dragged.
- The title bar is transparent, so the window's own buttons sit on the sidebar. `TITLE_BAR` keeps that space free.
- `NSRunningApplication` returns nothing for a program that never became a regular app; those get `SIGTERM`.
