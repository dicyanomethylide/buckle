# buckle

Choose what each Mac app may access, then launch it under those rules. Like
[Flatseal](https://github.com/tchx84/Flatseal), but for macOS.

buckle can block an app from your files, SSH keys, other apps' data, the network and more. macOS itself
enforces the rules with Seatbelt, its built-in sandbox. Installed apps are never modified.

```console
$ buckle try --block ~/Documents ls ~/Documents
ls: /Users/you/Documents: Permission denied
```

There is a window (`buckle-gui`) and a command-line tool (`buckle`). Both use the same policies.

## Know this first

- **Rules only apply to apps launched from buckle.** Opening an app from Finder, the Dock or Spotlight starts it
  without restrictions.
- **Some apps can't be restricted:** apps that already use Apple's App Sandbox, which includes nearly everything from
  the Mac App Store, and Apple's own apps. buckle labels them.
- **The network can't be filtered by website.** It is off, this Mac only, or full.
- **Camera, microphone and similar permissions** stay in System Settings.
- **It relies on undocumented parts of macOS**, which Apple can change. It has only been tested on macOS 27.3.1 on
  Apple silicon.
- buckle hasn't had an independent security review. Don't rely on it alone to run malware safely.

[What buckle can and can't promise](docs/compatibility.md#what-buckle-can-promise) has the details.

## Install

There are no ready-made downloads yet. To build it, you need the Xcode Command Line Tools
(`xcode-select --install`) and [Rust](https://rustup.rs); it was built with Rust 1.101.

```sh
cargo build --release --workspace
target/release/buckle-gui
```

To move the programs elsewhere, keep `buckle`, `buckle-gui` and `launcher` in the same folder.

## Use

**In the window:** select an app, choose **Restrict This App**, change its permissions, and press **Launch**. If
something stops working, the **Activity** tab shows what was blocked and offers to allow it.

**In a terminal:**

```sh
buckle list                                        # apps, and whether they can be restricted
buckle set "My App" documents=none network=this-mac
buckle path "My App" ~/Movies read-only
buckle run "My App"
buckle logs "My App"                               # what was blocked, and how to allow it

buckle try --read-only-all --network off zsh       # a restricted shell, nothing saved
```

The [guide](docs/guide.md) explains every setting, learning mode, and apps such as Electron ones that need an
extra choice.

## Documentation

- [Guide](docs/guide.md): settings, finding out what an app needs, and solving problems
- [Compatibility](docs/compatibility.md): tested apps, and what buckle can promise
- [Development](docs/development.md): how it works, building and testing
- [Findings](docs/findings.md): how Seatbelt really behaves, and how each claim was checked
- [Sandbox operations](docs/sbpl-operations.md): what each of the 210 operations controls

## License

Copyright © 2026 dicyanomethylide

buckle is free software under the [GNU General Public License](LICENSE), version 3 or any later version. It comes
with no warranty.
