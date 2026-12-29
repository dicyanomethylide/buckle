# Findings

Every entry was checked on **macOS 27.3.1 (26C91), arm64 (Apple M4), SIP on**.
Tools: Rust 1.101.0, Command Line Tools 27.3.0.0.1796019205 (no Xcode), and a disassembler.

"Test" means an automated test in this repository.

## The API

| Claim | How checked |
|---|---|
| `int sandbox_init_with_parameters(const char *profile, uint64_t flags, const char *const params[], char **errorbuf)` | Disassembly of `libsystem_sandbox.dylib`; used by every test |
| `flags`: 0 = SBPL text, 1 = named profile, 3 = file path; 2 and 4 = profile name passed straight to the kernel; anything else fails with "bad flags" | Disassembly. Only 0 was exercised |
| `params` alternates key, value and ends with NULL. Pointers are kept, not copied, so strings must outlive the call | Disassembly of `sandbox_set_param` |
| Errors must be released with `sandbox_free_error`, not `free`, because one message is a static buffer | Disassembly |
| `sandbox_init_with_parameters` loads `libsandbox.1.dylib` and calls create/set params, compile, then apply. `sandbox-exec` makes the same calls directly | Disassembly of both |
| Launcher and `sandbox-exec` enforce the same profile identically | Test `matches_sandbox_exec` (4 profiles, 6 operations) |
| `sandbox_check(pid, operation, filter, ...)` answers for **another** running process: 0 allowed, 1 denied. Filter 1 = path; `0x40000000` suppresses logging | Disassembly; test `restrictions_are_visible_from_outside` |
| This build has 210 operations, described in [sbpl-operations.md](sbpl-operations.md) | Table and limit in `libsandbox` |

## Enforcement

| Claim | How checked |
|---|---|
| The sandbox survives `exec` and is inherited by children | Tests |
| **A sandboxed process can't apply a different profile, even if the outer one is allow-all.** An equivalent profile is accepted | `sandbox-exec` inside `sandbox-exec`; test `refuses_to_start_inside_a_different_sandbox` |
| Rules follow the real path: symlinks, `/tmp`, `/System/Volumes/Data/...`, other letter case and Unicode forms don't bypass them. `/.vol/<dev>/<inode>` doesn't either | Tests; `/.vol` by hand |
| Parameters handle spaces, quotes, parentheses, `$` and emoji | Test |
| **Renaming a parent folder bypasses a plain `subpath` rule.** Adding `(deny file-write-unlink (path-ancestors (param "X")))` prevents it | Test `renaming_a_parent_folder_needs_its_own_rule` |
| **Swapping a folder for a link widened the next launch.** An app deleted a folder it could write to and put a link to a blocked one there; the launcher then followed it. Now the folders in settings can't be replaced, and an added path that has become a link is refused | Done by hand before the fix; tests `folders_in_rules_cannot_be_swapped_for_links` and `a_planted_link_does_not_widen_the_next_launch` |
| `(vnode-type SYMLINK)` with `file-write-create` stops creating or moving a link to a path. Swapping two entries with `renamex_np` gets past it, but needs `file-write-unlink` for the path | By hand |
| `(prefix (param "X"))` matches every path that starts with X | By hand; test `other_apps_data_is_blocked_but_not_the_apps_own` |
| Hard links made *before* launch bypass a folder rule. A sandboxed app can't create one to a denied file | Test |
| **`open` escapes the sandbox**: an app started through Launch Services is unrestricted. `(deny lsopen)` stops it | A test app read a denied file; seen for real in a game |
| `(deny network*)` also blocks local Unix sockets, including DNS (`mDNSResponder`) and syslog | Denial log |

### Which rule wins (checked with `sandbox-exec`)

1. A rule for an exact operation beats a wildcard: `file-read-data` beats `file-read*`, in any order.
2. For the same operation, a rule with a filter (such as a path) beats one without.
3. Only then does the later rule win.

So generated path rules mostly use `file-read*` and `file-write*`, always with a path, from outer to inner folder.
The narrower `file-write-unlink` and `file-write-create` only appear where a rule has to win over all of them.
buckle's own files are protected with every write operation by name, so raw rules can't undo it.

### Ways out of the sandbox

| Route | Result |
|---|---|
| Launch Services (`open`) | **Escapes**; blocked by `(deny lsopen)` |
| XPC services inside the app's bundle | **Escape**: macOS starts them itself. Blocked by denying each service name |
| Web views and background downloads with the network denied | **Escape**: Apple's processes do the transfer. Blocked by denying `com.apple.WebKit.Networking` and `com.apple.nsurlsessiond` |
| `launchctl bootstrap` and `submit` | Already refused for any sandboxed process; the same job ran without a sandbox |
| `osascript` with `do shell script` | Stays inside the sandbox |
| Apple Events to other apps | Blocked by `(deny appleevent-send)`. Left on by default, because macOS asks the user first |
| `crontab`, file cloning, hard links, swapping a parent folder | Refused |
| **Typing into the terminal** (`TIOCSTI`) | **Escapes**: the shell runs what a restricted tool typed. Always blocked |
| **Mounting a disk over a folder** (`hdiutil`) | **Escapes**: could replace buckle's own policies. `file-mount` is always blocked |
| Preferences of other apps | **Escapes** through `cfprefsd`. Needs both `(deny user-preference-write)` and a file rule for `~/Library/Preferences`; with only one, the change still goes through |
| Signals to other processes | Possible by default. `(deny signal)` plus `(allow signal (target same-sandbox))` stops it; `(target others)` doesn't |
| SSH agent, tmux and Docker sockets | Possible by default; blocked by socket path. Docker's is untested |
| Replacing programs, such as in `/opt/homebrew/bin` | Possible by default; those folders are now read-only |
| `launchctl setenv`, `at`, `sudo` | Refused for any sandboxed process |
| Attaching to another process as a debugger | Refused even without a sandbox |
| Keychain items through macOS | **Still possible**: blocking keychain files doesn't block the keychain service |
| Spotlight | **Unknown**: the index here returned nothing, so the test proved nothing |

The `escapee` program tries 38 attacks. `crates/cli/tests/escape.rs` runs it without buckle, where every
attack has to work, and under buckle, where every one has to fail. Bundled XPC services and Apple's network
services were tested by hand instead.

### Denials in the log

- `(with message "...")` adds a line of our own to a rule's log entries. Each generated rule names the app and
  setting this way, so entries are matched exactly, without tracking processes.
- `(allow ... (with report))` logs without blocking. Learning mode uses it for the rules that would block.
  Reporting `default` itself works too, but logs every system file an app touches.
- **By default, macOS withholds up to eight entries a minute, from all programs together.** The kernel sends
  them, with a stack trace, to the helper `sandboxd` instead of the log. On this Mac `sandboxd` wrote none of
  them down; why wasn't found. Read from the kernel code and confirmed: after a quiet minute, a program that
  read 20 blocked files had the first 8 missing and the other 12 logged.
  - Not affected: Apple's own programs (why `/bin/cat` was always logged), programs named like common
    script interpreters (`sh`, `bash`, `python`, ...), everything while audio plays, and rules with an error
    number other than the default.
  - So buckle's blocking rules use `(with errno EACCES)`. After a quiet minute, 12 of 12 entries appeared in
    3 of 3 runs. Apps see "Permission denied" instead of "Operation not permitted".
  - `allow` rules can't have an error number. In learning mode the launcher therefore triggers eight entries
    itself before starting the app: again 12 of 12 in 3 of 3 runs. After the first minute, learning mode can
    lose up to eight entries a minute again.
  - `(with telemetry)` and `(with no-callout)` don't help.
- **Bursts still lose entries.** Of 3000 blocked reads in one go, 2722 were logged in an early test and only
  294 in a later one that used `EACCES`. The cause wasn't checked; the logging system is the likely one.
- Our own raw SBPL rules keep the default error, so their entries can be withheld.
- `sandbox_check` answers "denied" for every path that doesn't exist, whatever the rules say. Learning mode is
  therefore marked with a rule on a folder that always exists, `/private/var/empty`.
- `log stream` delivers nothing if the filter mentions `subsystem`, though `log show` accepts it. Filtering by
  `processID == 0 AND sender == "Sandbox"` works for both.
- Repeats are merged ("2 duplicate reports for ..."). Network entries give only the port, not the address.
- Rules from the raw SBPL field have no tag, so `buckle logs` doesn't show them.

### Network rules

`(allow network* (local ip "localhost:*"))` looks like "this Mac only" but **allows the whole internet**.
The working form is `network-outbound (remote ip "localhost:*")` plus
`network-bind network-inbound (local ip "localhost:*")`.

## Launching apps

| Claim | How checked |
|---|---|
| Apple's Calculator refuses any custom parent: "Launch Constraint Violation" | Crash reports, with and without the launcher |
| App Sandbox apps can't run under the launcher: macOS traps in `_libsecinit_appsandbox` | Own test app with only the App Sandbox entitlement |
| **Launched apps are attributed to whatever started the launcher.** Crash reports name the terminal as the responsible process, and one app showed microphone, screen recording and input monitoring as already granted. Fixed, see "own privacy identity" below | Crash reports; the app's permission window. Its own grants weren't inspected, so the second part is supporting evidence only |
| `HOME` and `CFFIXED_USER_HOME` redirect most app files, but **not** preferences (`cfprefsd` uses the real home). Some apps ignore them for their own folders too | Dummy preference domain; denial log |
| Denials appear in the unified log with process, operation and path: `log show --predicate 'sender=="Sandbox"'` | Used throughout. Some denials confirmed by `sandbox_check` had no log entry; see "Denials in the log" |
| **A launched app can have its own privacy identity**, using `responsibility_spawnattrs_setdisclaim`. It works together with the sandbox. macOS then asks for the app itself | `responsibility_get_pid_responsible_for_pid`; a real prompt during testing |
| Other apps' privacy permissions (TCC) can't be read in general. The system database (accessibility, screen recording, input monitoring, Full Disk Access) needs Full Disk Access. The per-user one, with the rest, is in a protected container and stays unreadable even then. `TCCAccessCopyInformationForBundleId` returns nothing | By hand, with and without Full Disk Access |
| Qt WebEngine content stays blank under the launcher, unless its own sandbox is off or its helpers are let out | A real app, with and without the sandbox, same profile |

Tests that launch apps must keep their files out of Documents, Desktop and Downloads. Otherwise macOS asks
the user, and a refusal looks just like a sandbox denial.

Tests with real apps must also block the app's *own* preferences. `cfprefsd` ignores a temporary home, and a
rule with a filter beats a plain `(deny user-preference-write)`. An early guard without that let
three apps write to the user's real preference files. The working guard names the domain:
`(deny user-preference-write (preference-domain "<bundle id>"))`.

## Clipboard and hardware IDs

Checked on 26C91 with `sandbox-exec`, a small AppKit program and Apple's own tools.

- Blocking the service `com.apple.pasteboard.1` stops copying, pasting, private pasteboards and the drag pasteboard.
  A small AppKit window still opens. Test, for `pbcopy` and `pbpaste`.
- `(deny iokit-get-properties (iokit-property-regex …))` hides driver properties by name, for `ioreg` and
  `system_profiler` too. `gethostuuid` is a separate route: system call 142. Test, for the hardware UUID and serial.
- Files in some Library folders have the hardware UUID in their names, so listing those folders is blocked as well.
  Opening a file by its name still works.
- Still readable with `identify-mac` blocked: the disk's UUID (`diskutil`), the computer name (`scutil`, `hostname`),
  the current network address (`ifconfig`; a private one on the Mac tested), and the boot session ID.
- `kern.uuid` is the kernel build's ID, not the Mac's.
- Other apps' preferences can be hidden only with `user-preference-read` and a file rule together; either one alone
  leaves them readable. macOS allows access if either
  one does, so allowing a single file is enough. The log names the domain (`user-preference-read com.example.app`).

## Deny by default

Checked on 26C91 with command-line tools and small test programs for windows, file dialogs, Metal and
sound. The logs of three real apps were used to extend it.

- `(deny default (with message …) (with errno EACCES))` works, so whatever nothing allows is logged under buckle's own
  tag. `(allow default (with report) …)` does the same for learning mode.
- With `(version 1)`, which buckle uses, `(deny default)` leaves 67 of the 210 operations allowed, because the compiler
  adds rules of its own. A command under `buckle try --deny-by-default` could read details of a process outside its
  sandbox. The [list of operations](sbpl-operations.md) names them.
- zsh, git, clang, Python, node and curl run with about ten allow rules. HTTPS also needs `configd` and `trustd`.
- An AppKit window needs about 20 services and the driver class `IOSurfaceRootUserClient`. Metal adds
  `AGXDeviceUserClient` and `MTLCompilerService`; sound needs `com.apple.audio*`.
- `(allow file-read-metadata)` without a filter would reopen file details in folders blocked with `file-read*`, because
  the exact operation wins. So it is only allowed for the folders on the way to an allowed one.
- An app's menus only show up if it can reach `com.apple.MenuBarAgent.systemservices`. Compared by eye with a small
  app: no menus without the service, menus with it.
- File dialogs come from the service `com.apple.appkit.xpc.openAndSavePanelService`. Without `com.apple.iconservices`,
  macOS files a fault report for the app at startup.
- Many apps keep data directly in `~/Library` or in `~/Library/Logs`. One crashed at startup when it couldn't.
- `(deny … (with no-report))` blocks without a log entry.
- `iokit-user-client-type` takes a number. To match a driver by name, use `iokit-registry-entry-class`.

## Still open

- Whether Spotlight reveals names or contents of blocked files.
- Other Mach services that might act for an app. Only the ones above were tested.

## Terminals and leaving the sandbox

Checked on 26C91 with `sandbox-exec` and throwaway programs, unless noted.

- Blocking `/dev/ttys*` also stops an app from opening terminals of its own: `forkpty` fails. macOS marks the ones
  an app opened itself with the extension `com.apple.sandbox.pty`, so a rule can allow only those. Another
  program's terminal stays blocked.
- macOS refuses to run setuid programs (`login`, `sudo`, `ps`) in any sandbox, even with an allow-all profile. It
  logs this as `forbidden-exec-sugid`. An `allow process-exec` rule doesn't help; only `(with no-sandbox)` does, and
  the program then runs **without any restrictions**, as does everything it starts.
- The filter `(file-mode #o4000)` matches setuid programs. The setting `leave-sandbox` uses it. Other programs the
  app starts stay restricted.
- Many apps keep their own folder in `~/Library/Preferences`. `other-app-data` therefore protects only preference
  files there (`*.plist*` at the top level and in `ByHost`). Tried against it, all blocked: editing, creating,
  renaming over, hard links, deleting, other letter case, and moving `ByHost` or a parent folder.
- `/private/var/run/syslog` is a local socket that ordinary apps write to. It is allowed even with the network off.

## Apps that sandbox themselves

Checked on 26C91 with a dummy app, two Electron apps and a Qt WebEngine app.

- `(allow process-exec* (with no-sandbox) (literal …))` works for ordinary programs too. The program starts without
  a sandbox and can then apply its own. Nothing makes it do so: rules can't see arguments, and Chromium helpers accept
  `--no-sandbox`.
- An app sandboxes itself if one of its programs imports `sandbox_init*` or `sandbox_apply*`, or names a library
  that does. Checked against the apps on one Mac: it finds all Electron, Chromium and Qt WebEngine apps and
  their helpers, and nothing in native or GTK apps. One app ships such a library, but no program in it
  uses it, so it isn't counted.
- This can't tell whether an app *uses* its sandbox, nor find calls hidden behind `dlsym`.
- Switches that turn it off: `--no-sandbox` for Chromium, Electron and CEF, and `QTWEBENGINE_DISABLE_SANDBOX=1` for
  Qt WebEngine. buckle looks for their names inside the app. These two are the only list to maintain.
- `WKWebView` is different: it runs in Apple's own processes, so it isn't affected.
