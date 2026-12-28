# Compatibility

Tested on macOS 27.3.1 (26C91), arm64, with throwaway data. "Enforced" means the kernel confirmed the restriction
for the running app and each helper found. Basic use was judged from screenshots; no accounts, downloads or games
were tried.

## What buckle can promise

**Yes, by default:**
- The app and its child processes can't use what you block, however they spell the path.
- They can't move a blocked folder out of the way, or change buckle's own files.
- They can't swap a folder they may use for a link to a blocked one.
- They can't read other apps' data in the usual `~/Library` folders, unless buckle takes it for their own by name.
- They can't get around a block by opening another app, through helpers in their own bundle, by typing into
  your terminal, or by mounting a disk over a folder.
- They can't change their own app, replace programs in the usual folders or change other apps' preferences.
- Camera, microphone and similar permissions are the app's own, not those of your terminal.

**No:**
- Apps started from Finder, the Dock or Spotlight are unrestricted.
- Much of `~/Library` stays readable, such as logs and other apps' preferences.
- Files hard-linked elsewhere before launch stay readable through the other link.
- Blocking keychain files doesn't stop an app asking macOS for keychain items.
- Whether Spotlight reveals names or contents of blocked files is unknown.
- Other macOS services might still act for an app. Only the ones in [findings](findings.md) were tested.

Allowing a setting marked "runs without restrictions", or `own-sandbox=helpers`, gives up part of the first list.

## Kinds of apps

| Kind | Result |
|---|---|
| Native apps | Work; blocked folders and network enforced |
| Qt apps | Work; enforced in all helpers. One sometimes crashes at startup, see below |
| Games | One was tried and reached sign-in. Leave "Open other apps" blocked, or helpers may run unrestricted |
| Command-line tools, such as git, Python and Node | Work; enforced |
| Electron and Qt WebEngine apps | Need an `own-sandbox` choice, see below |
| Apple's own apps | **Can't be restricted**: macOS stops them at launch. Checked with Calculator |
| App Sandbox apps | **Can't be restricted**: macOS stops them at launch. Checked with a test app |

Only a few apps of each kind were tried. Full browsers weren't run.

"Other apps' data" was tried with two real apps. A few apps keep data under names that buckle can't match to them.

### Apps that sandbox themselves

Tried for about 15 seconds each, with one folder blocked:

| Kind | `keep` | `off` | `helpers` |
|---|---|---|---|
| Electron (two apps) | Crashes | Runs; all processes restricted | Runs; the page process has no sandbox at all |
| Qt WebEngine (one app) | Blank window | Runs; all processes restricted | Runs; page processes use their own sandbox |

Both Electron apps start their page process without a sandbox even without buckle. For such apps, `off` gives up less
than it seems, and `helpers` protects little.

### Crashes in the smart-card library

One Qt app that uses smart cards crashed at startup in 3 of 31 counted runs under a sandbox and in 0 of 21 normal
runs, and twice more in later testing. The crash is always in Apple's smart-card library (PCSC). The cause is unknown;
starting the app again works.

## Why some apps can't work

- **App Sandbox:** macOS applies the app's own sandbox at startup and refuses to combine it with buckle's.
- **Apple's apps:** launch constraints forbid starting them from another program. Only Calculator was tested.
- **Electron and Chromium with `keep`:** each helper applies its own sandbox, macOS refuses, and the helper quits.
  Looser rules don't help.
