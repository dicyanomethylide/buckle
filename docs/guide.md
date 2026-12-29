# Guide

## How it works

Each restricted app has a policy. When you launch the app from buckle, a small launcher puts itself in a sandbox
with those rules and then turns into the app. Everything the app starts itself gets the same rules.

- Changes apply the next time you launch the app from buckle.
- An app that is already running can't be restricted. Quit it first, or use **Relaunch** in the window.
- If a policy is damaged or the sandbox can't be applied, the app doesn't start.

Policies are stored in `~/Library/Application Support/buckle/policies`. Restricted apps can't change them.

## Settings

A new policy blocks private data, other apps' data and most ways around the rules. Your files and the network stay
allowed until you change them.

### Files and folders

| Setting | Command line | Default |
|---|---|---|
| Home folder | `home` | `read-write` |
| Documents, Desktop, Downloads | `documents`, `desktop`, `downloads` | `read-write` |
| Music, Movies, Pictures | `music`, `movies`, `pictures` | `read-write` |
| Cloud storage: iCloud Drive, and services such as Dropbox | `cloud-storage` | `read-write` |
| Other disks | `external-volumes` | `read-write` |
| Your own files and folders | `buckle path <app> <path> <level>` | none |

The levels are `none`, `read-only` and `read-write`. The innermost folder decides, so you can block your home
folder and still allow one folder inside it. A file or folder you add yourself wins over the settings for the same
folder. "Home folder" leaves out `~/Library`; see "Data and settings" below.

### Private data

| Setting | Command line | Default |
|---|---|---|
| SSH keys, including the SSH agent | `ssh` | `block` |
| GnuPG keys | `gnupg` | `block` |
| Keychain files | `keychains` | `block` |
| Clipboard | `clipboard` | `allow` |
| Identify this Mac | `identify-mac` | `allow` |

Blocking keychain files doesn't stop an app from asking macOS for keychain items.

**Clipboard** is all or nothing: blocked, the app can't copy, paste, or drag and drop, not even within itself.

**Identify this Mac** covers the serial number, the hardware UUID and the serial numbers of parts such as the battery.
Blocked, licensed software may think it is on another Mac and ask to be activated again. An app can still recognise
your Mac by other things: the computer's name, the disk's ID, the network address it uses, your accounts, or a file it
saved earlier.

### Other apps

| Setting | Command line | Default | What it covers |
|---|---|---|---|
| Data and settings | `other-app-data` | `block` | Reading and changing them |
| Browser data | `browser-profiles` | `block` | Reading and changing the data of ten browsers |
| Open apps and links | `open-other-apps` | `block` | What it opens runs without restrictions |
| Control and quit | `control-other-apps` | `block` | Automation, which macOS also asks you about, and stopping other processes |
| Change installed apps | `change-installed-apps` | `block` | Program folders such as `/Applications` |

#### Data and settings

Apps keep their data in `~/Library`, in `Application Support`, `Caches`, `Containers`, `Group Containers`,
`HTTPStorages`, `Saved Application State` and `WebKit`. This setting blocks those folders, except for the app's own
data.

macOS doesn't record which folders belong to an app, so buckle compares their names with the app's name, bundle
identifier and maker. The window and `buckle show` list what it found.

If a folder is missed, the app may start as if it were new, or not at all. Then allow the folder, with read and write
access:

- in the window, with **Add File or Folder…** or from **Activity**
- in a terminal: `buckle path <app> ~/Library/Application\ Support/<folder> read-write`

Folders that are links aren't recognised, because an app could use one to reach something else. Add the real folder
instead. Names can also match too much: an app gets the folders of anything it shares a name or maker with.

Settings are the files in `~/Library/Preferences`. An app can read and change its own, and read Apple's, because many
apps need those. If an app keeps its settings under another name, **Activity** offers to allow that one file.

The rest of `~/Library` stays readable, for example fonts and logs. So do settings for all users, in `/Library`.

#### Browser data

**Browser data** covers Safari, Chrome, Firefox, Arc, Brave, Edge, Vivaldi, Opera, Chromium and Zen:

- It decides for these browsers whatever "Data and settings" says. Blocked, they stay blocked even if other apps' data
  is allowed. Allowed, they are open even if it is blocked.
- It is all or nothing. To restrict a browser and keep its profile, you have to allow all ten, or add only that
  browser's folder with **Add File or Folder…**.
- Browsers that aren't listed follow "Data and settings".

### This app

| Setting | Command line | Default | What it covers |
|---|---|---|---|
| Network | `network` | `full` | `off`, `this-mac` or `full` |
| Change itself | `change-itself` | `block` | The app's own bundle, wherever it is stored. Some apps need it to update |
| Background helpers | `background-helpers` | `block` | Helper services in the app, which run without restrictions |
| Run at login | `run-at-login` | `block` | Login items and shell startup files |
| Leave the sandbox | `leave-sandbox` | `block` | `login`, `sudo`, other terminals and mounting disks |

**Change itself** is a way around the rules: an app that changes its own code runs it without restrictions the next
time you open it from Finder. It could also take another app's name to get at that app's data. If an app only needs one
folder inside its bundle, add just that folder with **Add File or Folder…**.

Terminal apps usually need **Leave the sandbox** to open a normal shell. That shell then runs without restrictions.
For a restricted shell, use `buckle try zsh` in a normal terminal instead.

### Experimental: deny by default

Normally an app may do whatever no setting blocks. **Deny by default** turns that around: everything is blocked unless a
setting, or this list, allows it. It is stricter, but many apps won't work, and which ones do can change with macOS.

It allows only what nearly every program needs: reading macOS and developer tools, temporary files, and a few basic
services. All other settings keep their meaning. Your home folder stays open until you change **Home folder**, except
for `~/Library`, where only the app's own data is allowed, including its logs. These switches open more:

| Setting | Command line | What it covers |
|---|---|---|
| Windows | `windows` | Showing windows, menus and file dialogs. Turned on for apps, because they need it to start |
| GPU | `gpu` | Graphics with Metal |
| Sound | `sound` | Playing sound, and MIDI |
| Other hardware | `devices` | Such as USB devices |
| All system services | `system-services` | Every background service, including those of other apps, unless another setting blocks it. The least safe one |

```sh
buckle set <app> deny-by-default=on
buckle try --deny-by-default --set home=none --allow . make
```

**Activity** shows what was blocked and which switch would allow it. Files are offered one at a time, except in
`~/Library`; for many files in one folder, add the folder with **Add File or Folder…**. Some blocked actions have no
switch yet.

File dialogs show all your files, because macOS runs them outside the app. The app can still only open what its rules
allow, so choosing a file elsewhere gives an error.

A few things that macOS tries in nearly every app, such as usage statistics and Siri, are blocked without showing up in
**Activity**.

### Camera, microphone and other privacy permissions

Permissions that macOS asks about itself, such as camera, microphone, screen recording, accessibility and contacts, are
handled in **System Settings › Privacy & Security**, not in buckle. They apply however the app is started. buckle can't
show them either, because macOS hides most of them from other apps.

An app needs both: allowing a folder in buckle doesn't answer macOS's own question about it, and the other way round.

## Apps with their own sandbox

Electron apps, browsers and some others sandbox parts of themselves. macOS allows only one sandbox per process, so
buckle asks what to do:

| Choice | Command line | Effect |
|---|---|---|
| Turn off | `own-sandbox=off` | Your rules cover the whole app, but malicious web content is contained less well. **Don't do this with a browser** |
| Let helpers out | `own-sandbox=helpers` | Helpers keep their own sandbox but ignore your rules, and the app can use them to get around the rules |
| Leave as is | `own-sandbox=keep` | Only works if the app doesn't use its own sandbox |

For an Electron app that shows only its own content, "Turn off" is usually the better choice.

## Policies from older versions

They are upgraded when read. Music, Movies, Pictures and Cloud storage take the level of the home folder, and "Other
apps' data" stays allowed so that nothing breaks. Turn it off yourself for a stricter policy. Change itself takes the
value of Change other apps, which used to include it.

## Finding out what an app needs

1. Restrict the app and launch it from buckle.
2. If something doesn't work, open **Activity**, or run `buckle logs <app>`. Entries are grouped by setting, with a
   suggestion that would allow them.
3. Allow what the app should have, and relaunch it.

To see new entries as they happen, use `buckle logs --follow <app>`.

**Learning mode** (`buckle run --learn <app>`) records what your policy would block without blocking it. The app
runs without its restrictions during that time, except that it still can't change buckle's files or leave the
sandbox. Don't use it with an app you distrust.

The log isn't always complete. macOS drops entries when an app does a lot at once, and learning mode can lose a few
each minute.

## Trying things out

`buckle try` runs one command under rules that aren't saved. It starts from the default policy.

```sh
buckle try --block ~/Documents ls ~/Documents
buckle try --network off curl https://example.com
buckle try --set home=none --allow . zsh
buckle try --read-only-all --network off zsh
```

`--read-only-all` makes the whole disk read-only, including `~/Library` and temporary folders, and blocks controlling
other apps. What the default policy blocks, such as SSH keys, stays blocked. Only `/dev` stays writable, because tools
need `/dev/null` and the terminal. Add exceptions with `--allow`:

- `--allow .` for a tool that writes to the current folder
- `--allow "$TMPDIR"` for tools that need temporary files
- `--allow /tmp` for here-documents in zsh, which keeps their temporary files there

## Raw rules

The **Advanced** tab shows the generated Seatbelt profile and accepts rules of your own. They are added after the
settings, so they can weaken them, but they can't unlock buckle's own files. Blocks from raw rules don't appear in
**Activity**.

`buckle show --sbpl <app>` prints the profile.

## Problems

| Problem | What to do |
|---|---|
| The app crashes at launch or stays blank | It may use its own sandbox. Change **Its own sandbox** |
| It can't open links | Allow **Open other apps and links** |
| It can't update itself | Update it with a normal launch. Allowing **Change itself** is enough for some apps |
| **Activity** shows it creating files inside its own app | If everything works, leave it blocked. Otherwise add that folder, or allow **Change itself** |
| A terminal app reports that it can't start a shell | Allow **Leave the sandbox** |
| The app has lost its settings or acts like a new install | Its own data wasn't recognised; see [Data and settings](#data-and-settings) |
| "… is now a link to somewhere else" | A folder you added was replaced by a link. Remove its rule and add it again if that was you |
| A browser starts without your profile | Add its profile folder, or allow **Browser data** |
| "Permission denied" or missing files | Look in **Activity** |
| You want to start over | **Remove All Restrictions…**, or `buckle reset <app>` |
