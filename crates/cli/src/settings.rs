//! Help for `buckle set` and `buckle try`.

pub const HELP: &str = "\
Settings:
  home, documents, desktop, downloads, music, movies       none | read-only | read-write
  pictures, cloud-storage, external-volumes                none | read-only | read-write
  network                                                  off | this-mac | full
  open-other-apps, control-other-apps                      allow | block
  background-helpers, run-at-login, leave-sandbox          allow | block
  change-itself, change-other-apps                         allow | block
  own-sandbox                                              keep | off | helpers
  ssh, gnupg, keychains, browser-profiles, other-app-data  allow | block

`home` leaves out ~/Library. `other-app-data` covers what apps keep there; the app's own folders are
recognised by name and stay allowed. If one is missed, allow it with `buckle path`.
`browser-profiles` covers Safari, Chrome, Firefox, Arc, Brave, Edge, Vivaldi, Opera, Chromium and Zen, whatever
`other-app-data` says. Allowing it opens all of them. Unlisted browsers follow `other-app-data`.
`cloud-storage` is iCloud Drive and services such as Dropbox.
Camera, microphone, screen recording and similar permissions are in System Settings, not here.
`network` can't filter by website or by local network.
`own-sandbox` is for apps that sandbox themselves, such as Electron apps. macOS allows only one sandbox:
  off      turn the app's own sandbox off. The rules cover the whole app, but malicious web content is
           contained less well. Don't do this with a browser.
  helpers  let its helpers run outside the rules, so they can use their own. The app can get around its
           rules through them.
  keep     change nothing. Only works if the app doesn't actually use its own sandbox.

Example: buckle set 'My App' documents=none network=this-mac";

pub const TRY_HELP: &str = "\
Examples:
  buckle try --block ~/Documents ls ~/Documents
  buckle try --network off curl https://example.com
  buckle try --read-only-all --network off zsh
  buckle try --read-only-all --allow . make
  buckle try --set home=none --allow . zsh";
