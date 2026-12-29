//! What deny-by-default policies allow. Everything not listed here or by a setting stays blocked, and
//! shows up in the log under [`Setting::DenyByDefault`].

use crate::Setting;

/// Folders of macOS and developer tools that programs load code and data from.
pub(crate) const READABLE: [&str; 19] = [
    "/System",
    "/usr",
    "/bin",
    "/sbin",
    "/opt",
    "/nix",
    "/dev",
    "/private/etc",
    "/private/var/db/dyld",
    "/private/var/db/timezone",
    "/private/var/select",
    "/Library/Apple",
    "/Library/ColorSync",
    "/Library/Developer",
    "/Library/Fonts",
    "/Library/Frameworks",
    "/Library/Input Methods",
    "/Library/Keyboard Layouts",
    "/Library/Spelling",
];
/// Temporary files and caches. Other users' folders in there are protected by macOS.
pub(crate) const WRITABLE: &str = "/private/var/folders";

/// More places than [`crate::DATA_FOLDERS`] where apps keep data of their own, in the home folder. They
/// only matter here, because other policies leave them open.
pub const OWN_FOLDERS: [&str; 3] = ["Library", "Library/Logs", "Library/Preferences"];

/// What macOS tries by itself in nearly every app: statistics, Siri, Spotlight and leftovers. Nothing
/// was seen to depend on it, so it stays out of the log.
pub(crate) const QUIET: [(&str, &str); 3] = [
    ("sysctl-write", r#"(sysctl-name "kern.grade_cputype")"#),
    ("file-issue-extension", ""),
    (
        "file-read*",
        r#"(literal "/private/var/db/.AppleSetupDone") (literal "/private/var/db/eligibilityd/eligibility.plist") (literal "/Library/Application Support/Apple/Spotlight/MailUsesCoreSpotlight")"#,
    ),
];
/// The same for services. Not blocked when [`Setting::SystemServices`] allows them.
pub(crate) const QUIET_SERVICES: &str = r#"(global-name "com.apple.analyticsd") (global-name "com.apple.inputanalyticsd") (global-name "com.apple.powerlog.plxpclogger.xpc") (global-name "com.apple.siri.VoiceShortcuts.xpc") (global-name "com.apple.spotlight.IndexAgent") (global-name "com.apple.uiintelligencesupport.agent") (xpc-service-name "com.apple.SetStoreUpdateService")"#;

/// In the home folder, for [`Setting::Windows`].
pub(crate) const WINDOW_FOLDERS: [&str; 5] = [
    "Library/ColorSync",
    "Library/Fonts",
    "Library/Input Methods",
    "Library/Keyboard Layouts",
    "Library/Spelling",
];

/// What every program gets, as operations and filter. Mostly about the program itself.
pub(crate) const BASE: [(&str, &str); 10] = [
    (
        "process-fork process-exec* pseudo-tty dynamic-code-generation file-map-executable \
         syscall* sysctl-read system-info system-fcntl file-ioctl ipc-posix* ipc-sysv* \
         mach-register iokit-get-properties darwin-notification-post",
        "",
    ),
    ("signal process-info* mach-task* mach-priv-task-port", "(target same-sandbox)"),
    // The root folder itself, and links that macOS has there.
    ("file-read*", r#"(literal "/") (literal "/etc") (literal "/tmp") (literal "/var")"#),
    (
        "file-read-metadata",
        r#"(literal "/private") (literal "/private/tmp") (literal "/private/var")"#,
    ),
    (
        "file-write-data",
        r#"(literal "/dev/null") (literal "/dev/zero") (literal "/dev/tty") (literal "/dev/ptmx") (literal "/dev/dtracehelper")"#,
    ),
    (
        "file-read*",
        r##"(regex #"^/Library/Preferences/(Logging/)?(com\.apple\.|\.GlobalPreferences)[^/]*$")"##,
    ),
    ("file-read*", r##"(regex #"^/Users/[^/]+/\.CFUserTextEncoding$")"##),
    ("network-outbound", r#"(literal "/private/var/run/syslog")"#),
    // The user's name and folders, the local log, change notices, and preferences, which have rules of
    // their own.
    (
        "mach-lookup",
        r#"(global-name "com.apple.system.opendirectoryd.libinfo") (global-name "com.apple.system.opendirectoryd.membership") (global-name "com.apple.system.notification_center") (global-name "com.apple.bsd.dirhelper") (global-name "com.apple.logd") (global-name "com.apple.diagnosticd")"#,
    ),
    (
        "mach-lookup",
        r#"(global-name "com.apple.cfprefsd.agent") (global-name "com.apple.cfprefsd.daemon")"#,
    ),
];

/// Certificates, name lookups and network settings, when the network is on.
pub(crate) const NETWORK_SERVICES: &str = r#"(global-name "com.apple.SystemConfiguration.configd") (global-name "com.apple.SystemConfiguration.DNSConfiguration") (global-name "com.apple.TrustEvaluationAgent") (global-name "com.apple.trustd") (global-name "com.apple.trustd.agent") (global-name "com.apple.networkd") (global-name "com.apple.dnssd.service") (global-name "com.apple.nsurlsessiond")"#;

/// Finding and starting other apps.
pub(crate) const LAUNCH_SERVICES: &str = r#"(global-name "com.apple.coreservices.launchservicesd") (global-name "com.apple.CoreServices.coreservicesd") (global-name-prefix "com.apple.lsd.")"#;

/// Text fields need the last ones: if the one for filling in passwords is blocked, they ask for it again
/// and again, thousands of times a second.
const WINDOW_SERVICES: &str = r#"(global-name-prefix "com.apple.windowserver.") (global-name-prefix "com.apple.windowmanager.") (global-name-prefix "com.apple.dock.") (global-name "com.apple.CARenderServer") (global-name-prefix "com.apple.MenuBarAgent.") (global-name "com.apple.window_proxies") (global-name "com.apple.touchbarserver.mig") (global-name "com.apple.tccd") (global-name "com.apple.tccd.system") (global-name-prefix "com.apple.distributed_notifications@") (global-name-prefix "com.apple.fonts") (global-name-prefix "com.apple.FontObjectsServer") (global-name-prefix "com.apple.inputmethodkit.") (global-name "com.apple.coreservices.appleevents") (global-name-prefix "com.apple.iconservices") (global-name "com.apple.tsm.uiserver") (global-name "com.apple.appkit.restoration_storage") (xpc-service-name-prefix "com.apple.appkit.xpc.") (xpc-service-name "com.apple.hiservices-xpcservice") (xpc-service-name "com.apple.ViewBridgeAuxiliary") (xpc-service-name-prefix "com.apple.TextInputUI.xpc.") (xpc-service-name "com.apple.SafariPlatformSupport.Helper")"#;

/// The switches that open more, with the operations and filters each one allows.
pub(crate) const ALLOWANCES: [(Setting, &[(&str, &str)]); 5] = [
    (
        Setting::Windows,
        &[
            ("mach-lookup", WINDOW_SERVICES),
            ("mach-lookup", LAUNCH_SERVICES),
            ("iokit-open-user-client", r#"(iokit-registry-entry-class "IOSurfaceRootUserClient")"#),
            ("distributed-notification-post", ""),
            ("file-read*", r#"(subpath "/Library/Caches/com.apple.iconservices.store")"#),
        ],
    ),
    (
        Setting::Gpu,
        &[
            (
                "iokit-open*",
                r##"(iokit-registry-entry-class-regex #"^(AGX|IOSurface|IOAccel|IOGPU)")"##,
            ),
            (
                "mach-lookup",
                r#"(xpc-service-name "com.apple.MTLCompilerService") (global-name "com.apple.cvmsServ")"#,
            ),
        ],
    ),
    (
        Setting::Sound,
        &[(
            "mach-lookup",
            r#"(global-name-prefix "com.apple.audio") (global-name-prefix "com.apple.midiserver")"#,
        )],
    ),
    (
        Setting::Devices,
        &[("iokit-open* iokit-set-properties hid-control device-camera device-microphone", "")],
    ),
    (Setting::SystemServices, &[("mach-lookup", "")]),
];

/// The switch that would allow an action blocked by default, or `None` if there is none.
pub fn switch_for(operation: &str, target: &str) -> Option<Setting> {
    let starts = |names: &[&str]| names.iter().any(|name| target.starts_with(name));
    Some(match operation {
        "mach-lookup" if starts(&["com.apple.audio", "com.apple.midiserver"]) => Setting::Sound,
        "mach-lookup" if starts(&["com.apple.MTLCompilerService", "com.apple.cvmsServ"]) => {
            Setting::Gpu
        }
        "mach-lookup" if quoted(WINDOW_SERVICES, target) || quoted(LAUNCH_SERVICES, target) => {
            Setting::Windows
        }
        "mach-lookup" => Setting::SystemServices,
        "distributed-notification-post" => Setting::Windows,
        "iokit-open-user-client" if starts(&["IOSurface"]) => Setting::Windows,
        op if op.starts_with("iokit-open") && starts(&["AGX", "IOAccel", "IOGPU", "IOSurface"]) => {
            Setting::Gpu
        }
        "iokit-set-properties" | "hid-control" | "device-camera" | "device-microphone" => {
            Setting::Devices
        }
        op if op.starts_with("iokit-open") => Setting::Devices,
        _ => return None,
    })
}

/// Whether one of the names in `filters` covers `target`.
fn quoted(filters: &str, target: &str) -> bool {
    // The log may add a note, as in `name (xpc)`.
    let target = target.split(' ').next().unwrap_or_default();
    filters.split('(').any(|filter| {
        let Some((kind, name)) = filter.split_once(" \"") else { return false };
        let name = name.split('"').next().unwrap_or_default();
        if kind.ends_with("-prefix") { target.starts_with(name) } else { target == name }
    })
}
