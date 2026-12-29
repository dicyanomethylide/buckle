//! The window's state and everything it does. The other modules only draw it.
//!
//! Files, processes and the log are only touched on background threads.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use apps::{App, Verdict};
use denials::{Denial, Group};
use futures::StreamExt;
use futures::channel::{mpsc, oneshot};
use gpui::{
    AsyncApp, Context, Entity, FocusHandle, Focusable, Image, ImageFormat, PathPromptOptions,
    PromptLevel, ScrollHandle, ScrollStrategy, SharedString, Subscription, Task,
    UniformListScrollHandle, WeakEntity, Window, prelude::*,
};
use manager::{Buckle, Running};
use policy::{Access, Mode, OwnSandbox, Policy};

use crate::process;
use crate::text_field::{Edited, TextField};

/// Old entries are dropped beyond this many.
const MAX_DENIALS: usize = 5000;
/// Limits how often a busy log redraws the window.
const REDRAW: Duration = Duration::from_millis(300);

pub struct MainWindow {
    pub(crate) buckle: Arc<Buckle>,
    pub(crate) apps: Vec<Entry>,
    pub(crate) loading: bool,
    pub(crate) search: Entity<TextField>,
    pub(crate) raw: Entity<TextField>,
    /// The raw rules as last loaded or saved.
    saved_raw: String,
    pub(crate) list_focus: FocusHandle,
    pub(crate) list_scroll: UniformListScrollHandle,
    pub(crate) page_scroll: ScrollHandle,
    pub(crate) page: Option<Page>,
    pub(crate) tab: Tab,
    pub(crate) period: Period,
    pub(crate) notice: Option<Notice>,
    /// Changed policies waiting for the save in progress, by app.
    unsaved: HashMap<PathBuf, (App, Policy)>,
    saving: bool,
    _subscriptions: Vec<Subscription>,
}

/// A line in the sidebar.
#[derive(Clone, Copy)]
pub(crate) enum Row {
    Title(&'static str),
    /// Index into the list of apps.
    App(usize),
}

/// An app in the sidebar.
pub(crate) struct Entry {
    pub app: App,
    pub icon: Option<Arc<Image>>,
    pub status: Status,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Status {
    Damaged,
    Restricted,
    Free,
}

/// The selected app.
pub(crate) struct Page {
    pub app: App,
    pub icon: Option<Arc<Image>>,
    pub policy: Loaded,
    pub running: Vec<Running>,
    /// The policy changed after the running copy started.
    pub outdated: bool,
    /// Being quit or started.
    pub busy: bool,
    pub denials: Vec<Denial>,
    pub groups: Vec<Group>,
    pub reading: bool,
    /// Lines of the generated profile.
    pub profile: Arc<Vec<SharedString>>,
    pub entitlements: Vec<(String, String)>,
    /// `None` until known.
    pub own_sandbox: Option<Option<apps::OwnSandbox>>,
    /// Names of its own folders among other apps' data. `None` until known.
    pub own_data: Option<Vec<String>>,
    /// Follows the log until dropped.
    live: Option<Task<()>>,
}

pub(crate) enum Loaded {
    Loading,
    /// No policy.
    Free,
    Damaged(String),
    Policy(Policy),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tab {
    Permissions,
    Activity,
    Advanced,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Period {
    Hour,
    Day,
}

pub(crate) struct Notice {
    pub text: SharedString,
    pub error: bool,
}

impl MainWindow {
    pub fn new(buckle: Arc<Buckle>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let search = cx.new(|cx| TextField::new("Search apps", "Search", false, cx));
        let raw = cx.new(|cx| {
            TextField::new(
                "Raw rules",
                "Example: (allow file-read* (subpath \"/some/folder\"))",
                true,
                cx,
            )
        });
        let subscriptions = vec![
            cx.subscribe(&search, |_, _, _: &Edited, cx| cx.notify()),
            cx.subscribe(&raw, |_, _, _: &Edited, cx| cx.notify()),
            cx.observe_window_appearance(window, |_, _, cx| cx.notify()),
            // Apps and policies may have changed in the meantime.
            cx.observe_window_activation(window, |this, window, cx| {
                // The accent color, too.
                cx.notify();
                if window.is_window_active() {
                    this.refresh_running(cx);
                    this.reload_policy(cx);
                }
            }),
        ];
        let list_focus = cx.focus_handle().tab_stop(true);
        window.focus(&list_focus, cx);
        let mut this = MainWindow {
            buckle,
            apps: Vec::new(),
            loading: true,
            search,
            raw,
            saved_raw: String::new(),
            list_focus,
            list_scroll: UniformListScrollHandle::new(),
            page_scroll: ScrollHandle::new(),
            page: None,
            tab: Tab::Permissions,
            period: Period::Hour,
            notice: None,
            unsaved: HashMap::new(),
            saving: false,
            _subscriptions: subscriptions,
        };
        this.load_apps(cx);
        this
    }

    fn load_apps(&mut self, cx: &mut Context<Self>) {
        let buckle = self.buckle.clone();
        cx.spawn(async move |this, cx| {
            let apps = cx
                .background_spawn(async move {
                    let apps = buckle.apps().into_iter();
                    apps.map(|app| entry(&buckle, app)).collect::<Vec<_>>()
                })
                .await;
            this.update(cx, |this, cx| {
                this.apps = apps;
                this.loading = false;
                this.sort_apps();
                cx.notify();
            })
        })
        .detach();
    }

    /// Apps with a policy first, unsupported ones last.
    fn sort_apps(&mut self) {
        self.apps.sort_by_key(|entry| {
            let unsupported = entry.app.compatibility.verdict == Verdict::Unsupported;
            (unsupported, entry.status, entry.app.name.to_lowercase())
        });
    }

    /// Opens an app's page on the tab at an index, once the list is loaded. For screenshots.
    pub fn preview(&mut self, name: &str, tab: usize, cx: &mut Context<Self>) -> bool {
        let Some(index) = self.apps.iter().position(|entry| entry.app.name == name) else {
            return false;
        };
        self.scroll_to(index, ScrollStrategy::Center, cx);
        self.select(index, cx);
        self.tab = [Tab::Permissions, Tab::Activity, Tab::Advanced][tab];
        true
    }

    /// Indexes of the apps matching the search field.
    pub(crate) fn visible_apps(&self, cx: &gpui::App) -> Vec<usize> {
        let query = self.search.read(cx).text().trim().to_lowercase();
        let matches = |entry: &Entry| {
            entry.app.name.to_lowercase().contains(&query)
                || entry.app.bundle_id.as_ref().is_some_and(|id| id.to_lowercase().contains(&query))
        };
        (0..self.apps.len()).filter(|&i| query.is_empty() || matches(&self.apps[i])).collect()
    }

    /// The matching apps under a title per group. Relies on the order from `sort_apps`.
    pub(crate) fn rows(&self, cx: &gpui::App) -> Vec<Row> {
        let mut rows = Vec::new();
        let mut last = None;
        for index in self.visible_apps(cx) {
            let entry = &self.apps[index];
            let unsupported = entry.app.compatibility.verdict == Verdict::Unsupported;
            let title = match entry.status {
                _ if unsupported => "Can't be restricted",
                Status::Restricted | Status::Damaged => "Restricted",
                Status::Free => "Not restricted",
            };
            if last.replace(title) != Some(title) {
                rows.push(Row::Title(title));
            }
            rows.push(Row::App(index));
        }
        rows
    }

    fn scroll_to(&self, index: usize, strategy: ScrollStrategy, cx: &gpui::App) {
        let is_it = |row: &Row| matches!(row, Row::App(i) if *i == index);
        if let Some(at) = self.rows(cx).iter().position(is_it) {
            self.list_scroll.scroll_to_item(at, strategy);
        }
    }

    /// Selects the app above or below the current one.
    pub(crate) fn step(&mut self, down: bool, cx: &mut Context<Self>) {
        let visible = self.visible_apps(cx);
        let path = self.page.as_ref().map(|page| &page.app.path);
        let at = visible.iter().position(|&i| Some(&self.apps[i].app.path) == path);
        let next = match (at, down) {
            (None, _) => 0,
            (Some(at), true) => (at + 1).min(visible.len().saturating_sub(1)),
            (Some(at), false) => at.saturating_sub(1),
        };
        if let Some(&index) = visible.get(next) {
            self.scroll_to(index, ScrollStrategy::Nearest, cx);
            self.select(index, cx);
        }
    }

    pub(crate) fn select(&mut self, index: usize, cx: &mut Context<Self>) {
        let entry = &self.apps[index];
        if self.page.as_ref().is_some_and(|page| page.app.path == entry.app.path) {
            return;
        }
        self.page = Some(Page {
            app: entry.app.clone(),
            icon: entry.icon.clone(),
            policy: Loaded::Loading,
            running: Vec::new(),
            outdated: false,
            busy: false,
            denials: Vec::new(),
            groups: Vec::new(),
            reading: false,
            profile: Arc::default(),
            entitlements: Vec::new(),
            own_sandbox: None,
            own_data: None,
            live: None,
        });
        self.notice = None;
        self.page_scroll = ScrollHandle::new();
        self.saved_raw.clear();
        self.raw.update(cx, |raw, cx| raw.set_text("", cx));
        if entry.app.compatibility.verdict == Verdict::Unsupported {
            self.load_entitlements(cx);
        } else {
            self.inspect(cx);
        }
        self.refresh_running(cx);
        self.reload_policy(cx);
        cx.notify();
    }

    /// The page, if it still shows the app at `path`.
    fn page_for(&mut self, path: &Path) -> Option<&mut Page> {
        self.page.as_mut().filter(|page| page.app.path == path)
    }

    /// Does `work` on the current app in the background, then hands the result to `finish`, unless
    /// another app was selected by then.
    fn on_page<T: Send + 'static>(
        &self,
        cx: &mut Context<Self>,
        work: impl FnOnce(&Buckle, &App) -> T + Send + 'static,
        finish: impl FnOnce(&mut Self, T, &mut Context<Self>) + 'static,
    ) {
        let Some(page) = &self.page else { return };
        let (buckle, app) = (self.buckle.clone(), page.app.clone());
        let path = app.path.clone();
        cx.spawn(async move |this, cx| {
            let result = cx.background_spawn(async move { work(&buckle, &app) }).await;
            this.update(cx, |this, cx| {
                if this.page_for(&path).is_some() {
                    finish(this, result, cx);
                    cx.notify();
                }
            })
        })
        .detach();
    }

    fn load_entitlements(&mut self, cx: &mut Context<Self>) {
        self.on_page(
            cx,
            |_, app| app.entitlements().unwrap_or_default(),
            |this, entitlements, _| {
                this.page.as_mut().expect("checked").entitlements = entitlements;
            },
        );
    }

    /// Finds out whether the app sandboxes itself.
    fn inspect(&mut self, cx: &mut Context<Self>) {
        self.on_page(
            cx,
            |_, app| app.own_sandbox().map_err(|e| format!("cannot inspect {}: {e}", app.name)),
            |this, own, _| match own {
                Ok(own) => this.page.as_mut().expect("checked").own_sandbox = Some(own),
                Err(e) => this.show_error(e),
            },
        );
        self.on_page(
            cx,
            |_, app| manager::own_data(app),
            |this, own, _| match own {
                Ok(own) => this.page.as_mut().expect("checked").own_data = Some(own),
                Err(e) => this.show_error(e),
            },
        );
    }

    fn refresh_running(&mut self, cx: &mut Context<Self>) {
        self.on_page(
            cx,
            |_, app| manager::running(app),
            |this, running, _| match running {
                Ok(running) => {
                    let page = this.page.as_mut().expect("checked");
                    page.outdated &= !running.is_empty();
                    page.running = running;
                }
                Err(e) => this.show_error(e),
            },
        );
    }

    fn reload_policy(&mut self, cx: &mut Context<Self>) {
        self.on_page(
            cx,
            |buckle, app| buckle.load(app),
            |this, loaded, cx| {
                let page = this.page.as_mut().expect("checked");
                // The window is ahead of the file until its changes are saved.
                if this.saving || this.unsaved.contains_key(&page.app.path) {
                    return;
                }
                let loaded = match loaded {
                    Ok(Some(policy)) => Loaded::Policy(policy),
                    Ok(None) => Loaded::Free,
                    Err(reason) => Loaded::Damaged(reason),
                };
                this.show_policy(loaded, cx);
            },
        );
    }

    /// Shows a policy as loaded or saved, and updates everything that depends on it.
    fn show_policy(&mut self, loaded: Loaded, cx: &mut Context<Self>) {
        let page = self.page.as_mut().expect("only called with a page");
        page.policy = loaded;
        let status = match &page.policy {
            Loaded::Policy(_) => Status::Restricted,
            Loaded::Damaged(_) => Status::Damaged,
            Loaded::Free | Loaded::Loading => Status::Free,
        };
        let path = page.app.path.clone();
        let new_raw = page.policy().and_then(|p| p.raw_sbpl.clone()).unwrap_or_default();
        // Text that was edited but not saved, or refused, must survive a reload.
        if self.raw.read(cx).text() == self.saved_raw && self.saved_raw != new_raw {
            self.raw.update(cx, |raw, cx| raw.set_text(new_raw.clone(), cx));
        }
        self.saved_raw = new_raw;
        if let Some(entry) = self.apps.iter_mut().find(|entry| entry.app.path == path)
            && entry.status != status
        {
            entry.status = status;
            self.sort_apps();
        }
        self.refresh_profile(cx);
        self.refresh_groups(cx);
        let page = self.page.as_mut().expect("checked above");
        match page.policy {
            Loaded::Policy(_) if page.live.is_none() => self.follow_log(cx),
            Loaded::Policy(_) => {}
            _ => page.live = None,
        }
        cx.notify();
    }

    fn refresh_profile(&mut self, cx: &mut Context<Self>) {
        let policy = self.page.as_ref().and_then(Page::policy).cloned();
        self.on_page(
            cx,
            move |buckle, _| {
                let Some(policy) = policy else { return Vec::new() };
                match buckle.profile(&policy) {
                    Ok(profile) => {
                        let params = profile.params.iter();
                        let params =
                            params.map(|(key, path)| format!("; {key} = {}", path.display()));
                        params
                            .chain(profile.sbpl.lines().map(str::to_owned))
                            .map(SharedString::from)
                            .collect()
                    }
                    Err(reason) => vec![format!("; {reason}").into()],
                }
            },
            |this, lines, _| this.page.as_mut().expect("checked").profile = Arc::new(lines),
        );
    }

    fn refresh_groups(&mut self, cx: &mut Context<Self>) {
        let Some(page) = &self.page else { return };
        let Some(policy) = page.policy().cloned() else { return };
        let denials = page.denials.clone();
        self.on_page(
            cx,
            move |_, _| denials::group(&denials, &policy),
            |this, groups, _| {
                this.page.as_mut().expect("checked").groups = groups;
            },
        );
    }

    // Changing policies

    /// Creates a policy with the defaults.
    pub(crate) fn restrict(&mut self, own: OwnSandbox, cx: &mut Context<Self>) {
        let Some(page) = &self.page else { return };
        let mut policy = Policy::new(manager::app_ref(&page.app));
        policy.permissions.own_sandbox = own;
        self.show_policy(Loaded::Policy(policy), cx);
        self.change(cx, |_| {});
    }

    /// Changes the policy and saves it in the background.
    pub(crate) fn change(&mut self, cx: &mut Context<Self>, edit: impl FnOnce(&mut Policy)) {
        let Some(page) = &mut self.page else { return };
        let Loaded::Policy(policy) = &mut page.policy else { return };
        edit(policy);
        self.notice = None;
        self.unsaved.insert(page.app.path.clone(), (page.app.clone(), policy.clone()));
        self.save(cx);
        cx.notify();
    }

    /// Saves one policy at a time, so that an older version can't replace a newer one.
    fn save(&mut self, cx: &mut Context<Self>) {
        if self.saving {
            return;
        }
        let Some(path) = self.unsaved.keys().next().cloned() else { return };
        let (app, policy) = self.unsaved.remove(&path).expect("just found");
        self.saving = true;
        let buckle = self.buckle.clone();
        cx.spawn(async move |this, cx| {
            let saving = policy.clone();
            let result = cx.background_spawn(async move { buckle.save(&saving) }).await;
            this.update(cx, |this, cx| {
                this.saving = false;
                let newer = this.unsaved.contains_key(&path);
                if let Err(reason) = &result {
                    this.show_error(format!("{} was not changed: {reason}", app.name));
                }
                if let Some(page) = this.page_for(&path)
                    && !newer
                {
                    match result {
                        Ok(_) => {
                            page.outdated = !page.running.is_empty();
                            this.show_policy(Loaded::Policy(policy), cx);
                        }
                        // Show what is really in force.
                        Err(_) => this.reload_policy(cx),
                    }
                }
                this.save(cx);
                cx.notify();
            })
        })
        .detach();
    }

    pub(crate) fn ask_to_remove(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(page) = &self.page else { return };
        let answer = window.prompt(
            PromptLevel::Warning,
            &format!("Remove all restrictions from {}?", page.app.name),
            Some("Its policy will be deleted. This can't be undone."),
            &["Remove", "Cancel"],
            cx,
        );
        let path = page.app.path.clone();
        cx.spawn(async move |this, cx| {
            if answer.await != Ok(0) {
                return;
            }
            let _ = this.update(cx, |this, cx| {
                // Only what the question was about.
                if this.page_for(&path).is_none() {
                    return;
                }
                this.unsaved.remove(&path);
                this.on_page(
                    cx,
                    |buckle, app| buckle.remove(app),
                    |this, removed, cx| match removed {
                        Ok(_) => this.show_policy(Loaded::Free, cx),
                        Err(e) => this.show_error(e),
                    },
                );
            });
        })
        .detach();
    }

    /// Lets the user pick files or folders, which start out blocked.
    pub(crate) fn add_paths(&mut self, cx: &mut Context<Self>) {
        let Some(page) = &self.page else { return };
        let path = page.app.path.clone();
        self.pick(true, "Add", cx, move |this, chosen, cx| {
            if this.page_for(&path).is_some() {
                this.change(cx, |policy| {
                    for path in chosen {
                        let path = policy::resolve(&path).unwrap_or(path);
                        policy.set_path(&path, Some(Access::None));
                    }
                });
            }
        });
    }

    /// Lets the user pick an app outside the usual folders.
    pub(crate) fn add_app(&mut self, cx: &mut Context<Self>) {
        self.pick(false, "Add", cx, |this, chosen, cx| {
            let Some(path) = chosen.into_iter().next() else { return };
            let buckle = this.buckle.clone();
            cx.spawn(async move |this, cx| {
                let opened = cx
                    .background_spawn(async move {
                        App::open(&path)
                            .map(|app| entry(&buckle, app))
                            .map_err(|e| format!("cannot add {}: {e}", path.display()))
                    })
                    .await;
                this.update(cx, |this, cx| {
                    match opened {
                        Ok(new) => {
                            let path = new.app.path.clone();
                            if this.apps.iter().all(|entry| entry.app.path != path) {
                                this.apps.push(new);
                                this.sort_apps();
                            }
                            this.search.update(cx, |search, cx| search.set_text("", cx));
                            let at = this.apps.iter().position(|e| e.app.path == path);
                            let at = at.expect("just added");
                            this.scroll_to(at, ScrollStrategy::Center, cx);
                            this.select(at, cx);
                        }
                        Err(e) => this.show_error(e),
                    }
                    cx.notify();
                })
            })
            .detach();
        });
    }

    fn pick(
        &self,
        directories: bool,
        verb: &'static str,
        cx: &mut Context<Self>,
        then: impl FnOnce(&mut Self, Vec<PathBuf>, &mut Context<Self>) + 'static,
    ) {
        let answer = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories,
            multiple: directories,
            prompt: Some(verb.into()),
        });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = answer.await {
                let _ = this.update(cx, |this, cx| then(this, paths, cx));
            }
        })
        .detach();
    }

    // Running apps

    pub(crate) fn can_launch(&self) -> bool {
        self.page.as_ref().is_some_and(|page| {
            page.policy().is_some() && page.app.bundle_id.is_some() && !page.busy
        })
    }

    /// Quits the app if it is running, and starts it under its policy.
    pub(crate) fn launch(&mut self, mode: Mode, cx: &mut Context<Self>) {
        if !self.can_launch() {
            return;
        }
        if self.saving {
            self.show_error("Still saving your last change. Try again in a moment.".into());
            cx.notify();
            return;
        }
        let page = self.page.as_mut().expect("checked");
        page.busy = true;
        self.notice = None;
        let path = page.app.path.clone();
        let (app, buckle) = (page.app.clone(), self.buckle.clone());
        cx.spawn(async move |this, cx| {
            let started = cx
                .background_spawn(async move {
                    process::quit(&app)?;
                    process::start(&buckle, &app, mode)
                })
                .await;
            let started = this.update(cx, |this, cx| {
                if let Some(page) = this.page_for(&path) {
                    page.busy = false;
                    page.outdated = false;
                    this.refresh_running(cx);
                }
                cx.notify();
                started.map_err(|reason| this.show_error(reason))
            });
            let Ok(Ok(mut child)) = started else { return };
            // Waiting takes as long as the app runs, so it gets its own thread.
            let (closed, when_closed) = oneshot::channel();
            thread::spawn(move || {
                let _ = child.wait();
                let _ = closed.send(());
            });
            let _ = when_closed.await;
            let _ = this.update(cx, |this, cx| {
                if this.page_for(&path).is_some() {
                    this.refresh_running(cx);
                }
            });
        })
        .detach();
        cx.notify();
    }

    pub(crate) fn ask_to_learn(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(page) = &self.page else { return };
        let answer = window.prompt(
            PromptLevel::Warning,
            &format!("Run {} without its restrictions?", page.app.name),
            Some(
                "Learning mode blocks almost nothing. Activity then shows what your settings \
                 would have blocked. Only use it with apps you trust.",
            ),
            &["Run in Learning Mode", "Cancel"],
            cx,
        );
        let path = page.app.path.clone();
        cx.spawn(async move |this, cx| {
            if answer.await == Ok(0) {
                let _ = this.update(cx, |this, cx| {
                    if this.page_for(&path).is_some() {
                        this.launch(Mode::Learn, cx);
                    }
                });
            }
        })
        .detach();
    }

    // The log

    pub(crate) fn set_period(&mut self, period: Period, cx: &mut Context<Self>) {
        if self.period != period {
            self.period = period;
            self.follow_log(cx);
            cx.notify();
        }
    }

    /// Reads past entries and then shows new ones as they happen.
    pub(crate) fn follow_log(&mut self, cx: &mut Context<Self>) {
        let last = match self.period {
            Period::Hour => "1h",
            Period::Day => "1d",
        };
        let Some(page) = &mut self.page else { return };
        page.denials.clear();
        page.reading = true;
        let app = manager::app_ref(&page.app);
        let path = page.app.path.clone();
        page.live = Some(cx.spawn(async move |this, cx| {
            // Following starts first, so nothing is missed in between.
            let source = app.clone();
            let live = cx.background_spawn(async move { follow(&source) }).await;
            let past = cx.background_spawn(async move { denials::history(&app, last) }).await;
            let error = past.as_ref().err().or(live.as_ref().err()).map(ToString::to_string);
            let _ = this.update(cx, |this, cx| {
                if let Some(page) = this.page_for(&path) {
                    page.reading = false;
                }
                if let Some(e) = error {
                    this.show_error(e);
                }
                cx.notify();
            });
            add_denials(&this, &path, past.unwrap_or_default(), cx).await;
            let Ok((_stop, new)) = live else { return };
            let mut new = new.ready_chunks(MAX_DENIALS);
            while let Some(denials) = new.next().await {
                add_denials(&this, &path, denials, cx).await;
                cx.background_executor().timer(REDRAW).await;
            }
        }));
    }

    pub(crate) fn show_error(&mut self, text: String) {
        self.notice = Some(Notice { text: text.into(), error: true });
    }

    pub(crate) fn show_info(&mut self, text: &'static str) {
        self.notice = Some(Notice { text: text.into(), error: false });
    }
}

impl Page {
    pub fn policy(&self) -> Option<&Policy> {
        match &self.policy {
            Loaded::Policy(policy) => Some(policy),
            _ => None,
        }
    }
}

fn entry(buckle: &Buckle, app: App) -> Entry {
    let status = match buckle.load(&app) {
        Ok(Some(_)) => Status::Restricted,
        Ok(None) => Status::Free,
        Err(_) => Status::Damaged,
    };
    let icon = app.icon().or_else(|| process::icon(&app.path));
    let icon = icon.map(|png| Arc::new(Image::from_bytes(ImageFormat::Png, png)));
    Entry { app, icon, status }
}

type NewDenials = mpsc::UnboundedReceiver<Denial>;

fn follow(app: &policy::AppRef) -> std::io::Result<(denials::Stop, NewDenials)> {
    let mut log = denials::follow(app)?;
    let stop = log.stop_handle();
    let (send, receive) = mpsc::unbounded();
    // Reading blocks until something is denied, so it gets its own thread.
    thread::spawn(move || {
        for denial in log.by_ref().map_while(Result::ok) {
            if send.unbounded_send(denial).is_err() {
                break;
            }
        }
    });
    Ok((stop, receive))
}

async fn add_denials(
    this: &WeakEntity<MainWindow>,
    path: &Path,
    new: Vec<Denial>,
    cx: &mut AsyncApp,
) {
    let _ = this.update(cx, |this, cx| {
        let Some(page) = this.page_for(path) else { return };
        for denial in new {
            // Reading the past and following overlap for a moment.
            if !page.denials.contains(&denial) {
                page.denials.push(denial);
            }
        }
        let excess = page.denials.len().saturating_sub(MAX_DENIALS);
        page.denials.drain(..excess);
        this.refresh_groups(cx);
    });
}

impl Focusable for MainWindow {
    fn focus_handle(&self, _: &gpui::App) -> FocusHandle {
        self.list_focus.clone()
    }
}
