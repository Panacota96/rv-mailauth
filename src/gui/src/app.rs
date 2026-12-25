//! The window. Drawing only: rules live in `state.rs`, work lives in the core (on a worker thread).
//! Rakvor dark theme; interface language EN/ES/FR switchable at any time (texts from i18n "ui").

use crate::state::{GuiState, OptionChange, Phase};
use crate::viewer::{HopView, delta_text};
use eframe::egui;
use rv_mailauth_core::model::Severity;
use rv_mailauth_core::{Event, HashAlgo, RunConfig, RunSummary, TOOL_VERSION};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

// Rakvor palette
const NIGHT: egui::Color32 = egui::Color32::from_rgb(0x0D, 0x11, 0x17);
const NIGHT2: egui::Color32 = egui::Color32::from_rgb(0x1A, 0x1F, 0x26);
const BLUE: egui::Color32 = egui::Color32::from_rgb(0x2A, 0x5C, 0xFF);
const VIOLET: egui::Color32 = egui::Color32::from_rgb(0x6B, 0x00, 0xFF);
const CYAN: egui::Color32 = egui::Color32::from_rgb(0x00, 0xE5, 0xFF);
const MIST: egui::Color32 = egui::Color32::from_rgb(0xE6, 0xE6, 0xE6);
const RED: egui::Color32 = egui::Color32::from_rgb(0xFF, 0x6B, 0x6B);
const AMBER: egui::Color32 = egui::Color32::from_rgb(0xFF, 0xB0, 0x40);
const YELLOW: egui::Color32 = egui::Color32::from_rgb(0xF2, 0xD3, 0x5B);
const GREEN: egui::Color32 = egui::Color32::from_rgb(0x4C, 0xD0, 0x8A);
const GREY: egui::Color32 = egui::Color32::from_rgb(0x9A, 0xA4, 0xB2);
// Preset values for the numeric options (one click = one audited change; the current value is always listed).
const SKEW_PRESETS: [u64; 6] = [0, 60, 300, 900, 3600, 86_400];
const TIMEOUT_PRESETS: [u64; 5] = [30, 60, 120, 300, 600];
const MEMORY_PRESETS: [u64; 5] = [512, 1024, 2048, 4096, 8192];
const MAX_MESSAGE_PRESETS: [u64; 5] = [25, 50, 100, 200, 1024];
const MAX_MBOX_PRESETS: [u64; 5] = [1_000, 10_000, 50_000, 100_000, 1_000_000];
const UI_LANGS: [(&str, &str); 3] = [("en", "English"), ("es", "Español"), ("fr", "Français")];

enum Msg {
    Event(Event),
    Done(Result<RunSummary, String>),
}

pub struct HashInvApp {
    help: crate::help::Help,
    state: GuiState,
    rx: Option<Receiver<Msg>>,
    /// `RunFinished`, held back until the worker's result arrives: the window stays locked until then.
    final_event: Option<Event>,
    /// The thread of the last run. The process must not end before it: the core would leave the audit log open.
    worker: Option<JoinHandle<()>>,
    cancel: Arc<AtomicBool>,
    /// The user closed the window during a run: it goes away once the result has arrived.
    closing: bool,
    /// The core reported an error of the run itself (not of an item): it is in no report, only in the window.
    run_error: bool,
    started: Option<Instant>,
    notice: Option<String>,
    /// The run just ended: bring its result or error into view once.
    reveal: bool,
    themed: bool,
    /// Case folder being typed; applied (and audited) when the field loses focus.
    case_entry: String,
    /// DKIM key file being typed; applied (and audited) when the field loses focus.
    dkim_entry: String,
}

fn severity_color(s: Severity) -> egui::Color32 {
    match s {
        Severity::High => RED,
        Severity::Medium => AMBER,
        Severity::Low => YELLOW,
        Severity::Info => GREY,
    }
}

fn status_color(status: &str) -> egui::Color32 {
    match status {
        "problem" => RED,
        "attention" => AMBER,
        _ => GREEN,
    }
}

fn preset_combo(
    ui: &mut egui::Ui,
    id: &str,
    current: u64,
    presets: &[u64],
) -> (egui::Response, Option<u64>) {
    let mut values: Vec<u64> = presets.to_vec();
    if !values.contains(&current) {
        values.push(current);
        values.sort();
    }
    let mut picked = None;
    let combo = egui::ComboBox::from_id_salt(id)
        .selected_text(current.to_string())
        .width(90.0)
        .show_ui(ui, |ui| {
            for v in values {
                if ui.selectable_label(v == current, v.to_string()).clicked() && v != current {
                    picked = Some(v);
                }
            }
        });
    (combo.response, picked)
}

/// Applies the Rakvor dark theme.
pub fn apply_theme(ctx: &egui::Context) {
    let mut v = egui::Visuals::dark();
    v.panel_fill = NIGHT;
    v.window_fill = NIGHT2;
    v.extreme_bg_color = NIGHT2; // text fields
    v.widgets.inactive.bg_stroke =
        egui::Stroke::new(1.0, egui::Color32::from_rgb(0x2B, 0x32, 0x40));
    v.widgets.noninteractive.bg_stroke =
        egui::Stroke::new(1.0, egui::Color32::from_rgb(0x2B, 0x32, 0x40));
    v.faint_bg_color = NIGHT2;
    v.override_text_color = Some(MIST);
    v.selection.bg_fill = BLUE;
    v.hyperlink_color = CYAN;
    v.widgets.inactive.bg_fill = NIGHT2;
    v.widgets.inactive.weak_bg_fill = NIGHT2;
    v.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, CYAN);
    // A focused checkbox is drawn with the "active" fill: keep it dark, so that only a tick reads as "on".
    v.widgets.active.bg_fill = NIGHT2;
    v.widgets.active.bg_stroke = egui::Stroke::new(2.0, CYAN);
    ctx.set_visuals(v);
}

impl HashInvApp {
    pub fn new() -> Self {
        HashInvApp {
            help: crate::help::Help::new(
                |l| rv_mailauth_core::i18n::catalog(l).root(),
                crate::help_fields::SCREENS,
            ),
            state: GuiState::default(),
            rx: None,
            final_event: None,
            worker: None,
            cancel: Arc::new(AtomicBool::new(false)),
            closing: false,
            run_error: false,
            started: None,
            notice: None,
            reveal: false,
            themed: false,
            case_entry: String::new(),
            dkim_entry: String::new(),
        }
    }

    /// A window over an existing state (headless rendering, e.g. the documentation screenshots).
    pub fn from_state(state: GuiState) -> Self {
        let dkim_entry = state
            .options
            .dkim_keys
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        HashInvApp {
            state,
            dkim_entry,
            ..Self::new()
        }
    }

    pub fn help(&self) -> &crate::help::Help {
        &self.help
    }

    pub fn help_mut(&mut self) -> &mut crate::help::Help {
        &mut self.help
    }

    pub fn state(&self) -> &GuiState {
        &self.state
    }

    pub fn state_mut(&mut self) -> &mut GuiState {
        &mut self.state
    }

    /// Starts with evidence already selected (paths given to the executable).
    pub fn with_inputs(paths: impl IntoIterator<Item = PathBuf>) -> Self {
        let mut app = Self::new();
        for p in paths {
            app.state.add_input(p);
        }
        app
    }

    /// Starts from the executable's arguments: input paths plus `--case-dir DIR` (RV Hub).
    pub fn from_launch(args: crate::launch::LaunchArgs) -> Self {
        let mut app = Self::with_inputs(args.inputs);
        if let Some(dir) = args.case_dir {
            app.state.set_case_dir_from_launcher(&dir);
            app.case_entry = dir.display().to_string();
        }
        for n in &args.notes {
            app.state.note_launch_problem(n);
        }
        if !args.notes.is_empty() {
            app.notice = Some(args.notes.join("\n"));
        }
        app
    }

    /// Applies the case folder field. A notice about the previous case goes with it.
    fn change_case(&mut self) {
        let before = self.state.case_dir.clone();
        self.state.set_case_dir(&self.case_entry.clone());
        if self.state.case_dir != before {
            self.notice = None;
        }
    }

    fn start(&mut self, ctx: &egui::Context) {
        self.change_case();
        let cfg: RunConfig = match self
            .state
            .missing_inputs()
            .and_then(|()| self.state.to_config())
        {
            Ok(c) => c,
            Err(e) => {
                self.notice = Some(e);
                self.reveal = true;
                self.state.start_refused();
                return;
            }
        };
        self.notice = None;
        self.state.start();
        self.cancel.store(false, Ordering::SeqCst);
        self.run_error = false;
        self.started = Some(Instant::now());
        let (tx, rx) = channel();
        self.rx = Some(rx);
        let cancel = self.cancel.clone();
        let repaint = ctx.clone();
        self.worker = Some(std::thread::spawn(move || {
            let tx2 = tx.clone();
            let r2 = repaint.clone();
            let mut sink = move |e: &Event| {
                let _ = tx2.send(Msg::Event(e.clone()));
                r2.request_repaint();
            };
            let result = rv_mailauth_core::run(&cfg, &mut sink, &cancel);
            let _ = tx.send(Msg::Done(result));
            repaint.request_repaint();
        }));
    }

    /// Closing the window during a run cancels it, and the window stays until the result has arrived, so the core
    /// ends the audit log. That can take a while (partial reports, a timestamp request of up to 15 s, the case
    /// lock), so the window keeps drawing instead of blocking. A failure is shown instead of closing; the next close
    /// goes through.
    fn handle_close(&mut self, ctx: &egui::Context) {
        if self.rx.is_some() && ctx.input(|i| i.viewport().close_requested()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.cancel.store(true, Ordering::SeqCst);
            self.closing = true;
            self.notice = Some(self.state.tr("closing"));
        }
        if !self.closing {
            return;
        }
        self.drain();
        if self.rx.is_some() {
            ctx.request_repaint_after(Duration::from_millis(100));
            return;
        }
        self.closing = false;
        self.notice = None;
        if self.run_error || matches!(self.state.phase, Phase::Failed(_)) {
            // It may have been closed from the taskbar while minimized.
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        } else {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    fn drain(&mut self) {
        let Some(rx) = &self.rx else { return };
        let mut finished = false;
        loop {
            let m = match rx.try_recv() {
                Ok(m) => m,
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    if let Some(e) = self.final_event.take() {
                        self.state.apply(&e);
                    }
                    if !finished {
                        self.state.fail(self.state.tr("worker_interrupted"));
                        finished = true;
                    }
                    break;
                }
            };
            if matches!(m, Msg::Done(_))
                && let Some(e) = self.final_event.take()
            {
                self.state.apply(&e);
            }
            match m {
                Msg::Event(e @ Event::RunFinished { .. }) => self.final_event = Some(e),
                Msg::Event(e) => {
                    self.run_error |= matches!(&e, Event::Error { path: None, .. });
                    if let Event::Timestamp { status, reason, .. } = &e
                        && status != "ok"
                    {
                        self.state
                            .warnings
                            .push(format!("timestamp: {}", reason.as_deref().unwrap_or("-")));
                    }
                    self.state.apply(&e)
                }
                Msg::Done(Ok(_)) => {
                    // The run is closed: read it back from its audit log for the results table.
                    self.state.load_results();
                    finished = true;
                }
                Msg::Done(Err(e)) => {
                    self.state.fail(e);
                    finished = true;
                }
            }
        }
        if finished {
            self.reveal = true;
            self.rx = None;
            self.started = None;
            // Files can be dropped again: the refusal no longer applies.
            if self.notice.as_ref().is_some_and(|n| {
                ["en", "es", "fr"]
                    .iter()
                    .any(|l| *n == rv_mailauth_core::i18n::catalog(l).ui("drop_ignored_running"))
            }) {
                self.notice = None;
            }
        }
    }

    fn header(&mut self, ui: &mut egui::Ui) {
        self.brand_header(ui);
        Self::update_banner(ui, &self.state.ui_lang);
    }

    /// The start-up release check (rv_mailauth_core::update): a line with the release page when a newer release is
    /// published; nothing while it runs, when it is turned off or when it could not be made.
    fn update_banner(ui: &mut egui::Ui, lang: &str) {
        use rv_mailauth_core::update;
        match update::gui_check() {
            Some(None) => ui
                .ctx()
                .request_repaint_after(std::time::Duration::from_millis(500)),
            Some(Some(c)) => {
                if let (Some(text), update::Check::Available { url, .. }) =
                    (update::banner(&c, "RV MailAuth", lang), &c)
                {
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.colored_label(egui::Color32::from_rgb(0xF5, 0xB0, 0x41), text);
                        ui.hyperlink_to(url.as_str(), url.as_str());
                    });
                }
            }
            None => {}
        }
    }

    fn brand_header(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(egui::vec2(38.0, 38.0), egui::Sense::hover());
            ui.painter().rect(
                rect,
                8.0,
                NIGHT2,
                egui::Stroke::new(2.0, BLUE),
                egui::StrokeKind::Inside,
            );
            ui.painter().text(
                rect.center() - egui::vec2(0.0, 3.0),
                egui::Align2::CENTER_CENTER,
                "RV",
                egui::FontId::proportional(16.0),
                MIST,
            );
            ui.painter().line_segment(
                [
                    rect.center() + egui::vec2(-8.0, 10.0),
                    rect.center() + egui::vec2(8.0, 10.0),
                ],
                egui::Stroke::new(2.0, CYAN),
            );
            ui.vertical(|ui| {
                ui.label(egui::RichText::new("R A K V O R").strong().size(16.0));
                let desc =
                    rv_mailauth_core::i18n::catalog(&self.state.ui_lang).brand()["descriptor"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string();
                ui.label(egui::RichText::new(desc).color(CYAN).size(10.0));
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let current = UI_LANGS
                    .iter()
                    .find(|(k, _)| *k == self.state.ui_lang)
                    .map(|(_, v)| *v)
                    .unwrap_or("English");
                let mut chosen = None;
                let lang = egui::ComboBox::from_id_salt("ui-lang")
                    .selected_text(current)
                    .show_ui(ui, |ui| {
                        for (k, v) in UI_LANGS {
                            if ui.selectable_label(self.state.ui_lang == k, v).clicked() {
                                chosen = Some(k);
                            }
                        }
                    });
                if let Some(k) = chosen {
                    self.state.set_ui_lang(k);
                }
                let screen = if self.state.message.is_some() {
                    self.help.field_tip(lang.response, "viewer", "ui_lang");
                    ui.label(self.help.field_label("viewer", "ui_lang"));
                    "viewer"
                } else {
                    self.help.field_tip(lang.response, "main", "ui_lang");
                    ui.label(self.help.field_label("main", "ui_lang"));
                    "main"
                };
                self.help.how_to_use(ui, screen);
                ui.weak(format!("v{}", TOOL_VERSION));
            });
        });
        ui.weak(self.state.tr("audit_note"));
        let (r, _) =
            ui.allocate_exact_size(egui::vec2(ui.available_width(), 3.0), egui::Sense::hover());
        let third = r.width() / 3.0;
        for (i, c) in [BLUE, VIOLET, CYAN].iter().enumerate() {
            ui.painter().rect_filled(
                egui::Rect::from_min_size(
                    r.min + egui::vec2(third * i as f32, 0.0),
                    egui::vec2(third, 3.0),
                ),
                0.0,
                *c,
            );
        }
    }

    fn section_title(ui: &mut egui::Ui, text: String) -> egui::Response {
        ui.add_space(4.0);
        ui.label(egui::RichText::new(text).color(CYAN).strong().size(15.0))
    }

    fn evidence_section(&mut self, ui: &mut egui::Ui, enabled: bool) {
        let heading = Self::section_title(ui, self.help.field_label("main", "evidence"));
        self.help.field_tip(heading, "main", "evidence");
        ui.label(self.state.tr("evidence_help"));
        ui.add_enabled_ui(enabled, |ui| {
            // Wrapped: a row wider than a small window would push every text below it out of view.
            ui.horizontal_wrapped(|ui| {
                #[cfg(windows)]
                {
                    let r = ui.button(self.state.tr("add_files"));
                    if self.help.field_tip(r, "main", "add_files").clicked()
                        && let Some(files) = rfd::FileDialog::new().pick_files()
                    {
                        for f in files {
                            self.state.add_input(f);
                        }
                    }
                    let r = ui.button(self.state.tr("add_folder"));
                    if self.help.field_tip(r, "main", "add_folder").clicked()
                        && let Some(d) = rfd::FileDialog::new().pick_folder()
                    {
                        self.state.add_input(d);
                    }
                }
                let hint = self.help.field_label("main", "evidence_path");
                let entry = ui.add(
                    egui::TextEdit::singleline(&mut self.state.path_entry)
                        .hint_text(hint)
                        .desired_width(320.0),
                );
                let entry = self.help.field_tip(entry, "main", "evidence_path");
                let enter = entry.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                let r = ui.button(self.state.tr("add_path"));
                if self.help.field_tip(r, "main", "add_path").clicked() || enter {
                    self.state.add_typed_path();
                }
            });
            let dropped: Vec<PathBuf> = ui.ctx().input(|i| {
                i.raw
                    .dropped_files
                    .iter()
                    .map(|f| f.path().to_path_buf())
                    .filter(|p| !p.as_os_str().is_empty())
                    .collect()
            });
            for p in dropped {
                if !self.state.add_input(p) {
                    self.notice = Some(self.state.tr("drop_ignored_running"));
                    break;
                }
            }
            let mut remove = None;
            egui::ScrollArea::vertical()
                .max_height(100.0)
                .id_salt("inputs")
                .show(ui, |ui| {
                    if self.state.inputs.is_empty() {
                        ui.weak(self.state.tr("no_evidence"));
                    }
                    for (i, p) in self.state.inputs.iter().enumerate() {
                        ui.horizontal(|ui| {
                            let r = ui.small_button("x");
                            if self.help.field_tip(r, "main", "remove_input").clicked() {
                                remove = Some(i);
                            }
                            ui.monospace(p.display().to_string());
                        });
                    }
                });
            if let Some(i) = remove {
                self.state.remove_input(i);
            }
            let mut rec = self.state.recursive;
            let r = ui.checkbox(&mut rec, self.state.tr("subfolders"));
            if self.help.field_tip(r, "main", "subfolders").changed() {
                self.state.set_recursive(rec);
            }
            ui.horizontal(|ui| {
                ui.label(self.help.field_label("main", "case_dir"));
                let hint = self.state.tr("case_dir_hint");
                let r = ui.add(
                    egui::TextEdit::singleline(&mut self.case_entry)
                        .hint_text(hint)
                        .desired_width(320.0),
                );
                let r = self.help.field_tip(r, "main", "case_dir");
                if r.lost_focus() {
                    self.change_case();
                }
                #[cfg(windows)]
                {
                    let r = ui.button(self.state.tr("browse"));
                    if self.help.field_tip(r, "main", "browse_case").clicked()
                        && let Some(d) = rfd::FileDialog::new().pick_folder()
                    {
                        self.case_entry = d.display().to_string();
                        self.change_case();
                    }
                }
            });
        });
    }

    fn hashing_section(&mut self, ui: &mut egui::Ui, enabled: bool) {
        let heading = Self::section_title(ui, self.help.field_label("main", "hashes"));
        self.help.field_tip(heading, "main", "hashes");
        ui.add_enabled_ui(enabled, |ui| {
            ui.horizontal_wrapped(|ui| {
                for a in HashAlgo::ALL {
                    let mut on = self.state.selected.contains(&a);
                    let tip = if self.state.can_toggle(a) {
                        String::new()
                    } else if on {
                        self.state.tr("hash_tip_one")
                    } else {
                        self.state.tr("hash_tip_two")
                    };
                    let can_toggle = self.state.can_toggle(a);
                    let mut tick =
                        || ui.add_enabled(can_toggle, egui::Checkbox::new(&mut on, a.name()));
                    let help = &self.help;
                    let r = match a {
                        HashAlgo::Md5 => help.field_tip(tick(), "main", "md5"),
                        HashAlgo::Sha1 => help.field_tip(tick(), "main", "sha1"),
                        HashAlgo::Sha256 => help.field_tip(tick(), "main", "sha256"),
                        HashAlgo::Sha512 => help.field_tip(tick(), "main", "sha512"),
                        HashAlgo::Sha3_256 => help.field_tip(tick(), "main", "sha3_256"),
                        HashAlgo::Blake3 => help.field_tip(tick(), "main", "blake3"),
                    };
                    let r = if tip.is_empty() {
                        r
                    } else {
                        r.on_disabled_hover_text(tip)
                    };
                    if r.changed()
                        && let Err(e) = self.state.toggle_algo(a)
                    {
                        self.notice = Some(e);
                    }
                }
            });
        });
    }

    fn report_section(&mut self, ui: &mut egui::Ui, enabled: bool) {
        Self::section_title(ui, self.state.tr("reports"));
        let tr = |k: &str| self.state.tr(k);
        let (l_browse, l_hint, l_all) = (tr("browse"), tr("case_hint"), tr("lang_all"));
        // Browse buttons are drawn on Windows only.
        let _ = &l_browse;
        let help = &self.help;
        let (l_lang, l_out, l_exam, l_case) = (
            help.field_label("main", "report_lang"),
            help.field_label("main", "out_dir"),
            help.field_label("main", "examiner"),
            help.field_label("main", "case_id"),
        );
        let l_locked = tr("out_from_case");
        ui.add_enabled_ui(enabled, |ui| {
            egui::Grid::new("report-grid")
                .num_columns(2)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.label(l_lang);
                    let choices = [
                        ("en", "English".to_string()),
                        ("es", "Español".to_string()),
                        ("fr", "Français".to_string()),
                        ("all", l_all),
                    ];
                    let current = choices
                        .iter()
                        .find(|(k, _)| *k == self.state.lang)
                        .map(|(_, v)| v.clone())
                        .unwrap_or_default();
                    let mut chosen = None;
                    let r = egui::ComboBox::from_id_salt("lang")
                        .selected_text(current)
                        .show_ui(ui, |ui| {
                            for (k, v) in &choices {
                                if ui.selectable_label(self.state.lang == *k, v).clicked() {
                                    chosen = Some(*k);
                                }
                            }
                        });
                    help.field_tip(r.response, "main", "report_lang");
                    if let Some(k) = chosen {
                        self.state.set_lang(k);
                    }
                    ui.end_row();
                    ui.label(l_out);
                    ui.horizontal(|ui| {
                        if self.state.out_locked() {
                            // Rule (state.rs): the case folder decides where the run is written.
                            let mut shown = self.state.out_dir_display();
                            let r = ui
                                .add_enabled(
                                    false,
                                    egui::TextEdit::singleline(&mut shown).desired_width(300.0),
                                )
                                .on_disabled_hover_text(&l_locked);
                            help.field_tip(r, "main", "out_dir");
                        } else {
                            let r = ui.add(
                                egui::TextEdit::singleline(&mut self.state.out_dir)
                                    .desired_width(300.0),
                            );
                            help.field_tip(r, "main", "out_dir");
                            #[cfg(windows)]
                            {
                                let r = ui.button(&l_browse);
                                if help.field_tip(r, "main", "browse_out").clicked()
                                    && let Some(d) = rfd::FileDialog::new().pick_folder()
                                {
                                    self.state.out_dir = d.display().to_string();
                                }
                            }
                        }
                    });
                    ui.end_row();
                    ui.label(l_exam);
                    let r = ui.add(
                        egui::TextEdit::singleline(&mut self.state.actor).desired_width(300.0),
                    );
                    help.field_tip(r, "main", "examiner");
                    ui.end_row();
                    ui.label(l_case);
                    let r = ui.add(
                        egui::TextEdit::singleline(&mut self.state.case_id)
                            .hint_text(l_hint)
                            .desired_width(300.0),
                    );
                    help.field_tip(r, "main", "case_id");
                    ui.end_row();
                });
        });
    }

    fn trust_section(&mut self, ui: &mut egui::Ui, enabled: bool) {
        Self::section_title(ui, self.state.tr("trust"));
        let tr = |k: &str| self.state.tr(k);
        let (l_co, l_fr, l_browse, l_tsa) = (tr("jur_co"), tr("jur_fr"), tr("browse"), tr("tsa"));
        let l_tsa_request = tr("tsa_request");
        // Browse buttons are drawn on Windows only.
        let _ = &l_browse;
        let help = &self.help;
        let (l_jur, l_cert, l_pass) = (
            help.field_label("main", "jurisdiction"),
            help.field_label("main", "sign_cert"),
            help.field_label("main", "sign_pass"),
        );
        ui.add_enabled_ui(enabled, |ui| {
            egui::Grid::new("trust-grid")
                .num_columns(2)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.label(l_jur);
                    let current = if self.state.jurisdiction == "fr" {
                        l_fr.clone()
                    } else {
                        l_co.clone()
                    };
                    let mut chosen = None;
                    let r = egui::ComboBox::from_id_salt("jur")
                        .selected_text(current)
                        .show_ui(ui, |ui| {
                            if ui
                                .selectable_label(self.state.jurisdiction == "co", &l_co)
                                .clicked()
                            {
                                chosen = Some("co");
                            }
                            if ui
                                .selectable_label(self.state.jurisdiction == "fr", &l_fr)
                                .clicked()
                            {
                                chosen = Some("fr");
                            }
                        });
                    help.field_tip(r.response, "main", "jurisdiction");
                    if let Some(j) = chosen {
                        self.state.set_jurisdiction(j);
                    }
                    ui.end_row();
                    let mut on = self.state.timestamp;
                    let mut url = self.state.tsa_url.clone();
                    ui.label(&l_tsa);
                    let c = help.field_tip(ui.checkbox(&mut on, &l_tsa_request), "main", "tsa");
                    ui.end_row();
                    ui.label(help.field_label("main", "tsa_url"));
                    ui.horizontal(|ui| {
                        let t = ui.add_enabled(
                            on,
                            egui::TextEdit::singleline(&mut url)
                                .hint_text(help.field_label("main", "tsa_url"))
                                .desired_width(280.0),
                        );
                        let t = help.field_tip(t, "main", "tsa_url");
                        if c.changed() || t.lost_focus() {
                            self.state.set_timestamp(on, &url);
                        } else {
                            self.state.tsa_url = url;
                        }
                    });
                    ui.end_row();
                    ui.label(l_cert);
                    ui.horizontal(|ui| {
                        let mut path = self.state.sign_cert.clone();
                        let r = ui.add(egui::TextEdit::singleline(&mut path).desired_width(280.0));
                        let r = help.field_tip(r, "main", "sign_cert");
                        if r.lost_focus() || r.changed() {
                            self.state.set_sign_cert(&path);
                        }
                        #[cfg(windows)]
                        {
                            let r = ui.button(&l_browse);
                            if help.field_tip(r, "main", "browse_cert").clicked()
                                && let Some(f) = rfd::FileDialog::new()
                                    .add_filter("PKCS#12", &["p12", "pfx"])
                                    .pick_file()
                            {
                                self.state.set_sign_cert(&f.display().to_string());
                            }
                        }
                    });
                    ui.end_row();
                    ui.label(l_pass);
                    let r = ui.add(
                        egui::TextEdit::singleline(&mut self.state.sign_password)
                            .password(true)
                            .desired_width(280.0),
                    );
                    help.field_tip(r, "main", "sign_pass");
                    ui.end_row();
                });
        });
    }

    fn run_section(&mut self, ui: &mut egui::Ui) {
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if self.state.is_running() {
                let r = ui.button(self.state.tr("cancel"));
                if self.help.field_tip(r, "main", "cancel").clicked() {
                    self.cancel.store(true, Ordering::SeqCst);
                    self.notice = Some(self.state.tr("cancelling"));
                }
            } else {
                let start = egui::Button::new(
                    egui::RichText::new(self.state.tr("start"))
                        .strong()
                        .color(egui::Color32::WHITE),
                )
                .fill(BLUE);
                let r = ui.add_enabled(self.state.can_start(), start);
                if self.help.field_tip(r, "main", "start").clicked() {
                    let ctx = ui.ctx().clone();
                    self.start(&ctx);
                }
            }
            if self.notice.is_none()
                && let Some(hint) = self.state.start_hint()
            {
                ui.weak(hint);
            }
        });
        // A refusal comes first: it must not scroll out of view above an older result.
        let result_top = ui.cursor().min;
        if let Some(n) = &self.notice {
            ui.colored_label(AMBER, n);
        }
        if self.state.result_is_outdated() {
            ui.colored_label(AMBER, self.state.tr("result_outdated"));
        }
        ui.add_space(6.0);
        ui.add(
            egui::ProgressBar::new(self.state.fraction())
                .text(self.state.progress_text())
                .fill(BLUE)
                .animate(self.state.is_running()),
        );
        let live = self.started.map(|s| s.elapsed().as_millis() as u64);
        ui.label(self.state.timing_text(live));
        if !self.state.current_item.is_empty() {
            ui.weak(format!(
                "{}: {}",
                self.state.tr("now"),
                crate::state::both_ends(&self.state.current_item)
            ));
        }
        match &self.state.phase {
            Phase::Failed(e) => {
                ui.colored_label(
                    RED,
                    format!(
                        "{}: {}",
                        self.state.tr("failed"),
                        crate::state::full_text(e)
                    ),
                );
            }
            Phase::Finished | Phase::Cancelled => {
                if let Some(o) = self.state.outcome.clone() {
                    ui.separator();
                    let title = if self.state.phase == Phase::Cancelled {
                        self.state.tr("cancelled")
                    } else {
                        self.state.tr("done")
                    };
                    ui.label(egui::RichText::new(title).color(CYAN).strong());
                    ui.label(format!(
                        "{} {} \u{00B7} {} {} \u{00B7} {}: {}",
                        o.items,
                        self.state.tr("files"),
                        o.errors,
                        self.state.tr("errors"),
                        self.state.tr("findings"),
                        self.state.severity_text(&o)
                    ));
                    for (severity, line, path) in self.state.notable_lines() {
                        let color = if severity == Severity::High {
                            RED
                        } else {
                            AMBER
                        };
                        ui.colored_label(color, line).on_hover_text(path);
                    }
                    if let Some(hidden) = self.state.hidden_text() {
                        ui.colored_label(AMBER, hidden);
                    }
                    ui.label(format!(
                        "{}: {}",
                        self.state.tr("tsa"),
                        self.state.tr(match self.state.run_timestamp.as_str() {
                            "ok" => "ts_ok",
                            "off" => "ts_off",
                            _ => "ts_pending",
                        })
                    ));
                    ui.label(format!(
                        "{}: {}",
                        self.state.tr("log_folder"),
                        absolute(&o.log_dir)
                    ));
                    let lines = self.state.evidence_lines();
                    if !lines.is_empty() {
                        let section = egui::CollapsingHeader::new(format!(
                            "{} ({})",
                            self.help.field_label("main", "evidence_ids"),
                            lines.len()
                        ))
                        .default_open(true)
                        .show(ui, |ui| {
                            egui::ScrollArea::vertical()
                                .max_height(120.0)
                                .id_salt("evidence-ids")
                                .show(ui, |ui| {
                                    for l in &lines {
                                        ui.monospace(l);
                                    }
                                });
                        });
                        self.help
                            .field_tip(section.header_response, "main", "evidence_ids");
                    }
                    ui.horizontal(|ui| {
                        let r = ui.button(self.state.tr("open_report"));
                        if self.help.field_tip(r, "main", "open_report").clicked() {
                            open_path(&o.report);
                        }
                        let r = ui.button(self.state.tr("open_logs"));
                        if self.help.field_tip(r, "main", "open_logs").clicked() {
                            open_path(&o.log_dir);
                        }
                    });
                }
            }
            _ => {}
        }
        if !self.state.warnings.is_empty() {
            let section = egui::CollapsingHeader::new(format!(
                "{} ({})",
                self.help.field_label("main", "warnings"),
                self.state.warnings.len()
            ))
            .default_open(true)
            .show(ui, |ui| {
                for w in &self.state.warnings {
                    ui.label(crate::state::one_line(w));
                }
            });
            self.help
                .field_tip(section.header_response, "main", "warnings");
        }
        if self.reveal && !self.state.is_running() {
            // The start of the result, not its end: a long list of findings must not push the title out.
            let r = egui::Rect::from_min_max(result_top, ui.cursor().min);
            ui.scroll_to_rect(r, Some(egui::Align::Min));
            self.reveal = false;
            ui.ctx().request_repaint();
        }
    }
}

impl HashInvApp {
    fn apply_option(&mut self, c: OptionChange) {
        if let Err(e) = self.state.set_option(c) {
            self.notice = Some(e);
        }
    }

    fn options_section(&mut self, ui: &mut egui::Ui, enabled: bool) {
        Self::section_title(ui, self.state.tr("options"));
        let tr = |k: &str| self.state.tr(k);
        let l_keys = self.help.field_label("main", "dkim_keys");
        let l_keys_hint = tr("opt_dkim_keys_hint");
        let l_online = tr("opt_online");
        let l_online_note = tr("opt_online_note");
        let l_domains = self.help.field_label("main", "own_domains");
        let l_domain_hint = tr("opt_own_domain_hint");
        let l_add = tr("opt_add");
        let l_none = tr("opt_no_domains");
        let l_att = tr("opt_attachments");
        let l_skew = self.help.field_label("main", "clock_skew");
        let l_mbox = self.help.field_label("main", "mbox_variant");
        let l_reports = tr("opt_item_reports");
        let l_all = tr("opt_reports_all");
        let l_flagged = tr("opt_reports_flagged");
        let l_browse = tr("browse");
        let l_worker = self.help.field_label("main", "worker");
        let l_worker_note = tr("opt_worker_note");
        let l_timeout = self.help.field_label("main", "timeout");
        let l_memory = self.help.field_label("main", "memory");
        let l_max_msg = self.help.field_label("main", "max_message");
        let l_max_mbox = self.help.field_label("main", "max_mbox");
        ui.add_enabled_ui(enabled, |ui| {
            egui::Grid::new("options-grid")
                .num_columns(2)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.label(&l_keys);
                    ui.horizontal(|ui| {
                        let r = ui.add(
                            egui::TextEdit::singleline(&mut self.dkim_entry)
                                .hint_text(&l_keys_hint)
                                .desired_width(420.0),
                        );
                        if self.help.field_tip(r, "main", "dkim_keys").lost_focus() {
                            let e = self.dkim_entry.clone();
                            self.apply_option(OptionChange::DkimKeys(e));
                        }
                        #[cfg(windows)]
                        if self
                            .help
                            .field_tip(ui.button(&l_browse), "main", "browse_keys")
                            .clicked()
                            && let Some(f) = rfd::FileDialog::new()
                                .add_filter("DKIM keys", &["txt", "zone", "db"])
                                .pick_file()
                        {
                            self.dkim_entry = f.display().to_string();
                            let e = self.dkim_entry.clone();
                            self.apply_option(OptionChange::DkimKeys(e));
                        }
                        let _ = &l_browse;
                    });
                    ui.end_row();
                    ui.label("");
                    ui.vertical(|ui| {
                        let mut on = self.state.options.online_dns;
                        if self
                            .help
                            .field_tip(ui.checkbox(&mut on, &l_online), "main", "online")
                            .changed()
                        {
                            self.apply_option(OptionChange::OnlineDns(on));
                        }
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(&l_online_note).size(11.0).color(if on {
                                    AMBER
                                } else {
                                    GREY
                                }),
                            )
                            .wrap(),
                        );
                    });
                    ui.end_row();
                    ui.label(&l_domains);
                    ui.vertical(|ui| {
                        let mut remove = None;
                        ui.horizontal_wrapped(|ui| {
                            if self.state.options.own_domains.is_empty() {
                                ui.weak(&l_none);
                            }
                            for d in &self.state.options.own_domains {
                                if self
                                    .help
                                    .field_tip(ui.small_button("x"), "main", "remove_domain")
                                    .clicked()
                                {
                                    remove = Some(d.clone());
                                }
                                ui.monospace(d);
                                ui.add_space(8.0);
                            }
                        });
                        if let Some(d) = remove {
                            self.apply_option(OptionChange::RemoveOwnDomain(d));
                        }
                        ui.horizontal(|ui| {
                            let r = ui.add(
                                egui::TextEdit::singleline(&mut self.state.own_domain_entry)
                                    .hint_text(&l_domain_hint)
                                    .desired_width(220.0),
                            );
                            let r = self.help.field_tip(r, "main", "own_domains");
                            let enter =
                                r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                            if (self
                                .help
                                .field_tip(ui.button(&l_add), "main", "add_domain")
                                .clicked()
                                || enter)
                                && !self.state.own_domain_entry.trim().is_empty()
                            {
                                let d = self.state.own_domain_entry.clone();
                                self.apply_option(OptionChange::AddOwnDomain(d));
                            }
                        });
                    });
                    ui.end_row();
                    ui.label("");
                    let mut att = self.state.options.extract_attachments;
                    if self
                        .help
                        .field_tip(ui.checkbox(&mut att, &l_att), "main", "attachments")
                        .changed()
                    {
                        self.apply_option(OptionChange::ExtractAttachments(att));
                    }
                    ui.end_row();
                    ui.label(&l_skew);
                    ui.horizontal(|ui| {
                        let (r, picked) = preset_combo(
                            ui,
                            "opt-skew",
                            self.state.options.clock_skew_s,
                            &SKEW_PRESETS,
                        );
                        self.help.field_tip(r, "main", "clock_skew");
                        if let Some(v) = picked {
                            self.apply_option(OptionChange::ClockSkew(v));
                        }
                        ui.add_space(16.0);
                        ui.label(&l_mbox);
                        let mut picked = None;
                        let combo = egui::ComboBox::from_id_salt("opt-mbox")
                            .selected_text(self.state.options.mbox_variant.clone())
                            .show_ui(ui, |ui| {
                                for v in crate::state::MBOX_VARIANTS {
                                    if ui
                                        .selectable_label(self.state.options.mbox_variant == v, v)
                                        .clicked()
                                    {
                                        picked = Some(v.to_string());
                                    }
                                }
                            });
                        self.help.field_tip(combo.response, "main", "mbox_variant");
                        if let Some(v) = picked {
                            self.apply_option(OptionChange::MboxVariant(v));
                        }
                    });
                    ui.end_row();
                    ui.label(&l_reports);
                    ui.horizontal(|ui| {
                        let flagged = self.state.options.item_reports_flagged_only;
                        if self
                            .help
                            .field_tip(ui.radio(!flagged, &l_all), "main", "reports_all")
                            .clicked()
                        {
                            self.apply_option(OptionChange::ItemReportsFlaggedOnly(false));
                        }
                        if self
                            .help
                            .field_tip(ui.radio(flagged, &l_flagged), "main", "reports_flagged")
                            .clicked()
                        {
                            self.apply_option(OptionChange::ItemReportsFlaggedOnly(true));
                        }
                    });
                    ui.end_row();
                });
            let section = egui::CollapsingHeader::new(&l_worker)
                .id_salt("opt-worker")
                .default_open(false)
                .show(ui, |ui| {
                    ui.weak(&l_worker_note);
                    egui::Grid::new("worker-grid")
                        .num_columns(2)
                        .spacing([12.0, 6.0])
                        .show(ui, |ui| {
                            let o = self.state.options.clone();
                            ui.label(&l_timeout);
                            let (r, picked) = preset_combo(
                                ui,
                                "opt-timeout",
                                o.worker_timeout_s,
                                &TIMEOUT_PRESETS,
                            );
                            self.help.field_tip(r, "main", "timeout");
                            if let Some(v) = picked {
                                self.apply_option(OptionChange::WorkerTimeout(v));
                            }
                            ui.end_row();
                            ui.label(&l_memory);
                            let (r, picked) =
                                preset_combo(ui, "opt-memory", o.worker_memory_mb, &MEMORY_PRESETS);
                            self.help.field_tip(r, "main", "memory");
                            if let Some(v) = picked {
                                self.apply_option(OptionChange::WorkerMemory(v));
                            }
                            ui.end_row();
                            ui.label(&l_max_msg);
                            let (r, picked) = preset_combo(
                                ui,
                                "opt-max-msg",
                                self.state.max_message_mb(),
                                &MAX_MESSAGE_PRESETS,
                            );
                            self.help.field_tip(r, "main", "max_message");
                            if let Some(v) = picked {
                                self.apply_option(OptionChange::MaxMessageMb(v));
                            }
                            ui.end_row();
                            ui.label(&l_max_mbox);
                            let (r, picked) = preset_combo(
                                ui,
                                "opt-max-mbox",
                                o.max_mbox_messages,
                                &MAX_MBOX_PRESETS,
                            );
                            self.help.field_tip(r, "main", "max_mbox");
                            if let Some(v) = picked {
                                self.apply_option(OptionChange::MaxMboxMessages(v));
                            }
                            ui.end_row();
                        });
                });
            self.help
                .field_tip(section.header_response, "main", "worker");
        });
    }

    /// Results table: one row per file, mbox messages indented under their mbox; "Open" on every message.
    fn results_section(&mut self, ui: &mut egui::Ui) {
        if let Some(e) = &self.state.run_view_error {
            ui.colored_label(
                RED,
                format!("{}: {}", self.state.tr("results_unreadable"), e),
            );
            return;
        }
        let Some(run) = &self.state.run_view else {
            return;
        };
        let mut open = None;
        let tr = |k: &str| self.state.tr(k);
        let section = egui::CollapsingHeader::new(format!(
            "{} ({})",
            self.help.field_label("main", "results"),
            run.rows.len()
        ))
        .id_salt("results")
        .default_open(true)
        .show(ui, |ui| {
            if let Some(e) = &self.state.message_error {
                ui.colored_label(RED, format!("{}: {}", tr("message_refused"), e));
            }
            egui::ScrollArea::vertical()
                .max_height(480.0)
                .id_salt("results-scroll")
                .show(ui, |ui| {
                    egui::Grid::new("results-grid")
                        .num_columns(5)
                        .striped(true)
                        .spacing([14.0, 4.0])
                        .show(ui, |ui| {
                            ui.strong("#");
                            ui.strong(tr("col_file"));
                            ui.strong(tr("col_type"));
                            ui.strong(tr("col_status"));
                            ui.strong(tr("col_findings"));
                            ui.end_row();
                            for (i, r) in run.rows.iter().enumerate() {
                                ui.monospace(r.label());
                                let name = match (r.message, r.offset) {
                                    (Some(_), Some(o)) => format!("    {}  @{}", r.name, o),
                                    (Some(_), None) => format!("    {}", r.name),
                                    _ => r.name.clone(),
                                };
                                ui.label(crate::state::one_line(&name));
                                ui.weak(crate::state::one_line(&r.detected_type));
                                ui.colored_label(
                                    status_color(&r.status),
                                    self.state.status_name(&r.status),
                                );
                                ui.horizontal(|ui| {
                                    let c = r.counts();
                                    for (n, col) in c.iter().zip([RED, AMBER, YELLOW, GREY]) {
                                        ui.colored_label(
                                            if *n > 0 { col } else { GREY },
                                            format!("{n:>2}"),
                                        );
                                    }
                                    if r.viewable()
                                        && self
                                            .help
                                            .field_tip(
                                                ui.small_button(tr("open_message")),
                                                "main",
                                                "open_message",
                                            )
                                            .clicked()
                                    {
                                        open = Some(i);
                                    }
                                });
                                ui.end_row();
                            }
                        });
                });
        });
        self.help
            .field_tip(section.header_response, "main", "results");
        if let Some(i) = open {
            self.state.open_message(i);
        }
    }

    /// The message viewer page (only digest-checked outputs; see viewer.rs).
    fn viewer_page(&mut self, ui: &mut egui::Ui) {
        let Some(m) = self.state.message.clone() else {
            return;
        };
        let tr = |k: &str| self.state.tr(k);
        let mut back = false;
        ui.horizontal(|ui| {
            back = self
                .help
                .field_tip(ui.button(tr("back")), "viewer", "back")
                .clicked();
            ui.label(
                egui::RichText::new(tr("viewer_title"))
                    .color(CYAN)
                    .strong()
                    .size(16.0),
            );
            ui.label(
                egui::RichText::new(crate::state::one_line(&m.title))
                    .strong()
                    .size(15.0),
            );
        });
        ui.horizontal_wrapped(|ui| {
            ui.colored_label(GREEN, tr("digest_ok"));
            for (f, h) in &m.files {
                ui.weak(format!("{}  SHA-256 {}…", f, &h[..h.len().min(16)]));
            }
        });
        match &self.state.review_error {
            Some(e) => {
                ui.colored_label(AMBER, format!("{} {}", tr("review_log_failed"), e));
            }
            None => {
                ui.weak(tr("review_logged"));
            }
        }
        ui.separator();
        egui::ScrollArea::vertical()
            .id_salt("viewer-scroll")
            .show(ui, |ui| {
                ui.columns(2, |cols| {
                    self.viewer_left(&mut cols[0], &m);
                    self.viewer_right(&mut cols[1], &m);
                });
            });
        if back {
            self.state.close_message();
        }
    }

    fn viewer_left(&self, ui: &mut egui::Ui, m: &crate::viewer::MessageView) {
        let tr = |k: &str| self.state.tr(k);
        Self::section_title(ui, tr("sec_addresses"));
        egui::Grid::new("addr-grid")
            .num_columns(2)
            .spacing([12.0, 4.0])
            .show(ui, |ui| {
                for a in &m.addresses {
                    ui.label(tr(a.role));
                    let value = crate::state::full_text(&a.value);
                    let text = if a.mismatch {
                        egui::RichText::new(format!("{}   ({})", value, tr("addr_mismatch")))
                            .color(AMBER)
                    } else {
                        egui::RichText::new(value)
                    };
                    ui.add(egui::Label::new(text).wrap());
                    ui.end_row();
                }
            });

        Self::section_title(ui, tr("sec_hops"));
        let h = &m.headers;
        ui.label(format!(
            "{}: {}   \u{00B7}   {}: {}",
            tr("date_header"),
            h.date_utc.clone().unwrap_or_else(|| "\u{2014}".into()),
            tr("date_to_first_hop"),
            delta_text(m.date_to_first_hop_s())
        ));
        if m.hops.is_empty() {
            ui.weak(tr("no_hops"));
        } else {
            egui::Grid::new("hop-grid")
                .num_columns(5)
                .striped(true)
                .spacing([10.0, 4.0])
                .show(ui, |ui| {
                    ui.strong(tr("hop"));
                    ui.strong(tr("hop_route"));
                    ui.strong(tr("col_date_utc"));
                    ui.strong(tr("col_delta"));
                    ui.strong("");
                    ui.end_row();
                    for x in &m.hops {
                        self.hop_row(ui, x);
                    }
                });
        }

        Self::section_title(ui, tr("sec_dkim"));
        let d = &m.dkim;
        ui.label(format!(
            "{}: {}   \u{00B7}   {}: {}  ({} keys)",
            tr("dkim_mode"),
            d.mode,
            tr("opt_dkim_keys"),
            d.key_file
                .as_deref()
                .map(|f| {
                    std::path::Path::new(f)
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| f.to_string())
                })
                .unwrap_or_else(|| tr("key_none")),
            d.keys_loaded
        ));
        if !d.evaluated {
            ui.colored_label(
                AMBER,
                format!(
                    "{}: {}",
                    tr("dkim_not_evaluated"),
                    d.not_evaluated_reason.clone().unwrap_or_default()
                ),
            );
        }
        if d.signatures.is_empty() {
            ui.weak(tr("dkim_no_signature"));
        } else {
            egui::Grid::new("dkim-grid")
                .num_columns(7)
                .striped(true)
                .spacing([10.0, 4.0])
                .show(ui, |ui| {
                    for l in [
                        "#".to_string(),
                        "d=".into(),
                        "s=".into(),
                        tr("col_algorithm"),
                        tr("col_result"),
                        tr("col_key_source"),
                        tr("col_aligned"),
                    ] {
                        ui.strong(l);
                    }
                    ui.end_row();
                    for s in &d.signatures {
                        ui.monospace(s.index.to_string());
                        ui.monospace(crate::state::both_ends(&s.domain));
                        ui.monospace(crate::state::both_ends(&s.selector));
                        ui.label(&s.algorithm);
                        let col = match s.result.as_str() {
                            "pass" => GREEN,
                            "body_hash_mismatch" => RED,
                            "signature_invalid" => AMBER,
                            _ => GREY,
                        };
                        ui.colored_label(col, &s.result)
                            .on_hover_text(crate::state::full_text(
                                s.reason.as_deref().unwrap_or_default(),
                            ));
                        let src = match s.key_source.as_str() {
                            "key_file" => match s.key_line {
                                Some(l) => format!("{} ({} {})", tr("key_file"), tr("line"), l),
                                None => tr("key_file"),
                            },
                            "current_dns" => tr("key_dns"),
                            _ => tr("key_none"),
                        };
                        if s.key_source == "current_dns" {
                            ui.colored_label(AMBER, src);
                        } else {
                            ui.label(src);
                        }
                        ui.label(if s.aligned_with_from {
                            tr("yes")
                        } else {
                            tr("no")
                        });
                        ui.end_row();
                    }
                });
        }
        ui.label(format!(
            "{}: {} ({}){}",
            tr("arc"),
            d.arc.result,
            d.arc.instances,
            d.arc
                .reason
                .as_ref()
                .map(|r| format!(" \u{00B7} {r}"))
                .unwrap_or_default()
        ));
    }

    fn hop_row(&self, ui: &mut egui::Ui, x: &HopView) {
        let tr = |k: &str| self.state.tr(k);
        ui.monospace(x.position.to_string());
        ui.label(format!(
            "{} -> {}",
            crate::state::both_ends(&x.from),
            crate::state::both_ends(&x.by)
        ))
        .on_hover_text(crate::state::full_text(&x.with));
        let zone = x
            .tz_offset_min
            .map(|m| format!(" ({:+03}:{:02})", m / 60, (m % 60).abs()))
            .unwrap_or_default();
        ui.monospace(format!(
            "{}{}",
            x.date_utc
                .clone()
                .or_else(|| x.date_raw.as_deref().map(crate::state::both_ends))
                .unwrap_or_else(|| "\u{2014}".into()),
            zone
        ));
        let delta = delta_text(x.delta_s);
        if x.out_of_order {
            ui.colored_label(RED, delta);
            ui.colored_label(RED, tr("hop_out_of_order"));
        } else if x.gap {
            ui.colored_label(AMBER, delta);
            ui.colored_label(AMBER, tr("hop_gap"));
        } else if x.undated {
            ui.label(delta);
            ui.colored_label(GREY, tr("hop_undated"));
        } else {
            ui.label(delta);
            ui.label("");
        }
        ui.end_row();
    }

    fn viewer_right(&self, ui: &mut egui::Ui, m: &crate::viewer::MessageView) {
        let tr = |k: &str| self.state.tr(k);
        Self::section_title(ui, tr("item_findings"));
        let findings = self.state.message_findings();
        if findings.is_empty() {
            ui.weak(tr("no_findings"));
        }
        for f in &findings {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.colored_label(
                        severity_color(f.severity),
                        egui::RichText::new(self.state.severity_name(f.severity)).strong(),
                    );
                    ui.label(egui::RichText::new(&f.title).strong());
                    ui.weak(&f.code);
                });
                ui.add(
                    egui::Label::new(format!(
                        "{}: {}",
                        tr("shows"),
                        crate::state::full_text(&f.shows)
                    ))
                    .wrap(),
                );
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(format!("{}: {}", tr("not_proves"), f.not_proves))
                            .color(GREY),
                    )
                    .wrap(),
                );
            });
        }

        Self::section_title(ui, tr("sec_headers"));
        egui::Grid::new("hdr-grid")
            .num_columns(2)
            .striped(true)
            .spacing([12.0, 4.0])
            .show(ui, |ui| {
                for (k, v) in m.header_rows() {
                    ui.label(tr(&k));
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(crate::state::full_text(&v)).monospace(),
                        )
                        .wrap(),
                    );
                    ui.end_row();
                }
            });

        Self::section_title(ui, tr("sec_attachments"));
        if m.attachments.is_empty() {
            ui.weak(tr("no_attachments"));
        } else {
            egui::Grid::new("att-grid")
                .num_columns(4)
                .striped(true)
                .spacing([10.0, 4.0])
                .show(ui, |ui| {
                    ui.strong("#");
                    ui.strong(tr("col_name"));
                    ui.strong(tr("col_size"));
                    ui.strong("SHA-256");
                    ui.end_row();
                    for a in &m.attachments {
                        ui.monospace(a.index.to_string());
                        ui.label(format!(
                            "{}  ({})",
                            crate::state::both_ends(a.file_name.as_deref().unwrap_or("-")),
                            crate::state::both_ends(&a.content_type)
                        ));
                        ui.monospace(a.size.to_string());
                        ui.monospace(&a.sha256);
                        ui.end_row();
                    }
                });
            let total = m.attachments_total;
            if total > m.attachments.len() as u64 {
                ui.weak(format!(
                    "+{} {}",
                    total - m.attachments.len() as u64,
                    tr("not_listed")
                ));
            }
        }
    }

    /// Draws one frame into the root `ui` (what eframe calls every frame).
    pub fn draw(&mut self, ui: &mut egui::Ui) {
        if !self.themed {
            apply_theme(ui.ctx());
            self.themed = true;
        }
        self.help.set_lang(&self.state.ui_lang);
        self.drain();
        if self.state.clear_stale_run() {
            self.notice = None;
        }
        if self.rx.is_some() {
            // Keep polling through RunFinished until Done or disconnect.
            // Keep the elapsed timer moving even when no event arrives (large files).
            ui.ctx().request_repaint_after(Duration::from_millis(200));
        }
        egui::CentralPanel::default().show(ui, |ui| {
            if self.state.message.is_some() {
                self.header(ui);
                self.viewer_page(ui);
                return;
            }
            egui::ScrollArea::vertical().show(ui, |ui| {
                self.header(ui);
                let enabled = !self.state.is_running();
                self.evidence_section(ui, enabled);
                self.hashing_section(ui, enabled);
                self.report_section(ui, enabled);
                self.trust_section(ui, enabled);
                self.options_section(ui, enabled);
                self.run_section(ui);
                if matches!(self.state.phase, Phase::Finished | Phase::Cancelled) {
                    self.results_section(ui);
                }
            });
        });
        self.help.show(ui.ctx());
        for (action, details) in self.help.take_events() {
            self.state.note_help(&action, details);
        }
    }
}

fn absolute(p: &Path) -> String {
    std::path::absolute(p)
        .unwrap_or_else(|_| p.to_path_buf())
        .display()
        .to_string()
}

impl Default for HashInvApp {
    fn default() -> Self {
        Self::new()
    }
}

fn open_path(p: &Path) {
    #[cfg(windows)]
    let _ = std::process::Command::new("explorer").arg(p).spawn();
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(p).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = std::process::Command::new("xdg-open").arg(p).spawn();
}

impl eframe::App for HashInvApp {
    /// Also called while the window is minimized, when `ui` is not.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.handle_close(ctx);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.draw(ui);
    }

    /// The last barrier, for every exit that does not wait in `handle_close` (e.g. a graphics error).
    fn on_exit(&mut self) {
        self.cancel.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            // There is no window left to show a panic; the audit log without `run_finished` is what tells it.
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::launch::parse_launch_args;

    #[test]
    fn the_window_stays_locked_until_the_result_arrives() {
        for delivered in [true, false] {
            let mut app = HashInvApp::new();
            app.state.phase = crate::state::Phase::Running;
            let (tx, rx) = channel();
            app.rx = Some(rx);
            tx.send(Msg::Event(Event::RunFinished {
                items: 4,
                bytes: 400,
                errors: 0,
                elapsed_ms: 8000,
                high: 0,
                medium: 0,
                low: 0,
                info: 0,
                report_dir: "out/reports/R".into(),
                log_dir: "out/logs/R".into(),
                cancelled: false,
            }))
            .unwrap();
            app.drain();
            assert!(app.state.is_running() && !app.state.can_start() && app.rx.is_some());
            if delivered {
                tx.send(Msg::Done(Ok(RunSummary::default()))).unwrap();
            }
            drop(tx);
            app.drain();
            assert!(!app.state.is_running() && app.rx.is_none());
            assert_eq!(
                matches!(app.state.phase, crate::state::Phase::Failed(_)),
                !delivered
            );
        }
    }

    #[test]
    fn silent_disconnect_drains_then_fails() {
        let mut app = HashInvApp::new();
        app.state.start();
        app.started = Some(Instant::now());
        let (tx, rx) = channel();
        app.rx = Some(rx);
        app.drain();
        assert!(app.state.is_running());
        tx.send(Msg::Event(Event::ItemStarted {
            index: 1,
            path: "queued".into(),
            size: 1,
        }))
        .unwrap();
        drop(tx);
        app.drain();
        assert_eq!(app.state.current_item, "queued");
        let message = app.state.tr("worker_interrupted");
        assert_ne!(message, "worker_interrupted");
        assert!(matches!(&app.state.phase, Phase::Failed(m) if *m == message));
        assert!(app.rx.is_none() && app.started.is_none());
    }

    #[test]
    fn done_before_disconnect_keeps_results() {
        let mut app = HashInvApp::new();
        app.state.start();
        let (tx, rx) = channel();
        app.rx = Some(rx);
        tx.send(Msg::Event(Event::InputEntriesSkipped {
            count: 5,
            examples: vec!["one".into(), "two".into(), "three".into()],
        }))
        .unwrap();
        tx.send(Msg::Done(Ok(RunSummary {
            run_id: "completed".into(),
            ..Default::default()
        })))
        .unwrap();
        drop(tx);
        app.drain();
        assert!(app.rx.is_none());
        assert!(!matches!(app.state.phase, Phase::Failed(_)));
        assert_eq!(app.state.warnings.len(), 1);
    }

    #[test]
    fn regression_window_drop_idle_and_running() {
        #[derive(Debug)]
        struct DropFile(PathBuf);
        impl egui::DroppedFile for DropFile {
            fn path(&self) -> &std::path::Path {
                &self.0
            }

            fn bytes(&self) -> Result<Vec<u8>, String> {
                unreachable!("evidence drops use only the path")
            }
        }

        for lang in ["en", "es", "fr"] {
            let mut app = HashInvApp::new();
            app.state.ui_lang = lang.into();
            let ctx = egui::Context::default();
            let drop_file = |app: &mut HashInvApp, path: &str| {
                let raw = egui::RawInput {
                    dropped_files: vec![std::sync::Arc::new(DropFile(path.into()))],
                    ..Default::default()
                };
                let mut out = ctx.run_ui(raw, |ui| app.draw(ui));
                out.textures_delta.clear();
            };
            drop_file(&mut app, "idle.jpg");
            assert_eq!(app.state.inputs, [PathBuf::from("idle.jpg")]);
            app.state.phase = crate::state::Phase::Running;
            drop_file(&mut app, "running.jpg");
            assert_eq!(app.state.inputs, [PathBuf::from("idle.jpg")]);
            let message = app.state.tr("drop_ignored_running");
            assert_ne!(message, "drop_ignored_running");
            assert_eq!(app.notice.as_ref(), Some(&message));
            // The refusal disappears with the run, also when the language changed meanwhile.
            app.state.ui_lang = if lang == "en" { "fr" } else { "en" }.into();
            let (tx, rx) = channel();
            app.rx = Some(rx);
            tx.send(Msg::Done(Err("stopped".into()))).unwrap();
            app.drain();
            assert_eq!(app.notice, None);
        }
    }

    /// Set in the child process of the two tests below: the folder it works in.
    const CLOSE_CHILD: &str = "RV_TEST_CLOSE_CHILD";

    /// What eframe does when the window goes away: `on_exit`, then the process ends with whatever is still running.
    fn close_the_process(mut app: HashInvApp) -> ! {
        eframe::App::on_exit(&mut app);
        std::process::exit(0)
    }

    fn started_app(dir: &Path, tsa: Option<&str>) -> HashInvApp {
        // A child that hangs must fail its test, not block it.
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_secs(120));
            eprintln!("the child process took too long");
            std::process::exit(2);
        });
        let mut app = HashInvApp::with_inputs([dir.join("evidence.bin")]);
        app.state.out_dir = dir.join("out").display().to_string();
        app.state.timestamp = tsa.is_some();
        app.state.tsa_url = tsa.unwrap_or_default().into();
        app.start(&egui::Context::default());
        assert!(app.state.is_running(), "{:?}", app.notice);
        app
    }

    /// Runs `test` again in a process of its own, which must close itself, and returns the actions in its audit log.
    fn audit_after_close(test: &str, evidence_len: u64) -> Vec<String> {
        let dir = tempfile::tempdir().unwrap();
        std::fs::File::create(dir.path().join("evidence.bin"))
            .and_then(|f| f.set_len(evidence_len))
            .unwrap();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("app::tests::{test}"), "--nocapture"])
            .env(CLOSE_CHILD, dir.path())
            .env("NO_PROXY", "127.0.0.1")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let run = std::fs::read_dir(dir.path().join("out/logs"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        let audit = run.path().join("audit.jsonl");
        rv_mailauth_core::audit::verify(&audit).unwrap();
        std::fs::read_to_string(audit)
            .unwrap()
            .lines()
            .map(|l| {
                let entry: serde_json::Value = serde_json::from_str(l).unwrap();
                entry["action"].as_str().unwrap().to_string()
            })
            .collect()
    }

    #[test]
    fn closing_during_a_run_still_ends_the_audit_log() {
        if let Some(dir) = std::env::var_os(CLOSE_CHILD) {
            let mut app = started_app(Path::new(&dir), None);
            while app.state.current_item.is_empty() {
                app.drain();
                assert!(app.state.is_running(), "{:?}", app.state.phase);
                std::thread::sleep(Duration::from_millis(1));
            }
            close_the_process(app);
        }
        // Large enough to be still hashing when the window closes.
        let log = audit_after_close("closing_during_a_run_still_ends_the_audit_log", 1 << 28);
        assert!(log.iter().any(|a| a == "run_cancelled"), "{log:?}");
        assert_eq!(log.last().unwrap(), "run_finished", "{log:?}");
    }

    #[test]
    fn closing_during_the_timestamp_request_still_ends_the_audit_log() {
        if let Some(dir) = std::env::var_os(CLOSE_CHILD) {
            let tsa = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", tsa.local_addr().unwrap());
            let app = started_app(Path::new(&dir), Some(&url));
            let (request, _) = tsa.accept().unwrap();
            // The authority does not answer for a while, then drops the connection.
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(1));
                drop(request);
            });
            close_the_process(app);
        }
        let log = audit_after_close(
            "closing_during_the_timestamp_request_still_ends_the_audit_log",
            16,
        );
        assert!(log.iter().any(|a| a == "timestamp_pending"), "{log:?}");
        assert_eq!(log.last().unwrap(), "run_finished", "{log:?}");
    }

    /// An app whose run is `work`, which gets the cancel flag and the channel to the window.
    fn app_running(
        work: impl FnOnce(&AtomicBool, &std::sync::mpsc::Sender<Msg>) + Send + 'static,
    ) -> HashInvApp {
        let mut app = HashInvApp::new();
        app.state.start();
        let (tx, rx) = channel();
        app.rx = Some(rx);
        let cancel = app.cancel.clone();
        app.worker = Some(std::thread::spawn(move || work(&cancel, &tx)));
        app
    }

    /// One pass of the window as eframe runs it (only the logic while minimized) and what it asked eframe to do.
    fn commands(
        app: &mut HashInvApp,
        ctx: &egui::Context,
        close: bool,
        minimized: bool,
    ) -> Vec<egui::ViewportCommand> {
        let mut frame = eframe::Frame::_new_kittest();
        let mut raw = egui::RawInput::default();
        if close {
            let root = raw.viewports.entry(egui::ViewportId::ROOT).or_default();
            root.events.push(egui::ViewportEvent::Close);
        }
        if minimized {
            let mut out = ctx.run_logic(&raw, |ctx| eframe::App::logic(app, ctx, &mut frame));
            out.viewport_commands.remove(&egui::ViewportId::ROOT)
        } else {
            let mut out = ctx.run_ui(raw, |ui| {
                eframe::App::logic(app, ui.ctx(), &mut frame);
                eframe::App::ui(app, ui, &mut frame);
            });
            out.textures_delta.clear();
            out.viewport_output
                .remove(&egui::ViewportId::ROOT)
                .map(|v| v.commands)
        }
        .unwrap_or_default()
    }

    /// The same, as (stay open, close).
    fn pass(
        app: &mut HashInvApp,
        ctx: &egui::Context,
        close: bool,
        minimized: bool,
    ) -> (bool, bool) {
        let commands = commands(app, ctx, close, minimized);
        (
            commands.contains(&egui::ViewportCommand::CancelClose),
            commands.contains(&egui::ViewportCommand::Close),
        )
    }

    fn wait_for_worker(app: &HashInvApp) {
        let limit = Instant::now() + Duration::from_secs(20);
        while app.worker.as_ref().is_some_and(|w| !w.is_finished()) {
            assert!(Instant::now() < limit, "the worker never ended");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn the_window_stays_until_the_cancelled_run_has_ended() {
        for minimized in [false, true] {
            let ctx = egui::Context::default();
            let (finish, wait) = channel::<()>();
            let mut app = app_running(move |cancel, tx| {
                wait.recv_timeout(Duration::from_secs(20)).unwrap();
                assert!(cancel.load(Ordering::SeqCst));
                tx.send(Msg::Done(Ok(RunSummary::default()))).unwrap();
            });
            assert_eq!(pass(&mut app, &ctx, false, minimized), (false, false));
            assert!(!app.cancel.load(Ordering::SeqCst));
            // Every close request is held while the worker is busy, and the window keeps running.
            assert_eq!(pass(&mut app, &ctx, true, minimized), (true, false));
            assert!(app.cancel.load(Ordering::SeqCst));
            assert_eq!(app.notice, Some(app.state.tr("closing")));
            assert_eq!(pass(&mut app, &ctx, true, minimized), (true, false));
            assert_eq!(pass(&mut app, &ctx, false, minimized), (false, false));
            assert!(ctx.has_requested_repaint(), "nothing would wake the window");
            finish.send(()).unwrap();
            wait_for_worker(&app);
            assert_eq!(pass(&mut app, &ctx, false, minimized), (false, true));
            assert_eq!(pass(&mut app, &ctx, true, minimized), (false, false));
        }
    }

    #[test]
    fn a_problem_while_closing_is_shown_before_the_window_goes() {
        #[derive(Clone, Copy, PartialEq)]
        enum Problem {
            Failed,
            Panicked,
            CaseLog,
        }
        for problem in [Problem::Failed, Problem::Panicked, Problem::CaseLog] {
            let ctx = egui::Context::default();
            let (finish, wait) = channel::<()>();
            let mut app = app_running(move |_, tx| {
                wait.recv_timeout(Duration::from_secs(20)).unwrap();
                assert!(problem != Problem::Panicked, "expected by this test");
                let result = if problem == Problem::CaseLog {
                    tx.send(Msg::Event(Event::Error {
                        path: None,
                        message: "case log: run_finished not recorded".into(),
                    }))
                    .unwrap();
                    Ok(RunSummary::default())
                } else {
                    Err("disk full".into())
                };
                tx.send(Msg::Done(result)).unwrap();
            });
            assert_eq!(pass(&mut app, &ctx, true, false), (true, false));
            finish.send(()).unwrap();
            wait_for_worker(&app);
            // Closed from the taskbar while minimized: the window comes back to show the problem.
            let asked = commands(&mut app, &ctx, false, true);
            assert!(asked.contains(&egui::ViewportCommand::Minimized(false)));
            assert!(!asked.contains(&egui::ViewportCommand::Close));
            assert_eq!(app.notice, None);
            match problem {
                Problem::Failed => assert_eq!(app.state.phase, Phase::Failed("disk full".into())),
                Problem::Panicked => assert_eq!(
                    app.state.phase,
                    Phase::Failed(app.state.tr("worker_interrupted"))
                ),
                Problem::CaseLog => assert!(app.state.warnings[0].contains("case log")),
            }
            // Nothing is left to wait for: the next close goes through.
            assert_eq!(pass(&mut app, &ctx, true, false), (false, false));
        }
    }

    #[test]
    fn a_run_that_ended_before_does_not_hold_the_window() {
        for failed in [false, true] {
            let ctx = egui::Context::default();
            let mut app = app_running(move |_, tx| {
                let result = if failed {
                    Err("disk full".into())
                } else {
                    Ok(RunSummary::default())
                };
                tx.send(Msg::Done(result)).unwrap();
            });
            wait_for_worker(&app);
            assert_eq!(pass(&mut app, &ctx, false, false), (false, false));
            assert_eq!(pass(&mut app, &ctx, true, false), (false, false));
        }
    }

    fn launch(args: &[&str]) -> HashInvApp {
        HashInvApp::from_launch(parse_launch_args(args.iter().map(std::ffi::OsString::from)))
    }

    fn actions(app: &HashInvApp) -> Vec<&str> {
        app.state
            .ui_actions
            .iter()
            .map(|(a, _)| a.as_str())
            .collect()
    }

    #[test]
    fn launcher_case_dir_is_preset_and_audited() {
        let app = launch(&["--case-dir", "X", "a.pdf"]);
        assert_eq!(app.state.case_dir, "X");
        assert_eq!(app.case_entry, "X");
        assert!(app.state.out_locked());
        assert_eq!(app.state.inputs, vec![PathBuf::from("a.pdf")]);
        assert_eq!(
            actions(&app),
            [
                "ui_input_added",
                "ui_case_dir_from_launcher",
                "ui_case_dir_changed"
            ]
        );
        let d = &app.state.ui_actions[1].1;
        assert_eq!(d["path"], "X");
        assert!(d["at_utc"].as_str().is_some_and(|t| t.ends_with('Z')));
        assert!(app.notice.is_none());
    }

    #[test]
    fn launch_without_case_dir_keeps_the_old_behaviour() {
        let app = launch(&["a.pdf"]);
        assert!(app.state.case_dir.is_empty() && app.case_entry.is_empty());
        assert_eq!(actions(&app), ["ui_input_added"]);
    }

    #[test]
    fn case_dir_without_a_value_is_noted_and_ignored() {
        let app = launch(&["a.pdf", "--case-dir"]);
        assert!(app.state.case_dir.is_empty());
        assert_eq!(app.state.inputs, vec![PathBuf::from("a.pdf")]);
        assert_eq!(
            actions(&app),
            ["ui_input_added", "ui_launch_argument_ignored"]
        );
        assert!(
            app.notice
                .as_deref()
                .is_some_and(|n| n.contains("--case-dir"))
        );
    }

    /// Renders one frame headless (no display): what the window would draw for this state.
    fn frame(app: &mut HashInvApp) {
        let ctx = egui::Context::default();
        let raw = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1400.0, 900.0),
            )),
            ..Default::default()
        };
        let mut out = ctx.run_ui(raw, |ui| app.draw(ui));
        out.textures_delta.clear();
    }

    #[test]
    fn the_viewer_refuses_a_tampered_headers_json() {
        let (s, out) = crate::state::tests::sample_run("tamper");
        let mut app = HashInvApp::from_state(s);
        frame(&mut app);
        let run = app.state.run_view.clone().unwrap();
        let row = run
            .rows
            .iter()
            .position(|r| r.name == "03-body-edited.eml")
            .unwrap();
        assert!(app.state.open_message(row), "the untouched output opens");
        frame(&mut app);
        app.state.close_message();

        // Edit the audited headers.json after the run (a changed From domain).
        let f = run.rows[row].output("headers").unwrap();
        let path = run.report_dir.join(&f.file);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("example.org"));
        std::fs::write(&path, text.replace("example.org", "example.com")).unwrap();

        assert!(!app.state.open_message(row));
        assert!(
            app.state.message.is_none(),
            "nothing from the file is shown"
        );
        let e = app.state.message_error.clone().unwrap();
        assert!(
            e.contains("headers.json") && e.contains("does not match the digest"),
            "{e}"
        );
        frame(&mut app); // the refusal is drawn on the results page, not the viewer
        assert!(app.state.message.is_none());

        // Both the view and the refusal are in the run's review log, chained to run_finished.
        let log_dir = app.state.outcome.as_ref().unwrap().log_dir.clone();
        assert_eq!(rv_mailauth_core::review::verify(&log_dir), Ok(Some(2)));
        let review = std::fs::read_to_string(log_dir.join("review.jsonl")).unwrap();
        assert!(
            review.contains("\"ui_message_viewed\"") && review.contains("\"ui_message_refused\"")
        );

        // A path outside the report folder is never read.
        let mut evil = f.clone();
        evil.file = "../../../etc/passwd".into();
        assert!(
            run.read_audited(&evil)
                .unwrap_err()
                .contains("not a path inside")
        );
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn every_interface_text_exists_in_the_three_languages() {
        let mut keys: Vec<String> = Vec::new();
        for src in [include_str!("app.rs"), include_str!("viewer.rs")] {
            for part in src.split("tr(\"").skip(1) {
                keys.push(part.split('"').next().unwrap().to_string());
            }
            for part in src.split("\"addr_").skip(1) {
                keys.push(format!("addr_{}", part.split('"').next().unwrap()));
            }
            for part in src.split("\"hdr_").skip(1) {
                keys.push(format!("hdr_{}", part.split('"').next().unwrap()));
            }
        }
        keys.extend(["status_ok", "status_attention", "status_problem"].map(String::from));
        // (the split patterns of this test itself yield "addr_" / "hdr_" and "": not keys)
        keys.retain(|k| !k.is_empty() && !k.ends_with('_') && !k.contains(['{', ' ']));
        assert!(keys.len() > 60, "{}", keys.len());
        for (lang, text) in [
            ("en", include_str!("../../../i18n/en.json")),
            ("es", include_str!("../../../i18n/es.json")),
            ("fr", include_str!("../../../i18n/fr.json")),
        ] {
            let ui: serde_json::Value = serde_json::from_str(text).unwrap();
            for k in &keys {
                assert!(ui["ui"][k].is_string(), "ui key {k} missing in {lang}");
            }
        }
    }
}
