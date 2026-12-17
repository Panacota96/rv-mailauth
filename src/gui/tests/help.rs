//! The "How to use" panel (R-045): every field the GUI draws has its help in English, Spanish and French, no help
//! entry is orphaned, the registry matches the GUI source, the panel opens and closes with Escape (recorded), and
//! the quick guides' field reference is generated from the same data.
//!
//! Regenerate the guides' blocks after changing the help data:
//! `RAKVOR_BLESS_DOCS=1 cargo test -p rv-mailauth-gui --test help`.

use eframe::egui;
use rv_mailauth_gui::app::HashInvApp;
use rv_mailauth_gui::help::{self, Catalog};
use rv_mailauth_gui::help_fields::SCREENS;
use rv_mailauth_gui::state::{EvidenceLink, Phase};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

const LANGS: &[&str] = &["en", "es", "fr"];
const CATALOG: Catalog = |l| rv_mailauth_core::i18n::catalog(l).root();

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn frame(app: &mut HashInvApp, ctx: &egui::Context, events: Vec<egui::Event>) -> egui::FullOutput {
    let raw = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(1550.0, 1750.0),
        )),
        focused: true,
        events,
        ..Default::default()
    };
    let mut out = ctx.run_ui(raw, |ui| app.draw(ui));
    // Nothing is rendered: drop the font textures on purpose.
    out.textures_delta.clear();
    out
}

fn text_position(shape: &egui::Shape, label: &str) -> Option<egui::Pos2> {
    match shape {
        egui::Shape::Text(text) if text.galley.text() == label => {
            Some(text.galley.rect.translate(text.pos.to_vec2()).center())
        }
        egui::Shape::Vec(shapes) => shapes.iter().find_map(|s| text_position(s, label)),
        _ => None,
    }
}

#[test]
fn help_data_is_complete_in_every_language_and_nothing_is_orphaned() {
    let problems = help::problems(CATALOG, SCREENS, LANGS);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    const EXTRA: &[help::Screen] = &[help::Screen {
        id: "other",
        fields: &[help::field("no_such_field", "start")],
    }];
    let p = help::problems(CATALOG, EXTRA, LANGS);
    assert!(
        p.iter()
            .any(|l| l.contains("no_such_field.meaning is missing"))
    );
    assert!(p.iter().any(|l| l.contains("help.main is orphaned")));
}

#[test]
fn registry_matches_the_gui_source() {
    let app = std::fs::read_to_string(root().join("src/gui/src/app.rs")).unwrap();
    let problems = help::source_problems(SCREENS, &[&app]);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    let bad = "x.field_tip(r, \"main\", \"nope\")";
    assert!(!help::source_problems(SCREENS, &[&app, bad]).is_empty());
}

#[test]
fn required_fields_are_marked_in_every_language() {
    let required_ids = ["evidence", "hashes", "out_dir"];
    for lang in LANGS {
        let mut h = help::Help::new(CATALOG, SCREENS);
        h.set_lang(lang);
        for f in SCREENS[0].fields {
            let label = CATALOG(lang)["ui"][f.label].as_str().unwrap();
            let required = required_ids.contains(&f.id);
            assert_eq!(h.required("main", f.id), required, "{lang}.{}", f.id);
            let suffix = if required { help::REQUIRED_MARK } else { "" };
            assert_eq!(h.field_label("main", f.id), format!("{label}{suffix}"));
        }
    }
}

fn click(a: &mut HashInvApp, ctx: &egui::Context, label: &str) {
    frame(a, ctx, vec![]);
    let output = frame(a, ctx, vec![]);
    let pos = output
        .shapes
        .iter()
        .find_map(|s| text_position(&s.shape, label))
        .unwrap_or_else(|| panic!("missing {label}"));
    frame(a, ctx, vec![egui::Event::PointerMoved(pos)]);
    for pressed in [true, false] {
        frame(
            a,
            ctx,
            vec![egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: Default::default(),
            }],
        );
    }
}

fn check_panel(a: &mut HashInvApp, ctx: &egui::Context, screen: &str) {
    click(a, ctx, "How to use");
    assert!(a.help().is_open());
    assert_eq!(a.help().shown_screen(), screen);
    click(
        a,
        ctx,
        if screen == "main" {
            "Message viewer"
        } else {
            "Mail review"
        },
    );
    assert_ne!(a.help().shown_screen(), screen);
    frame(
        a,
        ctx,
        vec![egui::Event::Key {
            key: egui::Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Default::default(),
        }],
    );
    assert!(!a.help().is_open());
}

fn check_log(path: PathBuf, screens: &[&str]) {
    let events: Vec<serde_json::Value> = std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .filter(|e| e["action"].as_str().unwrap().starts_with("ui_help_"))
        .collect();
    assert_eq!(events.len(), screens.len() * 3);
    for (events, screen) in events.as_chunks::<3>().0.iter().zip(screens) {
        assert_eq!(
            events
                .iter()
                .map(|e| e["action"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "ui_help_opened",
                "ui_help_screen_selected",
                "ui_help_closed"
            ]
        );
        assert_eq!(events[0]["details"]["screen"], *screen);
    }
    assert!(events.iter().all(|e| {
        e["details"]["at_utc"]
            .as_str()
            .is_some_and(|s| s.ends_with('Z'))
    }));
}

#[test]
fn both_screens_draw_the_registry_and_audit_help_in_the_run_and_review_logs() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = HashInvApp::with_inputs([root().join("examples/sample/evidence/01-clean-rsa.eml")]);
    let ctx = egui::Context::default();
    ctx.global_style_mut(|style| style.animation_time = 0.0);
    a.state_mut().options.own_domains.push("example.org".into());
    click(&mut a, &ctx, "Worker limits (advanced)");
    check_panel(&mut a, &ctx, "main");
    let mut cfg = a.state().to_config().unwrap();
    cfg.out_dir = dir.path().to_owned();
    cfg.tsa_url = None;
    cfg.domain.isolation = rv_mailauth_core::model::Isolation::InProcess;
    a.state_mut().start();
    check_panel(&mut a, &ctx, "main");
    let run = rv_mailauth_core::run(
        &cfg,
        &mut |e| a.state_mut().apply(e),
        &AtomicBool::new(false),
    )
    .unwrap();
    let audit = run.log_dir.join("audit.jsonl");
    rv_mailauth_core::audit::verify(&audit).unwrap();
    check_log(audit, &["main"]);
    assert_eq!(a.state().phase, Phase::Finished);
    a.state_mut().load_results();
    a.state_mut().warnings.push("test".into());
    a.state_mut().evidence.push(EvidenceLink {
        index: 1,
        path: "test.eml".into(),
        evidence_id: Some("E0001".into()),
        status: "verified".into(),
    });
    frame(&mut a, &ctx, vec![]);
    assert!(a.state_mut().open_message(0));
    check_panel(&mut a, &ctx, "viewer");
    check_log(run.log_dir.join("review.jsonl"), &["main", "viewer"]);
    assert_eq!(rv_mailauth_core::review::verify(&run.log_dir), Ok(Some(7)));
    let mut expected: Vec<_> = SCREENS
        .iter()
        .flat_map(|s| {
            s.fields
                .iter()
                .filter(|f| {
                    cfg!(windows)
                        || !matches!(
                            f.id,
                            "add_files"
                                | "add_folder"
                                | "browse_case"
                                | "browse_out"
                                | "browse_cert"
                                | "browse_keys"
                        )
                })
                .map(|f| (s.id.to_string(), f.id.to_string()))
        })
        .collect();
    expected.sort();
    assert_eq!(a.help().drawn(), expected);
}

fn guide_path(lang: &str) -> PathBuf {
    match lang {
        "en" => root().join("docs/quick-guide.md"),
        l => root().join(format!("docs/quick-guide.{l}.md")),
    }
}

#[test]
fn quick_guides_field_reference_is_generated_from_the_help_data() {
    let bless = std::env::var_os("RAKVOR_BLESS_DOCS").is_some();
    for lang in LANGS {
        let p = guide_path(lang);
        // A Windows checkout may hold CRLF copies: compare the text, not the line endings.
        let doc = std::fs::read_to_string(&p).unwrap().replace("\r\n", "\n");
        let block = help::markdown(CATALOG, SCREENS, lang);
        let want = help::replace_block(&doc, &block).unwrap_or_else(|| {
            panic!(
                "{}: no {} ... {} block",
                p.display(),
                help::BEGIN,
                help::END
            )
        });
        if bless {
            std::fs::write(&p, &want).unwrap();
        } else {
            assert!(
                doc == want,
                "{} is out of date: run RAKVOR_BLESS_DOCS=1 cargo test -p rv-mailauth-gui --test help",
                p.display()
            );
        }
    }
}

/// The panel's own controls are drawn in help.rs (not scanned by the docs test): the guides name them.
#[test]
fn quick_guides_name_the_help_button_and_close() {
    for lang in LANGS {
        let doc = std::fs::read_to_string(guide_path(lang)).unwrap();
        for k in ["open", "close", "guide_open"] {
            let label = CATALOG(lang)["help"]["panel"][k].as_str().unwrap();
            assert!(
                doc.contains(&format!("**{label}**")),
                "{lang} quick guide lacks **{label}**"
            );
        }
    }
}
