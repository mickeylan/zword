// theme-lint: 0
//! A function document whose read thread panics fails its pane with
//! Retry, and Retry reads it again.

use std::time::{Duration, Instant};

use egui::{Pos2, Rect, vec2};

use super::*;
use crate::mcp::tools::{Decompilation, FunctionRow};

/// A tab without a server with `main` open, its decompilation naming a
/// saved graph and IR document.
fn opened() -> Tab {
    let ctx = egui::Context::default();
    let mut tab = Tab::new(&ctx, LaunchOptions::default());
    tab.state.begin_open(PathBuf::from("/nonexistent/ls"), 1);
    let binary = tab.state.binary.as_mut().unwrap();
    binary.loading = false;
    binary.binary_id = Some("a".repeat(64));
    binary.functions = vec![FunctionRow {
        address: 0x1000,
        name: Some("main".into()),
        size: Some(0x20),
        ..Default::default()
    }];
    tab.select(0x1000);
    let view = tab.state.view.as_mut().unwrap();
    view.pseudocode_loading = false;
    view.disasm_loading = false;
    view.decompilation = Some(Decompilation {
        graph_artifact_id: Some("g1".into()),
        artifact_id: Some("d1".into()),
        ..Default::default()
    });
    tab
}

/// Apply the document answers (other answers, such as the decompile that
/// fails without a server, are dropped) until `done` holds.
fn pump(tab: &mut Tab, done: impl Fn(&Tab) -> bool) {
    let until = Instant::now() + Duration::from_secs(10);
    while !done(tab) {
        assert!(Instant::now() < until, "no answer");
        if let Ok(event @ (Event::Graph { .. } | Event::Semantic { .. })) =
            tab.events.recv_timeout(Duration::from_millis(20))
        {
            tab.apply_event(event);
        }
    }
}

/// One frame drawn by `draw`, with `events`. Returns where it drew
/// "Retry", if it did.
fn frame(
    ctx: &egui::Context,
    events: Vec<egui::Event>,
    draw: impl FnMut(&mut egui::Ui),
) -> Option<Rect> {
    let input = egui::RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(600.0, 400.0))),
        events,
        ..Default::default()
    };
    let mut output = ctx.run_ui(input, draw);
    output.textures_delta.clear();
    retry_rect(&output.shapes)
}

/// The Graph view's document, drawn as the inspector draws it.
fn graph(ctx: &egui::Context, tab: &mut Tab, events: Vec<egui::Event>) -> Option<Rect> {
    frame(ctx, events, |ui| {
        let view = tab.state.view.as_ref();
        Tab::show_document(ui, &mut tab.details.graph, view, "graph", |_, _| ());
    })
}

fn retry_rect(shapes: &[egui::epaint::ClippedShape]) -> Option<Rect> {
    shapes.iter().find_map(|shape| match &shape.shape {
        egui::Shape::Text(text) if text.galley.text() == "Retry" => {
            Some(Rect::from_min_size(text.pos, text.galley.size()))
        }
        _ => None,
    })
}

fn click(at: Pos2, pressed: bool) -> Vec<egui::Event> {
    vec![
        egui::Event::PointerMoved(at),
        egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        },
    ]
}

fn failure(document: &Document<impl Sized>) -> Option<&str> {
    match document {
        Document::Ready(Err(message)) => Some(message),
        _ => None,
    }
}

#[test]
fn a_document_thread_that_panics_fails_its_pane_with_retry_and_retry_reloads() {
    let ctx = egui::Context::default();
    crate::theme::install(&ctx);
    let mut tab = opened();
    tab.details.panel = DetailPanel::Graph;
    tab.worker.panic_next_document();
    tab.load_inspector_document();
    assert!(matches!(tab.details.graph, Document::Loading));
    // The panic answers: no spinner for ever.
    pump(&mut tab, |tab| {
        !matches!(tab.details.graph, Document::Loading)
    });
    let message = failure(&tab.details.graph).expect("a failure");
    assert!(message.contains("injected document fault"), "{message}");
    assert!(tab.first_detail_reply_ready());

    // The pane offers Retry; a click forgets the failure.
    let retry = graph(&ctx, &mut tab, Vec::new()).expect("Retry is drawn");
    let at = retry.center();
    graph(&ctx, &mut tab, vec![egui::Event::PointerMoved(at)]);
    graph(&ctx, &mut tab, click(at, true));
    graph(&ctx, &mut tab, click(at, false));
    assert!(matches!(tab.details.graph, Document::Idle));

    // The next request reads the graph again: without a server it fails
    // plainly, not with the injected fault.
    tab.load_inspector_document();
    assert!(matches!(tab.details.graph, Document::Loading));
    pump(&mut tab, |tab| {
        !matches!(tab.details.graph, Document::Loading)
    });
    let message = failure(&tab.details.graph).expect("a failure");
    assert!(!message.contains("injected"), "{message}");
}

#[test]
fn an_ir_read_that_panics_fails_with_retry_too() {
    let ctx = egui::Context::default();
    crate::theme::install(&ctx);
    let mut tab = opened();
    tab.details.panel = DetailPanel::Ir;
    tab.worker.panic_next_document();
    tab.load_inspector_document();
    assert!(matches!(tab.details.semantic[0], Document::Loading));
    pump(&mut tab, |tab| {
        !matches!(tab.details.semantic[0], Document::Loading)
    });
    let message = failure(&tab.details.semantic[0]).expect("a failure");
    assert!(message.contains("injected"), "{message}");
    let drawn = frame(&ctx, Vec::new(), |ui| {
        let view = tab.state.view.as_ref();
        Tab::show_document(ui, &mut tab.details.semantic[0], view, "IR", |_, _| ());
    });
    assert!(drawn.is_some(), "Retry is drawn");
}
