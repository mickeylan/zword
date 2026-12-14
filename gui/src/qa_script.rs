// theme-lint: 0
//! Scripted input for desktop QA runs (`ZWORD_GUI_QA_SCRIPT=FILE`).
//!
//! Each line of the script is one step; blank lines and `#` comments are
//! skipped. Coordinates are in egui points (window pixels divided by the
//! display scale).
//!
//! ```text
//! wait 500            # milliseconds before the next step
//! key cmd+p           # cmd is Cmd on macOS, Ctrl elsewhere; also ctrl, alt, option, shift
//! text 1000007f4      # typed text
//! drop sample.exe     # a file dropped on the window
//! click 120 210       # primary click
//! rclick 120 210      # secondary click (context menus); mclick: middle
//! drag 10 20 300 20   # press, move in steps, release
//! press 10 20         # press and hold the primary button (then hover, wait)
//! release 10 300      # release it
//! hover 120 210       # move the pointer only (tooltips)
//! menudump menus.txt  # the macOS menu bar as AppKit has it, to a file
//! menu NewGroup      # run a menu command by its id, as a menu click does
//! scroll 600 400 -240 # wheel at a point (points; negative scrolls down)
//! shot 05-graph.png   # PNG of the window, relative to the script's folder
//! quit
//! ```
//!
//! eframe stops painting a window that other windows cover, which macOS
//! reports for any window behind the user's work. While a script runs the app
//! asks eframe to keep painting, so the run never needs the window in front.
//!
//! Events go through egui's normal input path, so they exercise the app's
//! shortcut and focus handling. They do not pass through the operating
//! system's keyboard layout or the window system, and the script never
//! starts anything outside the window.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use egui::{Event, Key, Modifiers, PointerButton, Pos2, Vec2};

pub const ENV: &str = "ZWORD_GUI_QA_SCRIPT";

#[derive(Debug)]
struct NativeDrop(PathBuf);

impl egui::DroppedFile for NativeDrop {
    fn path(&self) -> &Path {
        &self.0
    }
    fn bytes(&self) -> Result<Vec<u8>, String> {
        Err("The desktop must stage dropped files by path".into())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    Wait(Duration),
    Key(Modifiers, Key),
    Text(String),
    Drop(PathBuf),
    Click(Pos2, PointerButton),
    Drag(Pos2, Pos2),
    /// Press (true) or release the primary button at a point: a drag held
    /// across `hover` and `wait` steps.
    Button(Pos2, bool),
    Hover(Pos2),
    Menu(String),
    /// Write the system menu bar, as AppKit has it, to a file (macOS).
    MenuDump(PathBuf),
    Scroll(Pos2, f32),
    Shot(PathBuf),
    Quit,
}

pub struct QaScript {
    steps: Vec<Step>,
    next: usize,
    due: Instant,
    /// Frames already spent on a click: move, press, release.
    click_phase: u8,
}

/// What the app should do after this frame's input.
#[derive(Debug, Default, PartialEq)]
pub struct Output {
    pub shot: Option<PathBuf>,
    /// A menu command id (see `menu::Command::from_id`).
    pub menu: Option<String>,
    pub menu_dump: Option<PathBuf>,
    pub quit: bool,
}

impl QaScript {
    pub fn from_env() -> Option<Result<Self, String>> {
        // Artifact check in scripts/notices.rs, even after symbols are stripped.
        std::hint::black_box(b"ZWORD_DESKTOP_SCRIPTED_INPUT_ENABLED");
        let path = PathBuf::from(std::env::var_os(ENV).filter(|v| !v.is_empty())?);
        Some(Self::load(&path))
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let base = path.parent().unwrap_or(Path::new("."));
        Ok(Self::new(parse(&text, base, crate::shortcuts::is_mac())?))
    }

    pub fn new(steps: Vec<Step>) -> Self {
        Self {
            steps,
            next: 0,
            click_phase: 0,
            // Let the first frames lay out before input arrives.
            due: Instant::now() + Duration::from_millis(300),
        }
    }

    pub fn finished(&self) -> bool {
        self.next >= self.steps.len()
    }

    /// Feed the steps that are due into this frame's raw input. Runs at most
    /// one input step per frame so each one is handled before the next.
    pub fn feed(&mut self, raw: &mut egui::RawInput, now: Instant) -> Output {
        let mut output = Output::default();
        while let Some(step) = self.steps.get(self.next) {
            if now < self.due {
                break;
            }
            self.next += 1;
            match step.clone() {
                Step::Wait(duration) => {
                    self.due = now + duration;
                }
                Step::Key(modifiers, key) => {
                    for pressed in [true, false] {
                        raw.events.push(Event::Key {
                            key,
                            physical_key: Some(key),
                            pressed,
                            repeat: false,
                            modifiers,
                        });
                    }
                    break;
                }
                Step::Text(text) => {
                    raw.events.push(Event::Text(text));
                    break;
                }
                Step::Click(pos, button) => {
                    // Hover, press and release in separate frames, as a
                    // mouse does, so widgets that react to hover or sense
                    // drags (selectable labels in table rows) see a click.
                    match self.click_phase {
                        0 => raw.events.push(Event::PointerMoved(pos)),
                        phase => raw.events.push(Event::PointerButton {
                            pos,
                            button,
                            pressed: phase == 1,
                            modifiers: Modifiers::NONE,
                        }),
                    }
                    self.click_phase = (self.click_phase + 1) % 3;
                    if self.click_phase != 0 {
                        self.next -= 1;
                    }
                    break;
                }
                Step::Drag(from, to) => {
                    // Move, press, then eight moves to the end, then release.
                    const MOVES: u8 = 8;
                    let phase = self.click_phase;
                    let press = |pressed, pos| Event::PointerButton {
                        pos,
                        button: PointerButton::Primary,
                        pressed,
                        modifiers: Modifiers::NONE,
                    };
                    raw.events.push(match phase {
                        0 => Event::PointerMoved(from),
                        1 => press(true, from),
                        p if p < 2 + MOVES => {
                            Event::PointerMoved(from.lerp(to, f32::from(p - 1) / f32::from(MOVES)))
                        }
                        _ => press(false, to),
                    });
                    self.click_phase = (phase + 1) % (3 + MOVES);
                    if self.click_phase != 0 {
                        self.next -= 1;
                    }
                    break;
                }
                Step::Button(pos, pressed) => {
                    raw.events.push(Event::PointerMoved(pos));
                    raw.events.push(Event::PointerButton {
                        pos,
                        button: PointerButton::Primary,
                        pressed,
                        modifiers: Modifiers::NONE,
                    });
                    break;
                }
                Step::Drop(path) => {
                    raw.dropped_files
                        .push(std::sync::Arc::new(NativeDrop(path)));
                    break;
                }
                Step::Menu(id) => {
                    output.menu = Some(id);
                    break;
                }
                Step::MenuDump(path) => {
                    output.menu_dump = Some(path);
                    break;
                }
                Step::Hover(pos) => {
                    raw.events.push(Event::PointerMoved(pos));
                    break;
                }
                Step::Scroll(pos, delta) => {
                    raw.events.push(Event::PointerMoved(pos));
                    raw.events.push(Event::MouseWheel {
                        unit: egui::MouseWheelUnit::Point,
                        delta: Vec2::new(0.0, delta),
                        phase: egui::TouchPhase::Move,
                        modifiers: Modifiers::NONE,
                        source: egui::MouseWheelSource::Wheel,
                    });
                    break;
                }
                Step::Shot(path) => {
                    output.shot = Some(path);
                    // Give the capture a frame before the next step.
                    self.due = now + Duration::from_millis(150);
                    break;
                }
                Step::Quit => {
                    output.quit = true;
                    break;
                }
            }
        }
        output
    }
}

pub fn parse(text: &str, base: &Path, mac: bool) -> Result<Vec<Step>, String> {
    let mut steps = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        let (verb, rest) = line.split_once(' ').unwrap_or((line, ""));
        let rest = rest.trim();
        let error = |what: &str| format!("line {}: {what}: {line}", index + 1);
        let numbers = || -> Result<Vec<f32>, String> {
            rest.split_whitespace()
                .map(|n| n.parse::<f32>().map_err(|_| error("expected numbers")))
                .collect()
        };
        steps.push(match verb {
            "wait" => Step::Wait(Duration::from_millis(
                rest.parse().map_err(|_| error("expected milliseconds"))?,
            )),
            "key" => {
                let (modifiers, key) =
                    parse_combo(rest, mac).ok_or_else(|| error("unknown key"))?;
                Step::Key(modifiers, key)
            }
            "text" => Step::Text(rest.to_owned()),
            "drop" if !rest.is_empty() => Step::Drop(base.join(rest)),
            "click" | "rclick" | "mclick" => match numbers()?[..] {
                [x, y] => Step::Click(
                    Pos2::new(x, y),
                    match verb {
                        "rclick" => PointerButton::Secondary,
                        "mclick" => PointerButton::Middle,
                        _ => PointerButton::Primary,
                    },
                ),
                _ => return Err(error("expected x y")),
            },
            "drag" => match numbers()?[..] {
                [x1, y1, x2, y2] => Step::Drag(Pos2::new(x1, y1), Pos2::new(x2, y2)),
                _ => return Err(error("expected x1 y1 x2 y2")),
            },
            "press" | "release" => match numbers()?[..] {
                [x, y] => Step::Button(Pos2::new(x, y), verb == "press"),
                _ => return Err(error("expected x y")),
            },
            "menu" if !rest.is_empty() => Step::Menu(rest.to_owned()),
            "menudump" if !rest.is_empty() => Step::MenuDump(base.join(rest)),
            "hover" => match numbers()?[..] {
                [x, y] => Step::Hover(Pos2::new(x, y)),
                _ => return Err(error("expected x y")),
            },
            "scroll" => match numbers()?[..] {
                [x, y, delta] => Step::Scroll(Pos2::new(x, y), delta),
                _ => return Err(error("expected x y delta")),
            },
            "shot" if !rest.is_empty() => Step::Shot(base.join(rest)),
            "quit" => Step::Quit,
            _ => return Err(error("unknown step")),
        });
    }
    Ok(steps)
}

fn parse_combo(text: &str, mac: bool) -> Option<(Modifiers, Key)> {
    let mut modifiers = Modifiers::NONE;
    let mut parts: Vec<&str> = text.split('+').map(str::trim).collect();
    let key = parts.pop()?;
    for part in parts {
        modifiers = modifiers.plus(match part.to_ascii_lowercase().as_str() {
            "cmd" | "command" if mac => Modifiers::MAC_CMD.plus(Modifiers::COMMAND),
            "cmd" | "command" => Modifiers::CTRL.plus(Modifiers::COMMAND),
            "ctrl" if !mac => Modifiers::CTRL.plus(Modifiers::COMMAND),
            "ctrl" => Modifiers::CTRL,
            "alt" | "option" => Modifiers::ALT,
            "shift" => Modifiers::SHIFT,
            _ => return None,
        });
    }
    let key = match key {
        "[" => Key::OpenBracket,
        "]" => Key::CloseBracket,
        "space" => Key::Space,
        single if single.len() == 1 => Key::from_name(&single.to_ascii_uppercase())?,
        named => {
            let mut chars = named.chars();
            let first = chars.next()?.to_ascii_uppercase();
            Key::from_name(&format!("{first}{}", chars.as_str()))?
        }
    };
    Some((modifiers, key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_steps_and_platform_modifiers() {
        let script = "# comment\nwait 20\nkey cmd+p\ntext sub_\nkey escape\nkey cmd+[\nkey space\n\
                      click 10 20\nscroll 1 2 -30\nshot a.png\nquit\nhover 3 4\n";
        let steps = parse(script, Path::new("/qa"), true).unwrap();
        assert_eq!(steps[0], Step::Wait(Duration::from_millis(20)));
        assert_eq!(
            steps[1],
            Step::Key(Modifiers::MAC_CMD.plus(Modifiers::COMMAND), Key::P)
        );
        assert_eq!(steps[2], Step::Text("sub_".into()));
        assert_eq!(steps[3], Step::Key(Modifiers::NONE, Key::Escape));
        assert!(matches!(steps[4], Step::Key(_, Key::OpenBracket)));
        assert!(matches!(steps[5], Step::Key(_, Key::Space)));
        assert_eq!(steps[8], Step::Shot(PathBuf::from("/qa/a.png")));
        assert_eq!(steps[9], Step::Quit);
        assert_eq!(steps[10], Step::Hover(Pos2::new(3.0, 4.0)));
        assert_eq!(
            steps[6],
            Step::Click(Pos2::new(10.0, 20.0), PointerButton::Primary)
        );
        let more = parse(
            "rclick 1 2
mclick 3 4
drag 0 0 80 0
menu NewGroup
press 5 6
release 5 60
",
            Path::new("/qa"),
            true,
        )
        .unwrap();
        assert_eq!(
            more,
            [
                Step::Click(Pos2::new(1.0, 2.0), PointerButton::Secondary),
                Step::Click(Pos2::new(3.0, 4.0), PointerButton::Middle),
                Step::Drag(Pos2::ZERO, Pos2::new(80.0, 0.0)),
                Step::Menu("NewGroup".into()),
                Step::Button(Pos2::new(5.0, 6.0), true),
                Step::Button(Pos2::new(5.0, 60.0), false),
            ]
        );
        let windows = parse("key cmd+o", Path::new("."), false).unwrap();
        assert_eq!(
            windows[0],
            Step::Key(Modifiers::CTRL.plus(Modifiers::COMMAND), Key::O)
        );
        assert!(parse("key hyper+o", Path::new("."), true).is_err());
        assert!(parse("click 1", Path::new("."), true).is_err());
        assert!(parse("launch x", Path::new("."), true).is_err());
    }

    #[test]
    fn drops_use_the_window_input_path() {
        let base = Path::new("fixtures");
        let mut script = QaScript::new(parse("drop selected file.exe", base, false).unwrap());
        let mut raw = egui::RawInput::default();
        script.feed(&mut raw, Instant::now() + Duration::from_secs(1));
        assert_eq!(raw.dropped_files.len(), 1);
        assert_eq!(raw.dropped_files[0].path(), base.join("selected file.exe"));
        assert!(parse("drop", base, false).is_err());
    }

    #[test]
    fn feeds_one_input_step_per_frame_after_waits() {
        let mut script = QaScript::new(vec![
            Step::Key(Modifiers::NONE, Key::Escape),
            Step::Text("a".into()),
            Step::Wait(Duration::from_millis(50)),
            Step::Shot(PathBuf::from("x.png")),
            Step::Quit,
        ]);
        let start = Instant::now() + Duration::from_secs(1);
        let mut raw = egui::RawInput::default();
        assert_eq!(script.feed(&mut raw, start), Output::default());
        assert_eq!(raw.events.len(), 2);
        let mut raw = egui::RawInput::default();
        script.feed(&mut raw, start);
        assert_eq!(raw.events, vec![Event::Text("a".into())]);
        let mut raw = egui::RawInput::default();
        assert_eq!(script.feed(&mut raw, start), Output::default());
        let later = start + Duration::from_millis(60);
        assert_eq!(
            script.feed(&mut raw, later).shot,
            Some(PathBuf::from("x.png"))
        );
        assert!(script.feed(&mut raw, later + Duration::from_secs(1)).quit);
        assert!(script.finished());
    }

    #[test]
    fn clicks_hover_press_and_release_in_separate_frames() {
        let pos = Pos2::new(5.0, 6.0);
        let mut script = QaScript::new(vec![Step::Click(pos, PointerButton::Primary), Step::Quit]);
        let now = Instant::now() + Duration::from_secs(1);
        let mut frames = Vec::new();
        for _ in 0..3 {
            let mut raw = egui::RawInput::default();
            assert!(!script.feed(&mut raw, now).quit);
            frames.push(raw.events);
        }
        assert_eq!(frames[0], vec![Event::PointerMoved(pos)]);
        assert!(matches!(
            frames[1][..],
            [Event::PointerButton { pressed: true, .. }]
        ));
        assert!(matches!(
            frames[2][..],
            [Event::PointerButton { pressed: false, .. }]
        ));
        assert!(script.feed(&mut egui::RawInput::default(), now).quit);
    }
}
