//! The theme-lint ratchet: sizes, colours, separators and shortcut text
//! belong to `crate::theme`, so every other file in `src/` keeps a budget
//! of the old patterns on its first line, `// theme-lint: N`, and may only
//! lower it.
//!
//! Counted, outside comment lines:
//! - `.small()`, `FontId::proportional(<digit>`, `FontId::monospace(<digit>`,
//!   `.size(<digit>`
//! - `Color32::from_rgb`, `Color32::from_gray`, `Color32::from_rgba`
//! - `ui.separator()`
//! - string literals containing `Cmd+` or `Ctrl+`
//!
//! After lowering a file's count, set its budget to match. To rewrite every
//! budget to the current counts (only to seed new files), run
//! `ZWORD_THEME_LINT_SEED=1 cargo test --lib theme::lint`.

use std::path::{Path, PathBuf};

const BUDGET_PREFIX: &str = "// theme-lint: ";

/// How many lint hits `source` has.
pub fn count(source: &str) -> usize {
    source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .map(count_line)
        .sum()
}

fn count_line(line: &str) -> usize {
    let mut hits = line.matches(".small()").count();
    for call in ["FontId::proportional(", "FontId::monospace(", ".size("] {
        hits += followed_by_digit(line, call);
    }
    for call in [
        "Color32::from_rgb",
        "Color32::from_gray",
        "Color32::from_rgba",
    ] {
        // `from_rgb` is a prefix of `from_rgba_…`; count each call once.
        hits += line
            .match_indices(call)
            .filter(|(at, _)| {
                call != "Color32::from_rgb" || !line[at + call.len()..].starts_with('a')
            })
            .count();
    }
    hits += line.matches("ui.separator()").count();
    hits += string_literals(line)
        .filter(|literal| literal.contains("Cmd+") || literal.contains("Ctrl+"))
        .count();
    hits
}

fn followed_by_digit(line: &str, call: &str) -> usize {
    line.match_indices(call)
        .filter(|(at, _)| {
            line[at + call.len()..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_digit())
        })
        .count()
}

/// The double-quoted string literals of one line (escapes skipped).
fn string_literals(line: &str) -> impl Iterator<Item = &str> {
    let mut literals = Vec::new();
    let bytes = line.as_bytes();
    let mut start = None;
    let mut index = 0;
    while index < bytes.len() {
        match (bytes[index], start) {
            (b'\\', Some(_)) => index += 1,
            (b'"', None) => start = Some(index + 1),
            (b'"', Some(from)) => {
                literals.push(&line[from..index]);
                start = None;
            }
            _ => {}
        }
        index += 1;
    }
    literals.into_iter()
}

/// The budget on a file's first line.
pub fn budget(source: &str) -> Option<usize> {
    source
        .lines()
        .next()?
        .strip_prefix(BUDGET_PREFIX)?
        .trim()
        .parse()
        .ok()
}

/// Every `.rs` file under `dir`, except the theme itself.
fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().is_some_and(|name| name == "theme") {
                continue;
            }
            sources(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_each_pattern_once() {
        assert_eq!(count(r#"RichText::new("a").small()"#), 1);
        assert_eq!(count("egui::FontId::proportional(12.0)"), 1);
        assert_eq!(count("egui::FontId::proportional(SIZE)"), 0);
        assert_eq!(count("text.size(11.0).size(HEADER)"), 1);
        assert_eq!(count("Color32::from_rgb(1, 2, 3)"), 1);
        assert_eq!(count("Color32::from_rgba_unmultiplied(1, 2, 3, 4)"), 1);
        assert_eq!(count("Color32::from_gray(57)"), 1);
        assert_eq!(count("ui.separator();"), 1);
        assert_eq!(count(r#"let k = "Cmd+P"; let c = "Ctrl+Tab";"#), 2);
        assert_eq!(count(r#"// "Cmd+P" in a comment"#), 0);
        assert_eq!(count(r#"let s = "a \" Cmd+P";"#), 1);
        assert_eq!(budget("// theme-lint: 7\n//! docs"), Some(7));
        assert_eq!(budget("//! docs"), None);
    }

    #[test]
    fn every_file_stays_within_its_theme_lint_budget() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        sources(&root, &mut files);
        files.sort();
        assert!(files.len() > 20, "{root:?}");
        let seed = std::env::var_os("ZWORD_THEME_LINT_SEED").is_some();
        let mut failures = Vec::new();
        for path in files {
            let source = std::fs::read_to_string(&path).unwrap();
            let hits = count(&source);
            let name = path.strip_prefix(&root).unwrap().display().to_string();
            if seed {
                let body = match budget(&source) {
                    Some(_) => source.split_once('\n').map_or("", |(_, rest)| rest),
                    None => source.as_str(),
                };
                std::fs::write(&path, format!("{BUDGET_PREFIX}{hits}\n{body}")).unwrap();
                continue;
            }
            match budget(&source) {
                None => failures.push(format!(
                    "{name}: no `{BUDGET_PREFIX}N` first line ({hits} hits)"
                )),
                Some(limit) if hits > limit => {
                    failures.push(format!("{name}: {hits} theme-lint hits, budget {limit}"));
                }
                Some(_) => {}
            }
        }
        assert!(
            failures.is_empty(),
            "use crate::theme for sizes, colours, rules and key hints:\n{}",
            failures.join("\n")
        );
    }
}
