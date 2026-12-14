// theme-lint: 0
//! Report UI failures even on Windows builds without a console.
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use zword_gui::paths;

pub fn message(text: &str) {
    eprintln!("{text}");
    #[cfg(all(windows, not(debug_assertions)))]
    dialog(text);
}

fn dialog(text: &str) {
    rfd::MessageDialog::new()
        .set_title(paths::TITLE)
        .set_description(text)
        .show();
}

pub fn install() {
    let ui = std::thread::current().id();
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        // Workers report failures separately and may catch and recover.
        if std::thread::current().id() == ui {
            let base = paths::profile_override()
                .map(Path::to_owned)
                .or_else(|| eframe::storage_dir(paths::APP_ID))
                .filter(|dir| dir.is_absolute());
            let location = info
                .location()
                .map(|loc| loc.to_string())
                .unwrap_or_default();
            let notice = report(
                base.as_deref(),
                &location,
                info.payload_as_str().unwrap_or("Panic"),
            );
            dialog(&notice);
        }
        previous(info);
    }));
}

fn report(base: Option<&Path>, location: &str, reason: &str) -> String {
    let detail = match base.map(|dir| log(dir, location, reason)) {
        Some(Ok(path)) => format!("A crash log was saved to\n{}", path.display()),
        _ => "The crash log could not be saved in the application profile.".to_owned(),
    };
    format!("Zword encountered an unexpected error. Unsaved changes may be lost.\n\n{detail}")
}

fn log(base: &Path, location: &str, reason: &str) -> io::Result<PathBuf> {
    let dir = base.join("crashes");
    paths::ensure_private_dir(&dir)?;
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let path = dir.join(format!(
        "crash-{}-{}.log",
        time.as_millis(),
        std::process::id()
    ));
    let mut file = std::fs::File::create_new(&path)?;
    writeln!(
        file,
        "{} on {} {}",
        paths::TITLE,
        std::env::consts::OS,
        std::env::consts::ARCH
    )?;
    writeln!(file, "Unix time {} s\n{location}", time.as_secs())?;
    writeln!(file, "{}", zword_gui::theme::text::display_label(reason))?;
    writeln!(file, "{}", std::backtrace::Backtrace::force_capture())?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crash_notice_points_to_a_real_log_or_explains_failure() {
        let temp = tempfile::tempdir().unwrap();
        let notice = report(Some(temp.path()), "src/main.rs:42", "oops\nfake line");
        let path = notice.lines().last().unwrap();
        let log = std::fs::read_to_string(path).unwrap();
        assert!(log.contains(paths::TITLE) && log.contains("src/main.rs:42"));
        assert!(log.contains(r"oops\u{a}fake line"));
        assert!(!notice.contains("oops"));
        assert!(report(None, "", "").contains("could not be saved"));
        assert!(report(Some(Path::new(path)), "", "").contains("could not be saved"));
    }
}
