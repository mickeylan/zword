// theme-lint: 0
//! Finding the `zword-mcp` executable and choosing default directories.

use std::path::{Path, PathBuf};

/// The server's file name on this platform.
pub fn executable_name() -> &'static str {
    if cfg!(windows) {
        "zword-mcp.exe"
    } else {
        "zword-mcp"
    }
}

/// Where `zword-mcp` was found, for display in settings.
#[derive(Debug, Clone, PartialEq)]
pub enum Found {
    /// Configured explicitly in settings.
    Configured(PathBuf),
    /// Next to the GUI executable.
    BesideGui(PathBuf),
    /// On `PATH`.
    OnPath(PathBuf),
    /// In a cargo target directory of the zword checkout this GUI was built in.
    #[cfg(debug_assertions)]
    RepoTarget(PathBuf),
}

impl Found {
    pub fn path(&self) -> &Path {
        match self {
            Found::Configured(p) | Found::BesideGui(p) | Found::OnPath(p) => p,
            #[cfg(debug_assertions)]
            Found::RepoTarget(p) => p,
        }
    }

    pub fn describe(&self) -> &'static str {
        match self {
            Found::Configured(_) => "configured",
            Found::BesideGui(_) => "next to zword-gui",
            Found::OnPath(_) => "on PATH",
            #[cfg(debug_assertions)]
            Found::RepoTarget(_) => "repository target directory",
        }
    }
}

/// Resolve the server: the configured path if given, then next to the GUI
/// executable, then absolute `PATH` entries. Development builds also try
/// the repository's target directories.
pub fn find_server(configured: Option<&Path>) -> Option<Found> {
    if let Some(path) = configured.filter(|p| !p.as_os_str().is_empty()) {
        return path
            .is_file()
            .then(|| Found::Configured(path.to_path_buf()));
    }
    let gui_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf));
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    let path_dirs: Vec<PathBuf> = std::env::split_paths(&path_var).collect();
    #[cfg(debug_assertions)]
    let repo = repo_root();
    #[cfg(not(debug_assertions))]
    let repo = None::<PathBuf>;
    search(
        gui_dir.as_deref(),
        &path_dirs,
        repo.as_deref(),
        executable_name(),
    )
}

/// The search itself, free of process state so it can be tested.
pub fn search(
    gui_dir: Option<&Path>,
    path_dirs: &[PathBuf],
    repo_root: Option<&Path>,
    name: &str,
) -> Option<Found> {
    if let Some(dir) = gui_dir {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(Found::BesideGui(candidate));
        }
    }
    for dir in path_dirs.iter().filter(|dir| dir.is_absolute()) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(Found::OnPath(candidate));
        }
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = repo_root;
        None
    }
    #[cfg(debug_assertions)]
    search_checkout(repo_root?, name)
}

#[cfg(debug_assertions)]
fn search_checkout(repo: &Path, name: &str) -> Option<Found> {
    // The repository root build, then the GUI's own target dir (where the
    // README suggests building the engine to share one target directory).
    let mut candidates = Vec::new();
    for target in [repo.join("target"), repo.join("gui").join("target")] {
        for profile in ["release", "debug"] {
            candidates.push(target.join(profile).join(name));
            candidates.push(
                target
                    .join("x86_64-pc-windows-gnu")
                    .join(profile)
                    .join(name),
            );
        }
    }
    candidates
        .into_iter()
        .filter(|c| c.is_file())
        .max_by_key(|c| c.metadata().and_then(|m| m.modified()).ok())
        .map(Found::RepoTarget)
}

/// The zword checkout this GUI was built from (the parent of `gui/`).
#[cfg(debug_assertions)]
fn repo_root() -> Option<PathBuf> {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = manifest.parent()?;
    root.join("Cargo.toml")
        .is_file()
        .then(|| root.to_path_buf())
}

/// Default store directory. On Windows `%LOCALAPPDATA%\zword\store`, the
/// owner-controlled location the zword docs recommend there (it passes the
/// store's access-list checks); elsewhere `~/zword/store`, the one
/// `zword-mcp setup` creates, so results are shared with agent sessions.
pub fn default_store() -> PathBuf {
    let local = cfg!(windows)
        .then(|| std::env::var_os("LOCALAPPDATA"))
        .flatten();
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" });
    store_under(local.map(PathBuf::from), home.map(PathBuf::from))
}

fn store_under(local: Option<PathBuf>, home: Option<PathBuf>) -> PathBuf {
    [local, home]
        .into_iter()
        .flatten()
        .find(|path| path.is_absolute())
        .map(|path| path.join("zword").join("store"))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("zword-gui-locate-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn prefers_gui_dir_then_path_then_repo() {
        let root = scratch("order");
        let gui = root.join("gui-bin");
        let on_path = root.join("bin");
        let repo = root.join("repo");
        let release = repo.join("target").join("release");
        for d in [&gui, &on_path, &release] {
            std::fs::create_dir_all(d).unwrap();
        }
        let name = "zword-mcp-test.exe";
        std::fs::write(release.join(name), b"").unwrap();
        let paths = vec![on_path.clone()];
        #[cfg(not(debug_assertions))]
        assert_eq!(search(Some(&gui), &paths, Some(&repo), name), None);
        #[cfg(debug_assertions)]
        assert!(matches!(
            search(Some(&gui), &paths, Some(&repo), name),
            Some(Found::RepoTarget(_))
        ));
        std::fs::write(on_path.join(name), b"").unwrap();
        assert!(matches!(
            search(Some(&gui), &paths, Some(&repo), name),
            Some(Found::OnPath(_))
        ));
        std::fs::write(gui.join(name), b"").unwrap();
        assert!(matches!(
            search(Some(&gui), &paths, Some(&repo), name),
            Some(Found::BesideGui(_))
        ));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn path_entries_cannot_search_the_working_directory() {
        // Use files known to exist in the test's working directory.
        assert!(Path::new("Cargo.toml").is_file());
        assert!(Path::new("src/main.rs").is_file());
        for dir in ["", "."] {
            assert_eq!(search(None, &[dir.into()], None, "Cargo.toml"), None);
        }
        assert_eq!(search(None, &["src".into()], None, "main.rs"), None);
    }

    #[test]
    fn missing_everywhere_is_none() {
        let root = scratch("none");
        assert_eq!(
            search(
                Some(&root),
                std::slice::from_ref(&root),
                Some(&root),
                "nope.exe"
            ),
            None
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_home_requires_an_explicit_store() {
        assert!(store_under(None, None).as_os_str().is_empty());
        assert!(
            store_under(Some(".".into()), Some("home".into()))
                .as_os_str()
                .is_empty()
        );
        let root = std::env::temp_dir();
        assert_eq!(
            store_under(Some(".".into()), Some(root.clone())),
            root.join("zword/store")
        );
    }

    #[test]
    fn configured_path_must_exist() {
        assert_eq!(
            find_server(Some(Path::new("Z:/definitely/not/here.exe"))),
            None
        );
    }
}
