use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/zword.ico");
    println!("cargo:rerun-if-env-changed=RC");
    println!("cargo:rerun-if-env-changed=WINDRES");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let msvc = match std::env::var("CARGO_CFG_TARGET_ENV").as_deref() {
        Ok("msvc") => true,
        Ok("gnu") => false,
        _ => return,
    };
    match compile_icon(msvc) {
        Ok(object) => println!("cargo:rustc-link-arg-bin=zword-gui={}", object.display()),
        Err(error) => {
            println!("cargo:warning=building without Windows icon and version resources: {error}")
        }
    }
}

fn compile_icon(msvc: bool) -> Result<PathBuf, String> {
    let env_path = |name| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .ok_or_else(|| format!("missing {name}"))
    };
    let out = env_path("OUT_DIR")?;
    let icon = env_path("CARGO_MANIFEST_DIR")?.join("assets/zword.ico");
    // Running the compiler in OUT_DIR gives the resource script a relative icon path.
    std::fs::copy(&icon, out.join("zword.ico"))
        .map_err(|error| format!("copying {}: {error}", icon.display()))?;
    let source = "zword-icon.rc";
    let version = env!("CARGO_PKG_VERSION");
    let numeric = format!(
        "{},{},{},0",
        env!("CARGO_PKG_VERSION_MAJOR"),
        env!("CARGO_PKG_VERSION_MINOR"),
        env!("CARGO_PKG_VERSION_PATCH")
    );
    let resources = format!(
        r#"1 ICON "zword.ico"
1 VERSIONINFO
 FILEVERSION {numeric}
 PRODUCTVERSION {numeric}
 FILEOS 0x40004
 FILETYPE 0x1
BEGIN
 BLOCK "StringFileInfo"
 BEGIN
  BLOCK "040904B0"
  BEGIN
   VALUE "FileDescription", "Zword desktop preview\0"
   VALUE "FileVersion", "{version}\0"
   VALUE "OriginalFilename", "zword-gui.exe\0"
   VALUE "ProductName", "Zword {version} preview\0"
   VALUE "ProductVersion", "{version}\0"
  END
 END
 BLOCK "VarFileInfo"
 BEGIN
  VALUE "Translation", 0x409, 1200
 END
END
"#
    );
    std::fs::write(out.join(source), resources)
        .map_err(|error| format!("writing {source}: {error}"))?;
    let (compiler, object) = if msvc {
        (
            find_msvc_resource_compiler().ok_or_else(|| {
                "rc.exe was not found (set RC or install the Windows SDK)".to_owned()
            })?,
            "zword-icon.res",
        )
    } else {
        (
            find_gnu_resource_compiler().ok_or_else(|| {
                "windres was not found (set WINDRES or put MinGW on PATH)".to_owned()
            })?,
            "zword-icon.o",
        )
    };
    let mut command = Command::new(&compiler);
    if msvc {
        command.args(["/nologo", "/fo", object, source]);
    } else {
        command.args([
            "--input",
            source,
            "--output",
            object,
            "--output-format=coff",
        ]);
    }
    let output = command
        .current_dir(&out)
        .output()
        .map_err(|error| format!("running {}: {error}", compiler.display()))?;
    if !output.status.success() {
        return Err(format!(
            "{} failed ({}): {} {}",
            compiler.display(),
            output.status,
            String::from_utf8_lossy(&output.stdout).trim(),
            String::from_utf8_lossy(&output.stderr).trim(),
        ));
    }
    Ok(out.join(object))
}

fn find_on_path(names: &[&str]) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .filter(|directory| directory.is_absolute())
        .flat_map(|directory| names.iter().map(move |name| directory.join(name)))
        .find(|candidate| candidate.is_file())
}

fn find_gnu_resource_compiler() -> Option<PathBuf> {
    if let Some(chosen) = std::env::var_os("WINDRES").filter(|value| !value.is_empty()) {
        return Some(PathBuf::from(chosen));
    }
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let prefixed = format!("{arch}-w64-mingw32-windres");
    let prefixed_exe = format!("{prefixed}.exe");
    find_on_path(&[&prefixed_exe, &prefixed, "windres.exe", "windres"])
}

/// `RC`, then `rc.exe` on `PATH`, then the newest Windows 10/11 SDK under the
/// Program Files directories (the host's architecture first), then `llvm-rc`.
fn find_msvc_resource_compiler() -> Option<PathBuf> {
    if let Some(chosen) = std::env::var_os("RC").filter(|value| !value.is_empty()) {
        return Some(PathBuf::from(chosen));
    }
    if let Some(found) = find_on_path(&["rc.exe"]) {
        return Some(found);
    }
    let host = std::env::var("HOST").unwrap_or_default();
    let native = if host.starts_with("aarch64") {
        "arm64"
    } else if host.starts_with("x86_64") {
        "x64"
    } else {
        "x86"
    };
    for root in ["ProgramFiles(x86)", "ProgramFiles"] {
        let Some(root) = std::env::var_os(root) else {
            continue;
        };
        let bin = Path::new(&root).join("Windows Kits").join("10").join("bin");
        let Ok(entries) = std::fs::read_dir(&bin) else {
            continue;
        };
        let version = |path: &Path| -> Vec<u32> {
            path.file_name()
                .and_then(|name| name.to_str())
                .map(|name| {
                    name.split('.')
                        .filter_map(|part| part.parse().ok())
                        .collect()
                })
                .unwrap_or_default()
        };
        let mut kits: Vec<PathBuf> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| version(path).len() == 4)
            .collect();
        kits.sort_by_key(|path| std::cmp::Reverse(version(path)));
        for kit in kits {
            for arch in [native, "x64", "x86"] {
                let candidate = kit.join(arch).join("rc.exe");
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    find_on_path(&["llvm-rc.exe", "llvm-rc"])
}
