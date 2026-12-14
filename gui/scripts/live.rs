//! Run the ignored desktop integrations on two source builds of both
//! PE and ELF. Only the test binaries and MCP run. Fixtures are data.
//!
//! From gui/ with the active Rust toolchain and llvm-tools-preview:
//!   rustc --edition=2024 scripts/live.rs -o target/live
//!   target/live /absolute/path/to/zword-mcp [--release] [--features qa]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn run(command: &mut Command) {
    let result = command
        .status()
        .unwrap_or_else(|error| panic!("{command:?}: {error}"));
    assert!(result.success(), "{command:?} failed ({result})");
}

fn tools() -> PathBuf {
    let libdir = Command::new("rustc")
        .args(["--print", "target-libdir"])
        .output()
        .unwrap();
    assert!(libdir.status.success());
    Path::new(std::str::from_utf8(&libdir.stdout).unwrap().trim())
        .parent()
        .unwrap()
        .join("bin")
}

fn private_dir(path: &Path) {
    let dir = &mut fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(dir, 0o700);
    dir.create(path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
}

fn build(root: &Path, tools: &Path, pe: bool, revised: bool) -> PathBuf {
    let base = if revised { "new" } else { "old" };
    let sample = root
        .join(base)
        .with_extension(if pe { "exe" } else { "elf" });
    let triple = if pe {
        "aarch64-pc-windows-msvc"
    } else {
        "aarch64-unknown-linux-gnu"
    };
    let source = include_str!("../tests/fixtures/live/arm64.s");
    let asm = format!(".set revised, {}\n{source}", u8::from(revised));
    // Rust ships llc, so this does not depend on a system assembler or
    // cross SDK. Pass each line to its integrated assembler unchanged.
    let ir: String = asm
        .lines()
        .map(|line| format!("module asm \"{}\"\n", line.replace('"', "\\22")))
        .collect();
    fs::write(root.join("fixture.ll"), ir).unwrap();
    let llc = tools
        .join("llc")
        .with_extension(std::env::consts::EXE_EXTENSION);
    assert!(llc.is_file(), "install llvm-tools-preview with rustup");
    run(Command::new(llc)
        .current_dir(root)
        .arg(format!("-mtriple={triple}"))
        .args(["-filetype=obj", "fixture.ll", "-o", "fixture.o"]));
    let mut lld = Command::new(tools.join("rust-lld"));
    lld.current_dir(root);
    if pe {
        lld.args([
            "-flavor",
            "link",
            "/entry:entry",
            "/subsystem:console",
            "/nodefaultlib",
            "/base:0x100000000",
            "/timestamp:0",
            "fixture.o",
        ])
        .arg(format!("/out:{base}.exe"));
    } else {
        lld.args([
            "-flavor",
            "gnu",
            "-static",
            "-s",
            "-e",
            "entry",
            "-Ttext=0x100001000",
            "-Tdata=0x10000c000",
            "fixture.o",
            "-o",
        ])
        .arg(&sample);
    }
    run(&mut lld);
    sample
}

fn main() {
    let mut args = std::env::args_os().skip(1);
    let engine =
        std::path::absolute(args.next().expect("supply the zword-mcp executable")).unwrap();
    assert!(
        engine.is_file(),
        "no MCP executable at {}",
        engine.display()
    );
    let mut options = Vec::new();
    while let Some(option) = args.next() {
        if option == "--release" {
            options.push("--release");
        } else if option == "--features" && args.next().as_deref() == Some("qa".as_ref()) {
            options.extend(["--features", "qa"]);
        } else {
            panic!("usage: live <zword-mcp> [--release] [--features qa]");
        }
    }
    let tools = tools();
    for pe in [true, false] {
        let format = if pe { "pe" } else { "elf" };
        let classes = std::path::absolute("../tests/fixtures/classes")
            .unwrap()
            .join(if pe {
                "hier-msvc-O0.exe"
            } else {
                "hier-gcc-O2"
            });
        assert!(
            classes.is_file(),
            "missing hierarchy fixture {}",
            classes.display()
        );
        // TEMP may inherit a writable ACL from a shared scratch area.
        // Use the per-user application directory for the Windows store.
        #[cfg(windows)]
        let parent = PathBuf::from(std::env::var_os("LOCALAPPDATA").expect("LOCALAPPDATA"));
        #[cfg(not(windows))]
        let parent = PathBuf::from("/tmp"); // Keep local socket names short, including on macOS.
        let parent = parent.canonicalize().expect("private scratch parent");
        let root = parent.join(format!("zw-live-{}-{format}", std::process::id()));
        private_dir(&root);
        let state = root.join("state");
        let store = root.join("store");
        let session = root.join("session");
        let samples = root.join("samples");
        for path in [&state, &store, &session, &samples] {
            private_dir(path);
        }
        let sample = build(&root, &tools, pe, false);
        let new = build(&root, &tools, pe, true);
        let filename = sample.file_name().unwrap();
        fs::copy(&sample, samples.join(filename)).unwrap();
        eprintln!("Running {format} live tests in {}", root.display());
        let mut test = Command::new("cargo");
        test.args(["test", "-j", "4", "--locked", "--tests", "--no-fail-fast"])
            .args(&options)
            .args(["--", "--ignored", "--nocapture", "--test-threads=1"])
            .env("ZWORD_GUI_FIXTURE", format)
            .env("ZWORD_GUI_MCP", &engine)
            .env("ZWORD_GUI_STORE", store)
            .env("ZWORD_GUI_SAMPLE", &sample)
            .env("ZWORD_GUI_CLASS_SAMPLE", classes)
            .env("ZWORD_GUI_SELECT", "0x100001000")
            .env("ZWORD_GUI_TEST_ANNOTATION_WRITES", "1")
            .env("ZWORD_GUI_DIFF_OLD", &sample)
            .env("ZWORD_GUI_DIFF_NEW", new)
            .env("ZWORD_STATE_DIR", state)
            .env("ZWORD_GUI_TEST_SESSION_MCP", &engine)
            .env("ZWORD_GUI_TEST_SESSION_STORE", session)
            .env("ZWORD_GUI_TEST_SESSION_ROOT", samples)
            .env("ZWORD_GUI_TEST_SESSION_SAMPLE", filename);
        let result = test.status();
        assert_eq!(root.canonicalize().unwrap(), root);
        fs::remove_dir_all(&root).unwrap();
        assert!(
            result.expect("run cargo test").success(),
            "{format} live checks failed"
        );
    }
}
