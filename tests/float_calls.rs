//! The floats-and-saves layer on compiled code (`tests/fixtures/float_calls`,
//! built from the sources beside them; see their README).
//!
//! - A System V AMD64 call shows the XMM arguments its callee reads, after
//!   the integer ones, and a `double` result in XMM0 is returned where the
//!   function's own `pop rax` only drops an alignment push.
//! - An alignment `push rax` prints no store.
//! - A Microsoft x64 save of XMM6-XMM15 is hidden like an integer register's
//!   save and is no field of a frame object.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

#[path = "common/native_fixtures.rs"]
mod fixtures;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/float_calls")
        .join(name)
}

fn decompile(scratch: &fixtures::Scratch, file: &str, function: &str) -> (String, String) {
    let path = fixture(file);
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(["decompile", path.to_str().unwrap(), function, "--store"])
        .arg(scratch.0.join("store"))
        .output()
        .expect("running zword");
    assert!(
        output.status.success(),
        "{file} {function}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let answer: Value = serde_json::from_slice(&output.stdout).expect("JSON output");
    (
        answer["pseudocode"]
            .as_str()
            .expect("pseudocode")
            .to_owned(),
        answer["status"].as_str().expect("status").to_owned(),
    )
}

#[test]
fn system_v_calls_show_their_floating_point_arguments() {
    let scratch = fixtures::Scratch::new("float-calls-sysv");
    // blend(0.75, n, 2.0f): the integer argument the callee reads, then its
    // XMM0 and XMM1, and the double the function returns in XMM0.
    let (text, status) = decompile(&scratch, "floats.so", "call_blend");
    assert!(text.contains("blend(rdi, /*double*/ "), "{text}");
    assert!(text.contains(", /*float*/ "), "{text}");
    assert!(!text.contains("unknown arguments"), "{text}");
    assert!(text.contains("/*double*/ uint64_t call_blend("), "{text}");
    assert!(!text.contains("return rax"), "{text}");
    assert_eq!(status, "complete", "{text}");
    // hyp(a, 3.0): the caller hands its own XMM0 on and sets XMM1.
    let (text, status) = decompile(&scratch, "floats.so", "use_hyp");
    assert!(text.contains("use_hyp(uint128_t xmm0)"), "{text}");
    assert!(text.contains("hyp(/*xmm0*/ xmm0, /*double*/ "), "{text}");
    assert!(text.contains("__result_xmm0()"), "{text}");
    assert!(!text.contains("return rax"), "{text}");
    assert_eq!(status, "complete", "{text}");
    // A tail jump hands its XMM arguments on the same way.
    let (text, status) = decompile(&scratch, "floats.so", "call_third");
    assert!(text.contains("third(/*double*/ "), "{text}");
    assert!(text.contains("/* tail call */"), "{text}");
    assert_eq!(status, "complete", "{text}");
}

#[test]
fn an_alignment_push_prints_no_store() {
    let scratch = fixtures::Scratch::new("float-calls-push");
    for function in ["call_ints", "call_blend", "use_hyp"] {
        let (text, _) = decompile(&scratch, "floats.so", function);
        assert!(!text.contains("= rax;"), "{function}: {text}");
        assert!(
            text.contains("the stack-alignment push of rax not shown"),
            "{function}: {text}"
        );
    }
    // `push rbx` saves a preserved register, as before.
    let (text, _) = decompile(&scratch, "floats.so", "keep");
    assert!(text.contains("saves of rbx not shown"), "{text}");
    assert!(!text.contains("stack-alignment"), "{text}");
}

#[test]
fn microsoft_x64_xmm_saves_are_hidden() {
    let scratch = fixtures::Scratch::new("float-calls-xmm-saves");
    for (function, saved) in [("keep6", "xmm7, xmm6"), ("keep67", "xmm8, xmm7, xmm6")] {
        let (text, status) = decompile(&scratch, "saves_win.dll", function);
        for register in ["xmm6", "xmm7", "xmm8"] {
            assert!(
                !text.contains(&format!("= {register};")),
                "{function}: {text}"
            );
        }
        assert!(
            text.contains(&format!("saves of {saved} not shown")),
            "{function}: {text}"
        );
        // The frame object the callee is given holds the array alone.
        assert!(!text.contains("uint128_t field_"), "{function}: {text}");
        assert_eq!(status, "complete", "{function}: {text}");
    }
}
