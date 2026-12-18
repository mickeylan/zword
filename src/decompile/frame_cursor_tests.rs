//! x86-64 frame cursors (bit 120), lifted from instruction bytes.

use super::pipeline::{self, Context};
use super::profile::{self, SemanticProfile};
use super::tail_paths_tests::{Code, graph_of};

const LOAD: &str = "488b45f8"; // mov rax, [rbp-8]
const WRITE: &str = "c60001"; // mov byte [rax], 1
const NEXT: &str = "488345f801"; // add qword [rbp-8], 1
const READ: &str = "0fb600"; // movzx eax, byte [rax]

fn run(body: &[&str], profile: &'static SemanticProfile) -> pipeline::Output {
    let mut code: Vec<Code<'_>> = vec![
        ("55", "next", &[]),       // push rbp
        ("4889e5", "next", &[]),   // mov rbp, rsp
        ("4883ec20", "next", &[]), // sub rsp, 32
        ("48897df8", "next", &[]), // mov [rbp-8], rdi
    ];
    for bytes in body {
        code.push((bytes, "next", &[]));
    }
    code.push(("c9", "next", &[])); // leave
    code.push(("c3", "return", &[]));
    let graph = graph_of("elf", "x86_64", &[(0x1000, &code)]);
    pipeline::run(&graph, &Context::for_profile(profile))
}

fn texts(body: &[&str]) -> (String, String) {
    let before = run(body, profile::before_frame_cursors());
    // Bits 111 and 112 type more of these frames (`slot_types_tests`).
    let after = run(body, profile::before_slot_types());
    assert!(!before.profile.infers_frame_cursors());
    assert!(after.profile.infers_frame_cursors());
    assert_eq!(before.decompilation.status, after.decompilation.status);
    (before.decompilation.text(), after.decompilation.text())
}

#[test]
fn byte_access_and_unit_steps_keep_the_spill_mutable() {
    let body = [LOAD, WRITE, NEXT, LOAD, READ];
    let (before, after) = texts(&body);
    assert!(before.contains("uint64_t rdi"), "{before}");
    assert!(after.contains("uint8_t *rdi"), "{after}");
    assert!(after.contains("uint8_t *var_8"), "{after}");
    assert!(after.contains("*var_8 = 1;"), "{after}");
    assert!(after.contains("(uint64_t)var_8 + 1"), "{after}");
    assert!(after.contains("return *var_8;"), "{after}");

    // Works independently of the older RBP names and immutable spills.
    let old = profile::before_frame_types();
    let plain = run(&body, old);
    let result = run(&body, profile::with_frame_cursors(old));
    assert_eq!(plain.profile.id ^ result.profile.id, 1 << 120);
    let text = result.decompilation.text();
    assert!(text.contains("uint8_t *rdi"), "{text}");
    assert!(text.contains("uint8_t *local_10"), "{text}");
    let types = result.decompilation.library_types.as_ref().unwrap();
    assert_eq!(types.basis, "inferred");
    for (name, kind) in [("rdi", "parameter"), ("local_10", "local")] {
        assert!(
            types.inferred.iter().any(|ty| {
                ty.name == name
                    && ty.kind == kind
                    && ty.ty == "uint8_t *"
                    && ty.source == "inferred_from_use"
            }),
            "{name} missing from {types:?}"
        );
    }
}

#[test]
fn a_postincrement_preserves_the_old_value_across_the_store() {
    let (before, after) = texts(&[
        LOAD, "488d5001", // lea rdx, [rax+1]
        "488955f8", // mov [rbp-8], rdx
        WRITE,      // write through the previous value in rax
        LOAD, READ,
    ]);
    assert!(before.contains("uint64_t rdi"), "{before}");
    assert!(after.contains("uint8_t *rdi"), "{after}");
    assert!(after.contains(" + 1"), "{after}");
    assert!(!after.contains("*var_8 = 1;"), "{after}");
    assert!(after.contains(" = 1;"), "{after}");
}

#[test]
fn incompatible_loads_and_replacements_keep_the_previous_type() {
    for body in [
        &[LOAD, WRITE, "488345f802", LOAD, READ][..], // stride two
        &[LOAD, WRITE, NEXT, LOAD, "8b00"],           // dword read
        &[LOAD, WRITE, NEXT, LOAD, "4883e007"],       // mask the address
        &[LOAD, WRITE, NEXT, LOAD],                   // return the address
        &[LOAD, WRITE, NEXT, "488975f8", LOAD, READ], // overwrite from rsi
        &[LOAD, WRITE, NEXT, LOAD, "488906", READ],   // store through rsi
        &[LOAD, WRITE, NEXT, "4889f8"],               // return the original input
        &[LOAD, WRITE, NEXT, "488345f802", LOAD, READ], // a later stride differs
        &[LOAD, WRITE, NEXT, "668945f8", LOAD, READ], // partial overwrite
        &[NEXT, "48837df800", "0f94c0", "0fb6c0"],    // zero test alone
    ] {
        let (before, after) = texts(body);
        assert_eq!(before, after, "{body:?}");
    }
}
