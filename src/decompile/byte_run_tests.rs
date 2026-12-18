//! ARM32 unsigned byte reads, from the instructions through the rendered C.

use super::DecompilationStatus;
use super::calls::NoCallees;
use super::pipeline::{GraphSideInfo, Output, build_options, native};
use super::profile::{self, SemanticProfile};
use super::system_float_values_tests::graph;
use crate::arm32::ArmMode;
use crate::ir::lift_function_for_profile;

fn versions(mode: ArmMode, bytes: &[&[u8]]) -> (String, Output) {
    let mut graph = graph("elf", "arm", 0x8000, &[(bytes, &[])]);
    graph.arm_mode = Some(mode);
    let (last, body) = graph.blocks[0].instructions.split_last_mut().unwrap();
    last.flow = "return".into();
    for instruction in body {
        instruction.successors = vec![instruction.address + u64::from(instruction.size)].into();
    }
    let run = |dispatcher: &'static SemanticProfile| {
        let selected = profile::for_graph(dispatcher, &graph);
        let ir = lift_function_for_profile(&graph, selected);
        let side = GraphSideInfo::for_semantics(&graph, selected, &NoCallees);
        native(ir, side, selected, &build_options(selected), &NoCallees)
    };
    let old = run(profile::before_byte_runs());
    // Bit 112 types single bytes and frame slots too (`slot_types_tests`).
    let new = run(profile::before_slot_types());
    assert_eq!(old.profile.id ^ new.profile.id, 1 << 122);
    let before = old.decompilation.text();
    assert_eq!(
        old.decompilation.status,
        DecompilationStatus::Complete,
        "{before}"
    );
    assert_eq!(new.decompilation.status, old.decompilation.status);
    assert!(before.contains("uint32_t arm_r0"), "{before}");
    (before, new)
}

const FIRST: &[u8] = &[0x01, 0x78]; // ldrb r1, [r0]
const SECOND: &[u8] = &[0x40, 0x78]; // ldrb r0, [r0, #1]
const ADD: &[u8] = &[0x40, 0x18]; // adds r0, r0, r1
const RET: &[u8] = &[0x70, 0x47]; // bx lr

#[test]
fn consecutive_unsigned_loads_type_the_address_and_keep_the_byte_operations() {
    let sum = [FIRST, SECOND, ADD, RET];
    let combine = [
        FIRST,
        SECOND,
        &[0x00, 0x02], // lsls r0, r0, #8
        &[0x08, 0x43], // orrs r0, r1
        RET,
    ];
    for bytes in [sum.as_slice(), combine.as_slice()] {
        let (before, new) = versions(ArmMode::Thumb, bytes);
        let text = new.decompilation.text();
        assert!(before.contains("*(uint8_t*)arm_r0"), "{before}");
        assert!(text.contains("uint8_t *arm_r0"), "{text}");
        assert!(text.contains("arm_r0[1]"), "{text}");
        assert!(!text.contains("(uint64_t)arm_r0"), "{text}");
        assert_eq!(
            text,
            before
                .replace("uint32_t arm_r0", "uint8_t *arm_r0")
                .replace("*(uint8_t*)arm_r0", "*arm_r0")
                .replace("*(uint8_t*)(arm_r0 + 1)", "arm_r0[1]")
        );
        let types = new.decompilation.library_types.as_ref().unwrap();
        assert_eq!(types.basis, "inferred");
        assert!(types.inferred.iter().any(|row| {
            row.name == "arm_r0"
                && row.kind == "parameter"
                && row.ty == "uint8_t *"
                && row.source == "inferred_from_use"
        }));
    }
}

#[test]
fn byte_offsets_need_no_order_but_must_start_at_zero_and_have_no_gaps() {
    let r2 = &[0x42, 0x78][..]; // ldrb r2, [r0, #1]
    let add_r2 = &[0x80, 0x18][..]; // adds r0, r0, r2
    let (_, new) = versions(
        ArmMode::Thumb,
        &[r2, FIRST, &[0x80, 0x78], ADD, add_r2, RET], // ldrb r0, [r0, #2]
    );
    let text = new.decompilation.text();
    assert!(
        text.contains("arm_r0[1]") && text.contains("arm_r0[2]"),
        "{text}"
    );
    let (_, duplicate) = versions(
        ArmMode::Thumb,
        &[r2, FIRST, &[0x00, 0x78], ADD, add_r2, RET], // offsets 1, 0, 0
    );
    let text = duplicate.decompilation.text();
    assert!(
        text.contains("uint8_t *arm_r0") && text.contains("arm_r0[1]"),
        "{text}"
    );
    let cases: &[&[&[u8]]] = &[
        &[FIRST, &[0x00, 0x78], ADD, RET],             // twice at zero
        &[FIRST, &[0x80, 0x78], ADD, RET],             // zero and two
        &[&[0x41, 0x78], &[0x80, 0x78], ADD, RET],     // one and two
        &[FIRST, r2, &[0x40, 0x88], ADD, add_r2, RET], // ldrh r0, [r0, #2]
        &[FIRST, r2, ADD, add_r2, RET], // adds r0, r0, r1 uses the address as an integer
        &[FIRST, &[0x81, 0x70], SECOND, ADD, RET], // strb r1, [r0, #2]
    ];
    for bytes in cases {
        let (before, new) = versions(ArmMode::Thumb, bytes);
        assert_eq!(before, new.decompilation.text(), "{bytes:x?}");
    }
}

#[test]
fn a32_signed_byte_load_is_conflicting_evidence() {
    let pair = |second: &[u8]| {
        versions(
            ArmMode::Arm,
            &[
                &[0x00, 0x10, 0xd0, 0xe5], // ldrb r1, [r0]
                second,
                &[0x01, 0x00, 0x80, 0xe0], // add r0, r0, r1
                &[0x1e, 0xff, 0x2f, 0xe1], // bx lr
            ],
        )
    };
    let (_, new) = pair(&[0x01, 0x00, 0xd0, 0xe5]); // ldrb r0, [r0, #1]
    let text = new.decompilation.text();
    assert!(text.contains("arm_r0[1]"), "{text}");
    let (before, new) = pair(&[0xd1, 0x00, 0xd0, 0xe1]); // ldrsb r0, [r0, #1]
    assert_eq!(before, new.decompilation.text());
}
