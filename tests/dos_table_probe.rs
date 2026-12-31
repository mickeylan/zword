// Temporary probe: TFDED.COM dispatch table bytes. Not part of the product.
use iced_x86::{Decoder, DecoderOptions, Formatter, MasmFormatter};

#[test]
#[ignore = "local probe"]
fn dos_table_probe() {
    let bytes = std::fs::read("F:/test/SGYJ/TFDED.COM").unwrap();
    println!("size={:#x}", bytes.len());
    let base = 0x100usize; // load address of file offset 0
    for start in [0x5c0usize, 0x5c8, 0x5d8, 0x5dc, 0x600] {
        let end = (start + 0x40).min(bytes.len());
        let hex = bytes[start..end]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        println!("file {start:#06x} addr {:#06x}: {hex}", start + base);
    }
    println!("--- words at 0x6C8 ---");
    let mut offset = 0x5c8usize;
    while offset + 1 < bytes.len() {
        let word = u16::from_le_bytes([bytes[offset], bytes[offset + 1]]);
        println!(
            "addr {:#06x} (file {offset:#06x}) = {word:#06x}",
            offset + base
        );
        offset += 2;
        if offset > 0x7c0 {
            break;
        }
    }
    println!("--- disassembly from 0x6C8 ---");
    let mut decoder = Decoder::with_ip(16, &bytes[0x5c8..], 0x6c8, DecoderOptions::NONE);
    let mut formatter = MasmFormatter::new();
    let mut text = String::new();
    for _ in 0..80 {
        if !decoder.can_decode() {
            break;
        }
        let instruction = decoder.decode();
        text.clear();
        formatter.format(&instruction, &mut text);
        println!(
            "{:#06x}: {} {text} flow={:?}",
            instruction.ip(),
            instruction.len(),
            instruction.flow_control()
        );
    }
    println!("--- disassembly from 0x100 ---");
    let mut decoder = Decoder::with_ip(16, &bytes, 0x100, DecoderOptions::NONE);
    let mut formatter = MasmFormatter::new();
    let mut text = String::new();
    let mut at = 0x100u64;
    while decoder.can_decode() {
        let instruction = decoder.decode();
        text.clear();
        formatter.format(&instruction, &mut text);
        println!(
            "{:#06x}:{} {text} flow={:?}",
            instruction.ip(),
            instruction.len(),
            instruction.flow_control()
        );
        if instruction.ip() >= at + 0x2a0 {
            break;
        }
        at = instruction.ip();
    }
}
