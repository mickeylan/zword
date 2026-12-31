// Temporary probe: how iced decodes 16-bit opcodes. Not part of the product.
use iced_x86::{Code, Decoder, DecoderOptions, Formatter, MasmFormatter};

fn main() {
    let mut invalid = Vec::new();
    let mut one_byte = Vec::new();
    for opcode in 0u16..=0xff {
        let bytes = [
            opcode as u8,
            0x01,
            0x02,
            0x03,
            0x04,
            0x05,
            0x06,
            0x07,
            0x08,
            0x09,
        ];
        let mut decoder = Decoder::with_ip(16, &bytes, 0x100, DecoderOptions::NONE);
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            invalid.push(format!("{opcode:02x}"));
        } else if instruction.code() != Code::INVALID {
            let mut text = String::new();
            MasmFormatter::new().format(&instruction, &mut text);
            one_byte.push(format!(
                "{opcode:02x} {:?} {} len={}",
                instruction.code(),
                text,
                instruction.len()
            ));
        }
    }
    println!("invalid: {}", invalid.join(" "));
    println!("--- selected forms ---");
    for bytes in [
        &[0x0f][..],
        &[0xd6][..],
        &[0x82, 0xc0, 0x01][..],
        &[0x82, 0x00, 0x01][..],
        &[0xf1][..],
        &[0x66, 0xb8, 0x34, 0x12][..],
        &[0x67, 0x8b, 0x07][..],
        &[0x2e, 0xcd, 0x21][..],
        &[0x26, 0xcd, 0x21][..],
        &[0x3e, 0xe9, 0x00, 0x00][..],
        &[0xc4, 0x06, 0x00, 0x00][..],
        &[0xc5, 0x06, 0x00, 0x00][..],
        &[0xff, 0x1e, 0x00, 0x00][..],
        &[0xff, 0x2e, 0x00, 0x00][..],
        &[0xf6, 0x00, 0x01][..],
        &[0x8f, 0x00][..],
        &[0x8f, 0xc0][..],
        &[0x0e][..],
        &[0x0f, 0x0b][..],
        &[0xd8, 0xc0][..],
        &[0x9b][..],
        &[0x9a, 0x00, 0x00, 0x00, 0x00][..],
        &[0xea, 0x00, 0x00, 0x00, 0x00][..],
        &[0xcd, 0x20][..],
        &[0xcc][..],
        &[0xce][..],
        &[0xcf][..],
    ] {
        let mut decoder = Decoder::with_ip(16, bytes, 0x100, DecoderOptions::NONE);
        let instruction = decoder.decode();
        let mut text = String::new();
        MasmFormatter::new().format(&instruction, &mut text);
        println!(
            "{:02x?} -> {:?} '{}' len={} flow={:?} ops={} mnemonic={:?}",
            bytes,
            instruction.code(),
            text,
            instruction.len(),
            instruction.flow_control(),
            instruction.op_count(),
            instruction.mnemonic()
        );
    }
    println!("--- modrm groups ---");
    for opcode in [
        0x00u8, 0x01, 0x02, 0x03, 0x80, 0x81, 0x82, 0x83, 0x8c, 0x8e, 0x8f, 0xc0, 0xc1, 0xc6, 0xc7,
        0xd0, 0xd1, 0xd2, 0xd3, 0xf6, 0xf7, 0xfe, 0xff,
    ] {
        for modrm in [
            0x00u8, 0x08, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38, 0xc0, 0xc8, 0xd0, 0xd8, 0xe0, 0xe8,
            0xf0, 0xf8,
        ] {
            let bytes = [opcode, modrm, 0x11, 0x22, 0x33, 0x44];
            let mut decoder = Decoder::with_ip(16, &bytes, 0x100, DecoderOptions::NONE);
            let instruction = decoder.decode();
            let mut text = String::new();
            MasmFormatter::new().format(&instruction, &mut text);
            println!(
                "{opcode:02x} {modrm:02x} -> {:?} '{}' len={} flow={:?}",
                instruction.code(),
                text,
                instruction.len(),
                instruction.flow_control()
            );
        }
    }
    println!("--- sized prefixes ---");
    for bytes in [
        &[0x66, 0xb8, 0x34, 0x12, 0x00, 0x00][..],
        &[0x66, 0x05, 0x34, 0x12, 0x00, 0x00][..],
        &[0x67, 0x8b, 0x07][..],
        &[0x67, 0x8b, 0x87, 0x11, 0x22, 0x33, 0x44][..],
        &[0x66, 0x67, 0x8b, 0x87, 0x11, 0x22, 0x33, 0x44][..],
        &[0x0f, 0x05][..],
        &[0x0f, 0x34][..],
        &[0x0f, 0x0b][..],
    ] {
        let mut decoder = Decoder::with_ip(16, bytes, 0x100, DecoderOptions::NONE);
        let instruction = decoder.decode();
        let mut text = String::new();
        MasmFormatter::new().format(&instruction, &mut text);
        println!(
            "{:02x?} -> {:?} '{}' len={} flow={:?}",
            bytes,
            instruction.code(),
            text,
            instruction.len(),
            instruction.flow_control()
        );
    }
    println!("--- ip wrap ---");
    for ip in [0xfffeu64, 0xffff, 0x10000] {
        for bytes in [&[0x90][..], &[0xeb, 0x00][..], &[0x05, 0x01, 0x00][..]] {
            let mut decoder = Decoder::with_ip(16, bytes, ip, DecoderOptions::NONE);
            let instruction = decoder.decode();
            let mut text = String::new();
            MasmFormatter::new().format(&instruction, &mut text);
            println!(
                "ip={ip:x} {:02x?} -> '{}' len={} next={:x} next32={:x} target={:x}",
                bytes,
                text,
                instruction.len(),
                instruction.next_ip(),
                instruction.next_ip32(),
                instruction.near_branch_target()
            );
        }
    }
    println!("--- one byte opcodes ---");
    for line in one_byte {
        println!("{line}");
    }
}
