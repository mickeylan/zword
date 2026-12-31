// Temporary probe: TFDED.COM table region and stores near it. Not part of the product.
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Formatter, InstructionInfoFactory, MasmFormatter,
    OpAccess, OpKind,
};

fn main() {
    let path = "F:/test/SGYJ/TFDED.COM";
    let bytes = std::fs::read(path).unwrap();
    println!("size={:#x}", bytes.len());
    let load = 0x100u64;
    let file = |address: u64| -> Option<usize> {
        let offset = address.checked_sub(load)? as usize;
        (offset + 1 < bytes.len()).then_some(offset)
    };
    let word = |address: u64| -> Option<u16> {
        let offset = file(address)?;
        Some(u16::from_le_bytes([bytes[offset], bytes[offset + 1]]))
    };
    let executable = |value: u16| (load..load + bytes.len() as u64).contains(&u64::from(value));
    for base in [0x688u64, 0x6a8, 0x6c8] {
        print!("table {base:#06x}:");
        for index in 0..40u64 {
            let address = base + index * 2;
            match word(address) {
                Some(value) => print!(" {value:04x}{}", if executable(value) { "" } else { "*" }),
                None => {
                    print!(" ----");
                    break;
                }
            }
        }
        println!();
    }
    println!("words 0x6d8..0x700:");
    for address in (0x6d8u64..0x700).step_by(2) {
        println!("  {address:#06x} = {:04x}", word(address).unwrap_or(0xffff));
    }

    // Linear decode: every instruction, with write accesses that touch memory.
    let mut decoder = Decoder::with_ip(16, &bytes, load, DecoderOptions::NONE);
    let mut info = InstructionInfoFactory::new();
    let mut formatter = MasmFormatter::new();
    let mut text = String::new();
    let mut in_range = Vec::new();
    let mut stores = Vec::new();
    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            continue;
        }
        text.clear();
        formatter.format(&instruction, &mut text);
        let details = info.info(&instruction);
        for index in 0..instruction.op_count() {
            if instruction.op_kind(index) != OpKind::Memory {
                continue;
            }
            if !matches!(
                details.op_access(index),
                OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
            ) {
                continue;
            }
            let displacement = instruction.memory_displacement64();
            let base = instruction.memory_base();
            let index_register = instruction.memory_index();
            let segment = instruction.memory_segment();
            let line = format!(
                "{:#06x}:{} {text} seg={segment:?} base={base:?} index={index_register:?} disp={displacement:#x}",
                instruction.ip(),
                instruction.len(),
            );
            if (0x680..=0x700).contains(&(displacement as u64))
                && (base == iced_x86::Register::None || displacement != 0)
            {
                in_range.push(line.clone());
            }
            if matches!(
                instruction.flow_control(),
                FlowControl::Next
            ) && matches!(
                instruction.mnemonic(),
                iced_x86::Mnemonic::Stosb
                    | iced_x86::Mnemonic::Stosw
                    | iced_x86::Mnemonic::Movsb
                    | iced_x86::Mnemonic::Movsw
                    | iced_x86::Mnemonic::Xchg
                    | iced_x86::Mnemonic::Mov
            ) {
                stores.push(line);
            }
        }
    }
    println!("--- constant/memory stores with displacement 0x680..0x700 ---");
    for line in &in_range {
        println!("{line}");
    }
    println!("--- string/memory stores (all) ---");
    for line in &stores {
        println!("{line}");
    }
}
