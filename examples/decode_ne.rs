use std::env;
use std::path::Path;
use zword::ne;

fn main() {
    let args: Vec<String> = env::args().collect();

    if args.len() < 2 {
        eprintln!("Usage: {} <ne-file>", args[0]);
        eprintln!("Example: {} ENCRYP.EXE", args[0]);
        std::process::exit(1);
    }

    let path = Path::new(&args[1]);

    if !path.exists() {
        eprintln!("Error: File not found: {:?}", path);
        std::process::exit(1);
    }

    println!("Decoding NE file: {:?}\n", path);

    match ne::parse_ne_file(path) {
        Ok(ne_info) => {
            println!("=== NE Header Information ===");
            println!("NE Offset in file: 0x{:X}", ne_info.ne_offset);
            println!(
                "Total file size: {} bytes (0x{:X} bytes)",
                ne_info.file_size, ne_info.file_size
            );
            println!();

            println!("=== Version Information ===");
            println!(
                "Linker version: {}.{}",
                ne_info.header.linker_major, ne_info.header.linker_minor
            );
            println!();

            println!("=== Entry Points ===");
            println!(
                "Entry table offset: 0x{:X}",
                ne_info.header.entry_table_offset
            );
            println!(
                "Entry table size: {} bytes",
                ne_info.header.entry_table_size
            );
            println!("Entry point (CS:IP linearized): 0x{:08X}", ne_info.entry);
            println!(
                "Entry point (segment {} offset 0x{:04X})",
                ne_info.entry >> 16,
                ne_info.entry & 0xffff
            );
            println!(
                "Initial SS:SP (linearized): 0x{:08X}",
                ne_info.header.initial_ss_sp
            );
            println!();

            println!("=== Segments ===");
            println!("Segment count: {}", ne_info.segments.len());
            for segment in &ne_info.segments {
                println!(
                    "  segment {:2}: {} at file 0x{:X}, 0x{:X} bytes in file, 0x{:X} in memory, flags 0x{:04X}",
                    segment.number,
                    if segment.is_code() { "code" } else { "data" },
                    segment.file_offset(if ne_info.header.alignment_shift == 0 {
                        9
                    } else {
                        ne_info.header.alignment_shift
                    }),
                    segment.file_size(),
                    segment.memory_extent(),
                    segment.flags
                );
            }
            println!();

            println!("=== Module Information ===");
            println!("Module flags: 0x{:04X}", ne_info.header.module_flags);
            println!("Stack size: 0x{:04X}", ne_info.header.initial_stack_size);
            println!(
                "Initial local heap size: 0x{:04X}",
                ne_info.header.initial_local_heap_size
            );
            println!();

            println!("=== Decoding 16-bit x86 Instructions at Entry Point ===");
            match ne::decode_ne_entry_point(path, 20) {
                Ok(instructions) => {
                    for instr in instructions {
                        println!("{}", instr);
                    }
                }
                Err(e) => {
                    eprintln!("Error decoding instructions: {}", e);
                }
            }
            println!();

            println!("Successfully parsed NE executable!");
        }
        Err(e) => {
            eprintln!("Error parsing NE file: {}", e);
            std::process::exit(1);
        }
    }
}
