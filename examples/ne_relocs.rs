use zword::ne;
fn main() {
    let path = std::env::args().nth(1).expect("usage: ne_relocs <file>");
    let mut file = std::fs::File::open(&path).unwrap();
    let offset = ne::probe(&mut file).unwrap().expect("not NE");
    let module = ne::parse_ne(&mut file, offset).unwrap();
    let relocs =
        ne::read_ne_relocations_from_bytes(&std::fs::read(&path).unwrap(), &module).unwrap();
    println!("{} relocations resolved:", relocs.len());
    for (addr, target) in relocs.iter().take(40) {
        match target {
            ne::NeRelocation::Internal { address } => {
                println!("  {addr:#08x} -> internal {address:#08x}")
            }
            ne::NeRelocation::Import {
                library,
                name,
                ordinal,
            } => {
                let display = match (name, ordinal) {
                    (Some(n), _) => format!("{library}!{n}"),
                    (None, Some(o)) => format!("{library}.{o}"),
                    _ => library.clone(),
                };
                println!("  {addr:#08x} -> import {display}");
            }
        }
    }
}
