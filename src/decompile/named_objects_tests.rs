//! Semantic bit 115: frame objects declared with the structure known
//! prototypes say their address points to. Each case is a System V x86-64
//! function given by its instruction bytes, printed under the dispatcher
//! before the bit and under `current()`.

use super::calls::{Callee, CalleeSource, Prototype};
use super::pipeline::{self, Context, Output};
use super::{profile, protos};

const ENTRY: u64 = 0x1000;

/// Libc functions at `0x2000`, `0x2010`, ...: what a symbol table names;
/// and whether the image is not known to use the GNU C library.
struct Symbols(&'static [&'static str], bool);

impl Symbols {
    fn address(&self, name: &str) -> u64 {
        let index = self.0.iter().position(|known| *known == name).unwrap();
        0x2000 + 16 * index as u64
    }
}

impl CalleeSource for Symbols {
    fn name(&self, address: u64) -> Option<String> {
        let index = address.checked_sub(0x2000)? / 16;
        Some((*self.0.get(index as usize)?).to_owned())
    }

    fn prototype(&self, callee: &Callee<'_>) -> Option<Prototype> {
        if *callee == super::library_types::C_LIBRARY_QUERY && self.1 {
            return Some(Prototype {
                parameters: 0,
                variadic: false,
                row: super::library_types::OTHER_C_LIBRARY_ROW,
            });
        }
        let Callee::Address(address) = *callee else {
            return None;
        };
        let family = protos::Family::for_format("elf")?;
        let found = protos::lookup(family, None, &self.name(address)?)?;
        super::callees::convert(found.prototype, "elf", "x86_64")
    }
}

/// A piece of code: its bytes, or a call of a named function.
enum Code {
    Bytes(&'static [u8]),
    Call(&'static str),
}

use Code::{Bytes, Call};

const SUB_98: Code = Bytes(&[0x48, 0x81, 0xec, 0x98, 0, 0, 0]); // sub rsp, 0x98
const ADD_98: Code = Bytes(&[0x48, 0x81, 0xc4, 0x98, 0, 0, 0, 0xc3]); // add rsp, 0x98; ret
const RSI_SP: Code = Bytes(&[0x48, 0x89, 0xe6]); // mov rsi, rsp
const RDI_SP: Code = Bytes(&[0x48, 0x89, 0xe7]); // mov rdi, rsp

fn versions(code: &[Code]) -> (String, Output) {
    versions_for(code, false)
}

fn versions_for(code: &[Code], other_library: bool) -> (String, Output) {
    static NAMES: &[&str] = &[
        "stat64",
        "lstat64",
        "gettimeofday",
        "bind",
        "poll",
        "sigemptyset",
        "sigaction",
        "tcgetattr",
        "vprintf",
        "strlen",
        "memset",
        "localtime",
        "time",
        "sigprocmask",
    ];
    let symbols = Symbols(NAMES, other_library);
    let mut bytes = Vec::new();
    for part in code {
        match part {
            Bytes(part) => bytes.extend_from_slice(part),
            Call(name) => {
                bytes.push(0xe8);
                let next = ENTRY + bytes.len() as u64 + 4;
                let relative = symbols.address(name).wrapping_sub(next);
                bytes.extend_from_slice(&(relative as i32).to_le_bytes());
            }
        }
    }
    let graph = crate::analysis::test_x64_graph(&bytes, ENTRY, ENTRY);
    let run = |dispatcher| {
        pipeline::run_owned_with(graph.clone(), &Context::for_profile(dispatcher), &symbols)
    };
    let old = run(profile::before_named_objects());
    let new = run(profile::with_named_objects(profile::before_named_objects()));
    assert_eq!(old.profile.id ^ new.profile.id, 1 << 115);
    assert_eq!(old.decompilation.status, new.decompilation.status);
    assert!(old.fallback.is_none() && new.fallback.is_none());
    (old.decompilation.text(), new)
}

fn named(code: &[Code]) -> String {
    let (old, new) = versions(code);
    let text = new.decompilation.text();
    assert_ne!(old, text);
    text
}

/// No type is given: the text is the one before the bit.
fn unnamed(code: &[Code]) -> String {
    let (old, new) = versions(code);
    assert_eq!(old, new.decompilation.text());
    old
}

#[test]
fn a_prototype_names_the_object_and_its_members() {
    // mov eax, [rsp+0x18]: st_mode
    let (old, new) = versions(&[
        SUB_98,
        RSI_SP,
        Call("stat64"),
        Bytes(&[0x8b, 0x44, 0x24, 0x18]),
        ADD_98,
    ]);
    assert!(!old.contains("struct stat64 local"), "{old}");
    let text = new.decompilation.text();
    assert!(text.contains("    struct stat64 local_98;\n"), "{text}");
    assert!(text.contains("stat64(rdi, &local_98)"), "{text}");
    assert!(text.contains("return local_98.st_mode;"), "{text}");
    assert!(!text.contains("struct s_"), "{text}");
    // No other name of the frame rests on what the callee leaves alone.
    assert!(!text.contains("touches only the object"), "{text}");
    let report = new.decompilation.library_types.as_ref().unwrap();
    let row = report
        .memory
        .iter()
        .find(|row| row.name == "local_98")
        .unwrap();
    assert_eq!(row.kind, "stack_object");
    assert_eq!(row.ty, "struct stat64");
    assert_eq!(row.source, "built_in_table");
    assert_eq!(row.via, ["stat64"]);
}

/// The library types a text defines, and the text without them.
fn parts(text: &str) -> (Vec<&str>, Vec<&str>) {
    let mut lines: Vec<&str> = text.lines().collect();
    let definitions = super::emit_text::library_definition_lines(&lines);
    let definitions = lines
        .drain(definitions)
        .map(|line| line.strip_prefix("    ").unwrap())
        .collect();
    (definitions, lines)
}

#[test]
fn a_type_is_defined_whole_and_alike_in_every_function() {
    let reads =
        |bytes: &'static [u8]| named(&[SUB_98, RSI_SP, Call("stat64"), Bytes(bytes), ADD_98]);
    let mode = reads(&[0x8b, 0x44, 0x24, 0x18]); // mov eax, [rsp+0x18]
    let size = reads(&[0x48, 0x8b, 0x44, 0x24, 0x30]); // mov rax, [rsp+0x30]
    let (definition, body) = parts(&mode);
    assert!(body[0].starts_with("// assumes:"), "{mode}");
    assert!(body[1].ends_with(") {"), "{mode}");
    assert_eq!(body[2], "    struct stat64 local_98;");
    assert_eq!(definition.first(), Some(&"struct stat64 {"));
    assert_eq!(definition.last(), Some(&"};"));
    assert!(definition.contains(&"    int64_t st_size;"), "{mode}");
    assert!(definition.contains(&"    uint8_t pad_78[0x18];"), "{mode}");
    assert!(body.iter().all(|line| !line.contains("pad_")), "{mode}");
    assert_eq!(definition, parts(&size).0);
    // Two objects of one type, and a type another one needs.
    let text = named(&[
        Bytes(&[0x53, 0x48, 0x89, 0xfb]),          // push rbx; mov rbx, rdi
        Bytes(&[0x48, 0x81, 0xec, 0x30, 1, 0, 0]), // sub rsp, 0x130
        RSI_SP,
        Call("stat64"),
        Bytes(&[0x48, 0x8d, 0xb4, 0x24, 0x90, 0, 0, 0]), // lea rsi, [rsp+0x90]
        Bytes(&[0x48, 0x89, 0xdf]),                      // mov rdi, rbx
        Call("lstat64"),
        Bytes(&[0x48, 0x81, 0xc4, 0x30, 1, 0, 0, 0x5b, 0xc3]),
    ]);
    assert!(text.contains("struct stat64 local_138;"), "{text}");
    assert!(text.contains("struct stat64 local_a8;"), "{text}");
    assert_eq!(text.matches("struct stat64 {").count(), 1, "{text}");
    let text = named(&[
        Bytes(&[0x48, 0x81, 0xec, 0xa8, 0, 0, 0]), // sub rsp, 0xa8
        RSI_SP,
        Bytes(&[0x31, 0xd2]), // xor edx, edx
        Call("sigaction"),
        Bytes(&[0x48, 0x81, 0xc4, 0xa8, 0, 0, 0, 0xc3]),
    ]);
    let (definitions, _) = parts(&text);
    assert_eq!(
        definitions[..5],
        [
            "typedef struct __sigset_t {",
            "    uint8_t pad_0[0x80];",
            "} sigset_t;",
            "struct sigaction {",
            "    void *sa_handler;",
        ]
    );
}

#[test]
fn a_type_the_header_names_is_defined_where_the_header_sees_it() {
    // push rbx; mov rbx, rdi; sub rsp, 0x90; f(&local); g(.., &local, rbx)
    let before = Bytes(&[0x53, 0x48, 0x89, 0xfb, 0x48, 0x81, 0xec, 0x90, 0, 0, 0]);
    let after = Bytes(&[0x48, 0x81, 0xc4, 0x90, 0, 0, 0, 0x5b, 0xc3]);
    let text = named(&[
        before,
        RDI_SP,
        Call("sigemptyset"),
        Bytes(&[0x31, 0xff, 0x48, 0x89, 0xda]), // xor edi, edi; mov rdx, rbx
        RSI_SP,
        Call("sigprocmask"),
        after,
    ]);
    // `sigset_t *rdi` needs the typedef.
    assert!(
        text.starts_with("typedef struct __sigset_t {\n    uint8_t pad_0[0x80];\n} sigset_t;\n"),
        "{text}"
    );
    assert!(
        text.contains("(sigset_t *rdi) {\n    sigset_t local_98;\n"),
        "{text}"
    );
    assert_eq!(text.matches("} sigset_t;").count(), 1, "{text}");
    // A parameter's `struct stat64 *` is the structure the body defines.
    let before = Bytes(&[0x53, 0x48, 0x89, 0xf3, 0x48, 0x81, 0xec, 0x90, 0, 0, 0]);
    let after = Bytes(&[0x48, 0x81, 0xc4, 0x90, 0, 0, 0, 0x5b, 0xc3]);
    let text = named(&[
        before, // rbx = rsi
        RSI_SP,
        Call("stat64"),
        Bytes(&[0x48, 0x89, 0xde, 0x8b, 0x7c, 0x24, 0x18]), // mov rsi, rbx; mov edi, [rsp+0x18]
        Call("lstat64"),
        after,
    ]);
    assert!(
        text.contains("struct stat64 *rsi) {\n    struct stat64 {\n        uint64_t st_dev;\n"),
        "{text}"
    );
    assert!(
        text.contains("    };\n    struct stat64 local_98;\n"),
        "{text}"
    );
}

#[test]
fn bytes_no_member_holds_are_read_at_their_offset() {
    // movzx eax, byte ptr [rsp+0x19]: the second byte of st_mode
    let text = named(&[
        SUB_98,
        RSI_SP,
        Call("stat64"),
        Bytes(&[0x0f, 0xb6, 0x44, 0x24, 0x19]),
        ADD_98,
    ]);
    assert!(
        text.contains("*(uint8_t*)((uint8_t*)&local_98 + 0x19)"),
        "{text}"
    );
    // mov rax, [rsp+0x18]: st_mode and st_uid at once
    let text = named(&[
        SUB_98,
        RSI_SP,
        Call("stat64"),
        Bytes(&[0x48, 0x8b, 0x44, 0x24, 0x18]),
        ADD_98,
    ]);
    assert!(
        text.contains("*(uint64_t*)((uint8_t*)&local_98 + 0x18)"),
        "{text}"
    );
}

#[test]
fn signed_members_keep_the_value_the_code_reads() {
    // cmp qword ptr [rsp+0x30], rdi (st_size, unsigned); setb al
    let text = named(&[
        SUB_98,
        RSI_SP,
        Call("stat64"),
        Bytes(&[0x48, 0x83, 0x7c, 0x24, 0x30, 0x05]), // cmp qword [rsp+0x30], 5
        Bytes(&[0x0f, 0x92, 0xc0, 0x0f, 0xb6, 0xc0]), // setb al; movzx eax, al
        ADD_98,
    ]);
    assert!(text.contains("(uint64_t)local_98.st_size < 5"), "{text}");
    // setl al: the signed comparison needs no cast of the signed member.
    let text = named(&[
        SUB_98,
        RSI_SP,
        Call("stat64"),
        Bytes(&[0x48, 0x83, 0x7c, 0x24, 0x30, 0x05]),
        Bytes(&[0x0f, 0x9c, 0xc0, 0x0f, 0xb6, 0xc0]),
        ADD_98,
    ]);
    assert!(text.contains("local_98.st_size < 5"), "{text}");
    assert!(!text.contains("_t)local_98.st_size"), "{text}");
}

#[test]
fn members_of_a_member_are_addressed_by_name() {
    // sigemptyset(&sa.sa_mask); sa.sa_flags = 0; sa.sa_handler = rdi...;
    // sigaction(edi, &sa, 0)
    let text = named(&[
        Bytes(&[0x53, 0x89, 0xfb]),                // push rbx; mov ebx, edi
        Bytes(&[0x48, 0x81, 0xec, 0xa0, 0, 0, 0]), // sub rsp, 0xa0
        Bytes(&[0x48, 0x89, 0x34, 0x24]),          // mov [rsp], rsi
        Bytes(&[0x48, 0x8d, 0x7c, 0x24, 0x08]),    // lea rdi, [rsp+8]
        Call("sigemptyset"),
        Bytes(&[0xc7, 0x84, 0x24, 0x88, 0, 0, 0, 4, 0, 0, 0]), // mov dword [rsp+0x88], 4
        Bytes(&[0x31, 0xd2]),                                  // xor edx, edx
        Bytes(&[0x48, 0x89, 0xe6, 0x89, 0xdf]),                // mov rsi, rsp; mov edi, ebx
        Call("sigaction"),
        Bytes(&[0x48, 0x81, 0xc4, 0xa0, 0, 0, 0, 0x5b, 0xc3]),
    ]);
    assert!(text.contains("struct sigaction local_a8;"), "{text}");
    assert!(text.contains("sigemptyset(&local_a8.sa_mask)"), "{text}");
    assert!(text.contains("local_a8.sa_flags = 4;"), "{text}");
    assert!(text.contains("local_a8.sa_handler = (void*)rsi;"), "{text}");
    assert!(text.contains("&local_a8, 0)"), "{text}");
    // tcgetattr(edi, &t); return t.c_cc[2]
    let text = named(&[
        SUB_98,
        RSI_SP,
        Call("tcgetattr"),
        Bytes(&[0x0f, 0xb6, 0x44, 0x24, 0x13]), // movzx eax, byte ptr [rsp+0x13]
        ADD_98,
    ]);
    assert!(text.contains("struct termios local_98;"), "{text}");
    assert!(text.contains("local_98.c_cc[2]"), "{text}");
}

#[test]
fn a_va_list_is_its_own_address() {
    let text = named(&[
        SUB_98,
        Bytes(&[0xc7, 0x04, 0x24, 8, 0, 0, 0]), // mov dword ptr [rsp], 8
        RSI_SP,
        Call("vprintf"),
        ADD_98,
    ]);
    assert!(
        text.contains(") {\n    typedef __builtin_va_list va_list;\n    va_list local_98;\n"),
        "{text}"
    );
    assert!(text.contains("local_98->gp_offset = 8;"), "{text}");
    assert!(text.contains("vprintf(rdi, local_98)"), "{text}");
}

#[test]
fn every_prototype_must_agree() {
    // lstat64 takes the same structure.
    let text = named(&[
        Bytes(&[0x53, 0x48, 0x89, 0xfb]), // push rbx; mov rbx, rdi
        Bytes(&[0x48, 0x81, 0xec, 0x90, 0, 0, 0]),
        RSI_SP,
        Call("stat64"),
        RSI_SP,
        Bytes(&[0x48, 0x89, 0xdf]), // mov rdi, rbx
        Call("lstat64"),
        Bytes(&[0x8b, 0x44, 0x24, 0x18]),
        Bytes(&[0x48, 0x81, 0xc4, 0x90, 0, 0, 0, 0x5b, 0xc3]),
    ]);
    assert!(text.contains("struct stat64 local_98;"), "{text}");
    // gettimeofday does not.
    unnamed(&[
        SUB_98,
        RSI_SP,
        Call("stat64"),
        RDI_SP,
        Bytes(&[0x31, 0xf6]), // xor esi, esi
        Call("gettimeofday"),
        Bytes(&[0x8b, 0x44, 0x24, 0x18]),
        ADD_98,
    ]);
    // localtime(&tv.tv_sec) is given the address of the first member.
    let text = named(&[
        SUB_98,
        RDI_SP,
        Bytes(&[0x31, 0xf6]),
        Call("gettimeofday"),
        RDI_SP,
        Call("localtime"),
        ADD_98,
    ]);
    assert!(text.contains("struct timeval local_98;"), "{text}");
    // time(&t) writes 64 bits where a termios starts with 32.
    unnamed(&[
        SUB_98,
        RSI_SP,
        Call("tcgetattr"),
        RDI_SP,
        Call("time"),
        Bytes(&[0x8b, 0x44, 0x24, 0x08]), // mov eax, [rsp+8]
        ADD_98,
    ]);
    // strlen reads text there: `char *` says nothing about the object.
    let text = named(&[
        SUB_98,
        RSI_SP,
        Call("stat64"),
        RDI_SP,
        Call("strlen"),
        ADD_98,
    ]);
    assert!(text.contains("strlen(&local_98)"), "{text}");
}

#[test]
fn a_type_callers_cast_to_or_an_array_names_nothing() {
    // bind(edi, (struct sockaddr *)&addr, 16)
    let text = unnamed(&[
        SUB_98,
        Bytes(&[0x66, 0xc7, 0x04, 0x24, 2, 0]), // mov word ptr [rsp], 2
        RSI_SP,
        Bytes(&[0xba, 0x10, 0, 0, 0]), // mov edx, 16
        Call("bind"),
        ADD_98,
    ]);
    assert!(!text.contains("struct sockaddr local"), "{text}");
    // poll(fds, 2, -1)
    unnamed(&[
        SUB_98,
        Bytes(&[0xc7, 0x04, 0x24, 1, 0, 0, 0]), // mov dword ptr [rsp], 1
        RDI_SP,
        Bytes(&[0xbe, 2, 0, 0, 0, 0xba, 0xff, 0xff, 0xff, 0xff]),
        Call("poll"),
        ADD_98,
    ]);
}

#[test]
fn an_object_must_fit_and_every_access_must_agree() {
    // sub rsp, 0x88: the structure would reach over the return address.
    unnamed(&[
        Bytes(&[0x48, 0x81, 0xec, 0x88, 0, 0, 0]),
        RSI_SP,
        Call("stat64"),
        Bytes(&[0x8b, 0x44, 0x24, 0x18]),
        Bytes(&[0x48, 0x81, 0xc4, 0x88, 0, 0, 0, 0xc3]),
    ]);
    for access in [
        &[0x8b, 0x44, 0x24, 0x1a][..], // mov eax, [rsp+0x1a]: across two members
        &[0xc6, 0x44, 0x24, 0x19, 1],  // mov byte ptr [rsp+0x19], 1: part of one
        // lea rdi, [rsp+0x1a]; call strlen: an object of its own there
        &[0x48, 0x8d, 0x7c, 0x24, 0x1a],
        // movups xmm0, [rsp+0x88]: past the end
        &[0x0f, 0x10, 0x84, 0x24, 0x88, 0, 0, 0],
    ] {
        let access: &'static [u8] = Box::leak(access.to_vec().into_boxed_slice());
        unnamed(&[
            SUB_98,
            RSI_SP,
            Call("stat64"),
            Bytes(access),
            Call("strlen"),
            ADD_98,
        ]);
    }
}

#[test]
fn a_cleared_object_is_the_structure_not_an_array() {
    // memset(&st, 0, 0x90); stat64(rbx, &st)
    let (old, new) = versions(&[
        Bytes(&[0x53, 0x48, 0x89, 0xfb]),
        Bytes(&[0x48, 0x81, 0xec, 0x90, 0, 0, 0]),
        RDI_SP,
        Bytes(&[0x31, 0xf6, 0xba, 0x90, 0, 0, 0]), // xor esi, esi; mov edx, 0x90
        Call("memset"),
        RSI_SP,
        Bytes(&[0x48, 0x89, 0xdf]),
        Call("stat64"),
        Bytes(&[0x8b, 0x44, 0x24, 0x18]),
        Bytes(&[0x48, 0x81, 0xc4, 0x90, 0, 0, 0, 0x5b, 0xc3]),
    ]);
    assert!(old.contains("uint8_t local_98[0x90]"), "{old}");
    let text = new.decompilation.text();
    assert!(!text.contains("[0x90]"), "{text}");
    assert!(text.contains("memset(&local_98, 0, 0x90)"), "{text}");
    assert!(text.contains("local_98.st_mode"), "{text}");
}

#[test]
fn parts_of_a_member_and_clears_of_several_print_as_members() {
    // mov eax, [rsp+0x30]: the low half of st_size
    let text = named(&[
        SUB_98,
        RSI_SP,
        Call("stat64"),
        Bytes(&[0x8b, 0x44, 0x24, 0x30]),
        ADD_98,
    ]);
    assert!(text.contains("(uint32_t)local_98.st_size"), "{text}");
    // mov qword ptr [rsp], 0 (c_iflag and c_oflag); tcgetattr(edi, &t)
    let text = named(&[
        SUB_98,
        Bytes(&[0x48, 0xc7, 0x04, 0x24, 0, 0, 0, 0]),
        RSI_SP,
        Call("tcgetattr"),
        ADD_98,
    ]);
    assert!(
        text.contains("local_98.c_iflag = local_98.c_oflag = 0;"),
        "{text}"
    );
    // mov qword ptr [rsp+0x18], 1 is one number across two members.
    let text = named(&[
        SUB_98,
        Bytes(&[0x48, 0xc7, 0x44, 0x24, 0x18, 1, 0, 0, 0]),
        RSI_SP,
        Call("stat64"),
        ADD_98,
    ]);
    assert!(
        text.contains("*(uint64_t*)((uint8_t*)&local_98 + 0x18) = 1;"),
        "{text}"
    );
}

#[test]
fn another_c_library_names_nothing() {
    let code = [
        SUB_98,
        RSI_SP,
        Call("stat64"),
        Bytes(&[0x8b, 0x44, 0x24, 0x18]),
        ADD_98,
    ];
    let (old, new) = versions_for(&code, true);
    assert_eq!(old, new.decompilation.text());
    assert_ne!(old, named(&code));
}

/// A PE i386 function that calls `imports` of KERNEL32.dll, before the bit
/// and with it.
fn pe32(code: &[u8], imports: &[&str]) -> (String, String) {
    let graph = crate::x86_32_abi::tests::importing_graph(code, imports);
    let run = |dispatcher| {
        let context = Context::for_profile(dispatcher);
        pipeline::run_owned_with(graph.clone(), &context, &super::calls::NoCallees)
            .decompilation
            .text()
    };
    (
        run(profile::before_named_objects()),
        run(profile::current()),
    )
}

#[test]
fn win32_structures_have_the_layout_of_the_image() {
    // sub esp, 0x10; lea eax, [esp]; push eax; call [GetSystemTime];
    // movzx eax, word ptr [esp+6]; add esp, 0x10; ret
    let (old, text) = pe32(
        &[
            0x83, 0xec, 0x10, 0x8d, 0x04, 0x24, 0x50, 0xff, 0x15, 0x60, 0x20, 0x40, 0x00, 0x0f,
            0xb7, 0x44, 0x24, 0x06, 0x83, 0xc4, 0x10, 0xc3,
        ],
        &["GetSystemTime"],
    );
    assert!(!old.contains("SYSTEMTIME"), "{old}");
    assert!(
        text.contains(") {\n    typedef struct _SYSTEMTIME {\n        uint16_t wYear;\n"),
        "{text}"
    );
    assert!(
        text.contains("\n    } SYSTEMTIME;\n    SYSTEMTIME local_10;\n"),
        "{text}"
    );
    assert!(text.contains("GetSystemTime(&local_10)"), "{text}");
    assert!(text.contains("local_10.wDay"), "{text}");
    // sub esp, 0x40; mov dword ptr [esp], SIZE; lea eax, [esp]; push eax;
    // call [GlobalMemoryStatusEx]; mov eax, [esp+4]; add esp, 0x40; ret:
    // a type that states its size is taken at its word.
    let code = |size: u8| {
        [
            0x83, 0xec, 0x40, 0xc7, 0x04, 0x24, size, 0, 0, 0, 0x8d, 0x04, 0x24, 0x50, 0xff, 0x15,
            0x60, 0x20, 0x40, 0x00, 0x8b, 0x44, 0x24, 0x04, 0x83, 0xc4, 0x40, 0xc3,
        ]
    };
    let (_, text) = pe32(&code(0x40), &["GlobalMemoryStatusEx"]);
    assert!(text.contains("    MEMORYSTATUSEX local_40;\n"), "{text}");
    assert!(text.contains("local_40.dwLength = 0x40;"), "{text}");
    assert!(text.contains("return local_40.dwMemoryLoad;"), "{text}");
    let (old, text) = pe32(&code(0x38), &["GlobalMemoryStatusEx"]);
    assert_eq!(old, text);
}
