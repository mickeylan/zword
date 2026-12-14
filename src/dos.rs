//! MS-DOS executables: the `MZ` format's 28-byte header, load-module
//! geometry, relocation table and real-mode entry, and the headerless `COM`
//! format, which is one code block at `0x100` behind a `PSP`.
//!
//! A DOS executable has no virtual addresses. It declares a header size in
//! paragraphs, an image size in 512-byte pages, a table of segment
//! relocations and an entry as a `CS:IP` pair relative to the load module.
//! Everything an analysis needs beyond those declarations is a *choice* of
//! load segment, so this module keeps the declared fields apart from the
//! mapping and reports the mapping as what it is: a load segment this reader
//! picked, not an address the file contains.
//!
//! The field layout follows the DOS `IMAGE_DOS_HEADER`; the geometry rules
//! follow the format notes the Ghidra `MzLoader` cites (OSDev `MZ`, the
//! `phobos` EXE format notes). Nothing here decodes instructions: 16-bit
//! x86 decoding is a separate step.
//!
//! The loader rules are ported from Ghidra 12.3 (Apache-2.0):
//! `ghidra.app.util.opinion.MzLoader` — `getRelocationFixups`,
//! `addressToFileOffset`, `processRelocations`, `processEntryPoint` — and the
//! real-mode segment semantics of
//! `Ghidra/Processors/x86/data/languages/x86-16-real.pspec`
//! (`res = (zext(base) << 4) + zext(inner)`, `constresolve` on `DS`). Where
//! this reader differs from that loader, the difference is stated where it
//! happens.

use std::collections::BTreeSet;
use std::fmt;
use std::io::{Read, Seek, SeekFrom};

use serde::Serialize;

/// `e_magic`: the `MZ` signature.
pub const MAGIC: [u8; 2] = [b'M', b'Z'];
/// The format name an [`Image`](crate::image::Image) of a DOS executable
/// carries.
pub const FORMAT: &str = "dos-mz";
/// The architecture name of real-mode 16-bit x86.
pub const ARCHITECTURE: &str = "x86_16";

/// Whether `format` is one of the DOS executable formats this module loads:
/// an `MZ` executable or a `COM` image.
pub fn is_format(format: &str) -> bool {
    format == FORMAT || format == com::FORMAT
}

/// The 14 words of the original DOS header.
const HEADER_BYTES: usize = 0x1c;
/// The full header, whose last dword is `e_lfanew`. A prefix of this size
/// carries every field [`report`] reads.
pub const FULL_HEADER_BYTES: usize = 0x40;
const PAGE_BYTES: u64 = 512;
const PARAGRAPH_BYTES: u64 = 16;

/// The segment the load module is mapped at.
///
/// A DOS loader is free to place the load module anywhere in the 1 MiB
/// conventional memory. This reader uses `0x1000`, so the load module starts
/// at linear `0x10000` and a segment `s` of the module lands at
/// `(0x1000 + s) << 4`. The choice is a property of this reader, not of the
/// file: every address derived from it is reported as synthetic.
pub const LOAD_SEGMENT: u16 = 0x1000;

/// `FAR_RETURN_OPCODE`: the far return `adjustSegmentStarts` scans for.
const FAR_RETURN_OPCODE: u8 = 0xCB;
/// `MOVW_DS_OPCODE`: `mov dx, imm16`, the instruction `processRegisters`
/// reads the initial `ds` from.
const MOVW_DS_OPCODE: u8 = 0xBA;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    Malformed(&'static str),
    Unsupported(&'static str),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(reason) => write!(f, "malformed DOS MZ executable: {reason}"),
            Self::Unsupported(reason) => write!(f, "unsupported DOS MZ executable: {reason}"),
        }
    }
}

impl std::error::Error for ParseError {}

/// The declared fields of a DOS `MZ` header. Every field is read from the
/// file; none is inferred.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct MzHeader {
    pub e_magic: u16,
    /// Bytes used on the last page of the image.
    pub e_cblp: u16,
    /// Pages (512 bytes) in the image.
    pub e_cp: u16,
    /// Relocation table entries.
    pub e_crlc: u16,
    /// Header size in paragraphs (16 bytes).
    pub e_cparhdr: u16,
    /// Extra paragraphs the program needs.
    pub e_minalloc: u16,
    /// Extra paragraphs the program wants.
    pub e_maxalloc: u16,
    /// Initial `SS`, relative to the load module.
    pub e_ss: u16,
    /// Initial `SP`.
    pub e_sp: u16,
    /// Header checksum (not verified: most linkers leave it zero).
    pub e_csum: u16,
    /// Initial `IP`.
    pub e_ip: u16,
    /// Initial `CS`, relative to the load module.
    pub e_cs: u16,
    /// File offset of the relocation table.
    pub e_lfarlc: u16,
    /// Overlay number: zero for the resident image.
    pub e_ovno: u16,
    /// `e_lfanew`, absent when the file is shorter than the full header.
    pub e_lfanew: Option<u32>,
}

/// One relocation: a 16-bit word inside the load module whose value is a
/// segment relative to the load module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Relocation {
    pub offset: u16,
    pub segment: u16,
}

/// One relocation resolved against the file: what a loader writes, and where.
///
/// This is Ghidra's `MzLoader.RelocationFixup`, field for field: the
/// relocation as declared, the file offset and mapped address of the word it
/// names, the segment that word holds once the load segment is added, and
/// whether the word could be read at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RelocationFixup {
    pub relocation: Relocation,
    /// The file offset of the relocated word. The segment of a relocation is
    /// a signed 16-bit value here, as Ghidra's `addressToFileOffset` reads
    /// it, so this is zero for a relocation that points below the file.
    pub file_offset: u64,
    /// The address of the relocated word in this reader's mapping.
    pub address: u64,
    /// The segment the word holds after the load segment is added, wrapped to
    /// 16 bits. Zero when the word could not be read.
    pub fixed_segment: u16,
    /// Whether the relocated word was readable. Ghidra keeps an unreadable
    /// relocation in the table with `valid = false` and logs it rather than
    /// dropping it, so an analysis can tell a bad table from an empty one.
    pub valid: bool,
}

/// Where the header puts the end of the image, as Ghidra's loader computes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Geometry {
    /// `e_cparhdr * 16`: the file offset the load module starts at.
    pub header_bytes: u64,
    /// The image end the header declares, from the file start:
    /// `(e_cp - 1) * 512 + e_cblp`, the `endOffset` of `processMemoryBlocks`.
    /// A zero `e_cp` makes this negative, exactly as it does there.
    pub declared_end_offset: i64,
    /// `declared_end_offset`, clamped to the file length when it runs past it:
    /// Ghidra logs "File is 0x%x bytes but header reports 0x%x" and loads what
    /// is there. It stays negative for a zero `e_cp`, and the loader then
    /// finds no file data for any segment.
    pub end_offset: i64,
    /// `end_offset - header_bytes`, or zero when the image is shorter than
    /// its header.
    pub load_module_bytes: u64,
    /// Whether the declared end offset ran past the file.
    pub clamped: bool,
}

/// The entry point, resolved against [`LOAD_SEGMENT`].
///
/// Ghidra's `processEntryPoint` labels `((INITIAL_SEGMENT_VAL + e_cs) &
/// 0xffff) : e_ip` and marks it an entry point. It does not check that a
/// block maps that address, so neither does this.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Entry {
    /// `CS` after the load segment is added, wrapped to 16 bits.
    pub segment: u16,
    pub offset: u16,
    /// `segment << 4 + offset`: the address in this reader's mapping.
    pub linear: u64,
}

/// One memory block of a DOS load module, as `processMemoryBlocks` creates it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Block {
    /// `CODE_i`, `CODE_iu` or `DATA`, the names the loader gives them.
    pub name: String,
    /// The linear address the block starts at.
    pub address: u64,
    /// The file offset of the block's bytes. Zero for an uninitialized block.
    pub file_offset: u64,
    /// The bytes the block reads from the file. Zero for an uninitialized block.
    pub file_size: u64,
    /// The bytes the block covers, including uninitialized bytes.
    pub memory_size: u64,
    /// Whether the block has file bytes, as `createInitializedBlock` makes it.
    pub initialized: bool,
    /// Whether the block is executable: the loader marks `CODE_i` blocks
    /// read/write/execute and every uninitialized block read/write.
    pub executable: bool,
}

/// The blocks of a DOS load module, and what the loader logged while
/// building them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct BlockLayout {
    /// The known segments, ascending: the fixed-up segment of every valid
    /// relocation, the load segment, and the entry's segment when `e_cs` is
    /// not zero. `processRegisters` sets `cs` from the segment each block
    /// starts in.
    pub known_segments: Vec<u16>,
    pub blocks: Vec<Block>,
    pub messages: Vec<String>,
}

/// The register context `processRegisters` establishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct InitialRegisters {
    /// `ss = (e_ss + LOAD_SEGMENT) & 0xffff`, set at the entry.
    pub ss: u16,
    /// `sp = e_sp`, set at the entry.
    pub sp: u16,
    /// `ds`, set over every block when the byte at the entry is `0xBA`
    /// (`mov dx, imm16`, which the loader's own comment writes
    /// `movw %dx,$0x1234`): the word that follows it. This is the constant a
    /// `constresolve` on `DS` resolves against.
    pub ds: Option<u16>,
}

/// The linear address of a real-mode `segment:offset` pair.
///
/// Real mode forms an address as `segment * 16 + offset`, which reaches
/// `0x10ffef`: 1 MiB plus the 64 KiB high-memory area minus 16 bytes.
pub fn linear(segment: u16, offset: u16) -> u64 {
    (u64::from(segment) << 4) + u64::from(offset)
}

/// What an `MZ` executable declares, as `inspect` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct MzReport {
    pub header: MzHeader,
    pub geometry: Geometry,
    /// The entry the header declares. Ghidra labels it whether or not a block
    /// maps it, so this is always present.
    pub entry: Entry,
    pub stack_segment: u16,
    pub stack_offset: u16,
    /// The segment this reader maps the load module at: this reader's choice,
    /// not an address the file contains.
    pub load_segment: u16,
}

/// Read the declared layout of an `MZ` executable. `prefix` is the first
/// bytes of the file and `length` is the size of the whole file.
pub fn report(prefix: &[u8], length: u64) -> Result<MzReport, ParseError> {
    let header = MzHeader::parse(prefix, length)?;
    let (stack_segment, stack_offset) = header.stack();
    Ok(MzReport {
        header,
        geometry: header.geometry(length),
        entry: header.entry(),
        stack_segment,
        stack_offset,
        load_segment: LOAD_SEGMENT,
    })
}

/// Whether an `MZ` file is a DOS executable rather than a later format that
/// keeps the `MZ` stub: PE, or the NE, LE and LX executables a stub can lead
/// to. `length` is the size of the whole file.
///
/// `source` may be positioned anywhere and is left at the start. The two
/// bytes at `e_lfanew` decide, and they are read from `source`: an
/// `e_lfanew` past the bytes a caller already holds must not read as "no
/// signature", which would call every PE image a DOS executable.
///
/// A signature that is absent, out of range or unrecognized leaves the file
/// a DOS executable: a DOS program has no reason to point `e_lfanew` at a
/// valid later header.
pub fn is_dos_mz(source: &mut (impl Read + Seek), length: u64) -> std::io::Result<bool> {
    let verdict = read_mz_verdict(source, length);
    // Leave the source where a caller that has read only the magic expects it.
    source.seek(SeekFrom::Start(0))?;
    verdict
}

fn read_mz_verdict(source: &mut (impl Read + Seek), length: u64) -> std::io::Result<bool> {
    source.seek(SeekFrom::Start(0))?;
    let mut prefix = [0_u8; FULL_HEADER_BYTES];
    let read = read_up_to(source, &mut prefix)?;
    if read < 2 || prefix[..2] != MAGIC {
        return Ok(false);
    }
    let Some(lfanew) = e_lfanew(&prefix[..read]) else {
        return Ok(true);
    };
    // A later header cannot start inside the DOS header, and one that starts
    // past the end of the file does not exist.
    if lfanew < FULL_HEADER_BYTES as u32 || u64::from(lfanew) + 2 > length {
        return Ok(true);
    }
    source.seek(SeekFrom::Start(u64::from(lfanew)))?;
    let mut signature = [0_u8; 2];
    source.read_exact(&mut signature)?;
    Ok(!matches!(&signature, b"PE" | b"NE" | b"LE" | b"LX"))
}

/// Fill `buffer` with as many bytes as the source holds, without failing on
/// a short file.
fn read_up_to(source: &mut impl Read, buffer: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match source.read(&mut buffer[filled..])? {
            0 => break,
            read => filled += read,
        }
    }
    Ok(filled)
}

/// Read the 16-bit word a relocation points at, or `None` when the file does
/// not hold it. Ghidra treats an out-of-range offset and a failed read alike:
/// `getRelocationFixups` catches both and records the relocation with
/// `valid = false`.
fn read_word_at(source: &mut (impl Read + Seek), at: u64, length: u64) -> Option<u16> {
    if at.checked_add(2)? > length {
        return None;
    }
    source.seek(SeekFrom::Start(at)).ok()?;
    let mut word = [0_u8; 2];
    source.read_exact(&mut word).ok()?;
    Some(u16::from_le_bytes(word))
}

/// Read one byte of the file, or `None` when the file does not hold it.
fn read_byte_at(source: &mut (impl Read + Seek), at: u64) -> std::io::Result<Option<u8>> {
    source.seek(SeekFrom::Start(at))?;
    let mut byte = [0_u8; 1];
    match source.read_exact(&mut byte) {
        Ok(()) => Ok(Some(byte[0])),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Ok(None),
        Err(error) => Err(error),
    }
}

fn e_lfanew(bytes: &[u8]) -> Option<u32> {
    let at = bytes.get(0x3c..0x40)?;
    Some(u32::from_le_bytes(at.try_into().ok()?))
}

fn word(bytes: &[u8], at: usize) -> Option<u16> {
    let at = bytes.get(at..at + 2)?;
    Some(u16::from_le_bytes(at.try_into().ok()?))
}

impl MzHeader {
    /// Read the declared header fields. `length` is the size of the whole
    /// file; `bytes` is its prefix, at least [`HEADER_BYTES`] long.
    pub fn parse(bytes: &[u8], length: u64) -> Result<Self, ParseError> {
        if bytes.len() < HEADER_BYTES || length < HEADER_BYTES as u64 {
            return Err(ParseError::Malformed("truncated 28-byte DOS header"));
        }
        let field = |at| word(bytes, at).ok_or(ParseError::Malformed("truncated DOS header"));
        let header = Self {
            e_magic: field(0x00)?,
            e_cblp: field(0x02)?,
            e_cp: field(0x04)?,
            e_crlc: field(0x06)?,
            e_cparhdr: field(0x08)?,
            e_minalloc: field(0x0a)?,
            e_maxalloc: field(0x0c)?,
            e_ss: field(0x0e)?,
            e_sp: field(0x10)?,
            e_csum: field(0x12)?,
            e_ip: field(0x14)?,
            e_cs: field(0x16)?,
            e_lfarlc: field(0x18)?,
            e_ovno: field(0x1a)?,
            e_lfanew: e_lfanew(bytes),
        };
        if header.e_magic != u16::from_le_bytes(MAGIC) {
            return Err(ParseError::Malformed("missing MZ signature"));
        }
        Ok(header)
    }

    /// The image end the header declares, clamped the way
    /// `processMemoryBlocks` clamps `endOffset`.
    ///
    /// `endOffset = pagesToBytes(e_cp - 1) + e_cblp` in Java `int`
    /// arithmetic, with both fields unsigned: a zero `e_cp` gives a negative
    /// end offset, and the loader then finds no file data for any segment.
    /// There is no declared size the loader refuses here.
    pub fn geometry(&self, length: u64) -> Geometry {
        let header_bytes = u64::from(self.e_cparhdr) * PARAGRAPH_BYTES;
        let declared_end_offset =
            (i64::from(self.e_cp) - 1) * PAGE_BYTES as i64 + i64::from(self.e_cblp);
        let clamped = declared_end_offset > length as i64;
        let end_offset = if clamped {
            length as i64
        } else {
            declared_end_offset
        };
        Geometry {
            header_bytes,
            declared_end_offset,
            end_offset,
            load_module_bytes: (end_offset - header_bytes as i64).max(0) as u64,
            clamped,
        }
    }

    /// The relocation table: `e_crlc` entries of an offset word and a
    /// segment word at `e_lfarlc`. `bytes` must cover the table.
    pub fn relocations(&self, bytes: &[u8]) -> Result<Vec<Relocation>, ParseError> {
        let start = usize::from(self.e_lfarlc);
        let count = usize::from(self.e_crlc);
        let end = start
            .checked_add(
                count
                    .checked_mul(4)
                    .ok_or(ParseError::Malformed("relocation table size overflows"))?,
            )
            .ok_or(ParseError::Malformed("relocation table range overflows"))?;
        if end > bytes.len() {
            return Err(ParseError::Malformed(
                "relocation table extends beyond the bytes read",
            ));
        }
        Self::parse_relocations(&bytes[start..end], count)
    }

    /// `count` relocations from the bytes of the relocation table itself,
    /// which begin at its first entry rather than at the start of the file.
    fn parse_relocations(table: &[u8], count: usize) -> Result<Vec<Relocation>, ParseError> {
        (0..count)
            .map(|index| {
                let at = index * 4;
                Ok(Relocation {
                    offset: word(table, at).ok_or(ParseError::Malformed("truncated relocation"))?,
                    segment: word(table, at + 2)
                        .ok_or(ParseError::Malformed("truncated relocation"))?,
                })
            })
            .collect()
    }

    /// Resolve every declared relocation against the file.
    ///
    /// This is `MzLoader.getRelocationFixups`: a relocation names a
    /// `segment:offset` inside the load module, the word there holds a
    /// segment relative to the load module, and the loader adds the load
    /// segment to it. Both fields of a relocation are unsigned — `MzRelocation`
    /// reads them with `Short.toUnsignedInt` — so the word's file offset
    /// never points below the file. Its mapped address is
    /// `(INITIAL_SEGMENT_VAL + segment) & 0xffff : offset`.
    ///
    /// A relocation whose word cannot be read stays in the list with `valid`
    /// false, the way Ghidra keeps it and logs it: it is never dropped, so an
    /// analysis can tell a broken table from an empty one.
    ///
    /// `source` may be positioned anywhere and is left at the start.
    pub fn relocation_fixups(
        &self,
        source: &mut (impl Read + Seek),
        length: u64,
    ) -> std::io::Result<Vec<RelocationFixup>> {
        let count = usize::from(self.e_crlc);
        let mut table = vec![0_u8; count.saturating_mul(4)];
        source.seek(SeekFrom::Start(u64::from(self.e_lfarlc)))?;
        let read = read_up_to(source, &mut table)?;
        let relocations = Self::parse_relocations(&table[..read], count).map_err(|error| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string())
        })?;
        let mut fixups = Vec::with_capacity(relocations.len());
        for relocation in relocations {
            let file_offset = self.address_to_file_offset(relocation.segment, relocation.offset);
            let address = linear(
                LOAD_SEGMENT.wrapping_add(relocation.segment),
                relocation.offset,
            );
            let relocated = read_word_at(source, file_offset, length);
            fixups.push(RelocationFixup {
                relocation,
                file_offset,
                address,
                fixed_segment: relocated.map_or(0, |value| LOAD_SEGMENT.wrapping_add(value)),
                valid: relocated.is_some(),
            });
        }
        source.seek(SeekFrom::Start(0))?;
        Ok(fixups)
    }

    /// `addressToFileOffset`: `(segment << 4) + offset + e_cparhdr * 16`, with
    /// `segment` and `offset` unsigned, the way both of its callers pass them.
    fn address_to_file_offset(&self, segment: u16, offset: u16) -> u64 {
        u64::from(segment) * PARAGRAPH_BYTES
            + u64::from(offset)
            + u64::from(self.e_cparhdr) * PARAGRAPH_BYTES
    }

    /// The entry point: `((LOAD_SEGMENT + e_cs) & 0xffff) : e_ip`, the
    /// address `processEntryPoint` labels and marks as an entry point.
    ///
    /// `e_cs` is relative to the load module and wraps at 16 bits, so a
    /// linker that places the code below the module start stores a negative
    /// value. Ghidra labels the address whether or not a block maps it.
    pub fn entry(&self) -> Entry {
        let segment = LOAD_SEGMENT.wrapping_add(self.e_cs);
        Entry {
            segment,
            offset: self.e_ip,
            linear: linear(segment, self.e_ip),
        }
    }

    /// The initial `SS:SP`, resolved against [`LOAD_SEGMENT`].
    pub fn stack(&self) -> (u16, u16) {
        (LOAD_SEGMENT.wrapping_add(self.e_ss), self.e_sp)
    }

    /// Whether the header declares an overlay other than the resident image.
    pub fn has_overlays(&self) -> bool {
        self.e_ovno != 0
    }

    /// The blocks `processMemoryBlocks` creates, after `adjustSegmentStarts`.
    ///
    /// The known segments are the fixed-up segment of every valid relocation,
    /// the load segment, and the entry's segment when `e_cs` is not zero, in
    /// ascending order. A block runs to the file offset of the next known
    /// segment and the last one to `endOffset`; what a block declares past
    /// `endOffset` becomes an uninitialized `CODE_iu` block, and `e_minalloc`
    /// becomes a `DATA` block after the last block.
    ///
    /// `adjustSegmentStarts` then moves the head of a block whose first bytes
    /// hold a far return (`0xCB`) into the block before it: that code belongs
    /// to the previous segment.
    ///
    /// `source` may be positioned anywhere and is left at the start.
    pub fn blocks(
        &self,
        geometry: &Geometry,
        fixups: &[RelocationFixup],
        length: u64,
        source: &mut (impl Read + Seek),
    ) -> std::io::Result<BlockLayout> {
        let mut known: BTreeSet<u16> = fixups
            .iter()
            .filter(|fixup| fixup.valid)
            .map(|fixup| fixup.fixed_segment)
            .collect();
        known.insert(LOAD_SEGMENT);
        if self.e_cs > 0 {
            known.insert(LOAD_SEGMENT.wrapping_add(self.e_cs));
        }
        let ordered: Vec<u16> = known.into_iter().collect();
        let mut layout = BlockLayout {
            known_segments: ordered.clone(),
            blocks: Vec::new(),
            messages: Vec::new(),
        };
        let end_offset = geometry.end_offset;
        let mut last_end = None;
        for (index, segment) in ordered.iter().copied().enumerate() {
            let segment_file_offset =
                self.address_to_file_offset(segment.wrapping_sub(LOAD_SEGMENT), 0) as i64;
            let mut num_bytes = match ordered.get(index + 1) {
                Some(next) => {
                    self.address_to_file_offset(next.wrapping_sub(LOAD_SEGMENT), 0) as i64
                        - segment_file_offset
                }
                None => end_offset - segment_file_offset,
            };
            if num_bytes <= 0 {
                layout.messages.push(format!(
                    "No file data available for defined segment at: {segment:04x}:0000"
                ));
                continue;
            }
            let mut num_uninit = 0;
            if segment_file_offset + num_bytes > end_offset {
                let calculated = num_bytes;
                if segment_file_offset > end_offset {
                    num_bytes = 0;
                    num_uninit = calculated;
                } else {
                    num_bytes = end_offset - segment_file_offset;
                    num_uninit = calculated - num_bytes;
                }
            }
            let start = linear(segment, 0);
            if num_bytes > 0 {
                layout.blocks.push(Block {
                    name: format!("CODE_{index}"),
                    address: start,
                    file_offset: segment_file_offset as u64,
                    file_size: num_bytes as u64,
                    memory_size: num_bytes as u64,
                    initialized: true,
                    executable: true,
                });
                last_end = Some(start + num_bytes as u64);
            }
            if num_uninit > 0 {
                layout.blocks.push(Block {
                    name: format!("CODE_{index}u"),
                    address: start + num_bytes as u64,
                    file_offset: 0,
                    file_size: 0,
                    memory_size: num_uninit as u64,
                    initialized: false,
                    executable: false,
                });
                last_end = Some(start + num_bytes as u64 + num_uninit as u64);
            }
        }
        if end_offset < length as i64 {
            layout.messages.push(format!(
                "File contains 0x{:x} extra bytes starting at file offset 0x{:x}",
                length as i64 - end_offset,
                end_offset
            ));
        }
        if let Some(end) = last_end {
            let extra = u64::from(self.e_minalloc) * PARAGRAPH_BYTES;
            if extra > 0 {
                layout.blocks.push(Block {
                    name: "DATA".to_owned(),
                    address: end,
                    file_offset: 0,
                    file_size: 0,
                    memory_size: extra,
                    initialized: false,
                    executable: false,
                });
            }
        }
        self.adjust_segment_starts(&mut layout, source)?;
        source.seek(SeekFrom::Start(0))?;
        Ok(layout)
    }

    /// `adjustSegmentStarts`: a block whose first bytes hold a far return
    /// (`0xCB`) starts inside the previous segment's code, so its head is
    /// split off and joined to the block before it.
    ///
    /// The scan covers the first 16 bytes of every initialized block after
    /// the first, from the last of them down to the first. `Memory.join`
    /// needs two initialized blocks that are contiguous, so a head that
    /// cannot be joined stays where it is and the loader logs it.
    fn adjust_segment_starts(
        &self,
        layout: &mut BlockLayout,
        source: &mut (impl Read + Seek),
    ) -> std::io::Result<()> {
        let mut index = 1;
        while index < layout.blocks.len() {
            let block = &layout.blocks[index];
            if !block.initialized {
                index += 1;
                continue;
            }
            let mut scan = if block.file_size <= 16 {
                block.file_size as i64 - 2
            } else {
                15
            };
            let mut head = None;
            while scan >= 0 {
                if read_byte_at(source, block.file_offset + scan as u64)? == Some(FAR_RETURN_OPCODE)
                {
                    head = Some(scan as u64 + 1);
                    break;
                }
                scan -= 1;
            }
            let Some(head) = head else {
                index += 1;
                continue;
            };
            let previous = &layout.blocks[index - 1];
            let joinable =
                previous.initialized && previous.address + previous.memory_size == block.address;
            if !joinable {
                layout.messages.push(format!(
                    "Unable to join the head of {} into {}",
                    block.name, previous.name
                ));
                index += 1;
                continue;
            }
            let previous = &mut layout.blocks[index - 1];
            previous.file_size += head;
            previous.memory_size += head;
            let block = &mut layout.blocks[index];
            block.file_offset += head;
            block.address += head;
            block.file_size -= head;
            block.memory_size -= head;
            index += 1;
        }
        Ok(())
    }

    /// The register context `processRegisters` establishes: `ss` and `sp` at
    /// the entry, and `ds` when the entry starts with `mov dx, imm16`.
    ///
    /// `cs` is the segment each block starts in, which
    /// [`BlockLayout::known_segments`] carries. The loader reads the entry's
    /// first bytes from memory, after its relocations are applied; this reads
    /// the file, so a relocation that lands on those bytes is not applied
    /// here.
    pub fn initial_registers(
        &self,
        layout: &BlockLayout,
        entry: &Entry,
        source: &mut (impl Read + Seek),
        length: u64,
    ) -> std::io::Result<InitialRegisters> {
        let (ss, sp) = self.stack();
        let mut ds = None;
        for block in &layout.blocks {
            if !block.initialized
                || entry.linear < block.address
                || entry.linear >= block.address + block.file_size
            {
                continue;
            }
            let at = block.file_offset + (entry.linear - block.address);
            if read_byte_at(source, at)? == Some(MOVW_DS_OPCODE) {
                ds = read_word_at(source, at + 1, length);
            }
            break;
        }
        source.seek(SeekFrom::Start(0))?;
        Ok(InitialRegisters { ss, sp, ds })
    }
}

/// Old-style DOS `COM` executables: one segment, no header, code at `0x100`.
///
/// Ported from Ghidra 12.3 (Apache-2.0)
/// `ghidra.app.util.opinion.ComLoader`: the extension requirement, the
/// maximum length, the content score that decides whether an arbitrary `.com`
/// file is a program at all, and the `PSP`/`CODE` block geometry. A COM file
/// carries no signature, so the format cannot be recognised from bytes alone.
///
/// Two differences are stated where they happen: the `CODE` block is marked
/// executable, and the entry is reported as the linear address of `0x100`.
pub mod com {
    use super::{Block, BlockLayout};

    /// The format name an [`Image`](crate::image::Image) of a COM executable
    /// carries. The architecture is [`super::ARCHITECTURE`]: a COM file is
    /// real-mode 16-bit x86, like an MZ file.
    pub const FORMAT: &str = "dos-com";
    /// The file extension `ComLoader.getAssociatedFileExtensions` requires.
    pub const EXTENSION: &str = "com";
    /// `ENTRY_NAME`: the label the loader creates at the entry.
    pub const ENTRY_NAME: &str = "entry";
    /// `PSP_START_ADDRESS`: the program segment prefix the loader reserves.
    pub const PSP_START_ADDRESS: u64 = 0x0;
    /// The paragraph the PSP occupies. `createInitializedBlock` gives the
    /// block this length and no file bytes.
    pub const PSP_BYTES: u64 = 0x100;
    /// `COM_START_ADDRESS`: where the load module starts.
    pub const COM_START_ADDRESS: u64 = 0x100;
    /// `COM_MAX_LEN`: `0xFFFF - 0xFF`, the largest image a COM file may hold.
    pub const COM_MAX_LEN: u64 = 0xff00;
    /// `SCORE_THRESHOLD`: a file scores this much before Ghidra calls it a
    /// program rather than arbitrary data.
    pub const SCORE_THRESHOLD: i32 = 12;
    /// The block names the loader creates.
    pub const PSP_NAME: &str = "PSP";
    pub const CODE_NAME: &str = "CODE";

    /// Whether `name` carries the `.com` extension, case-insensitively, as
    /// `provider.getName().toLowerCase().endsWith(".com")` does.
    pub fn has_extension(name: Option<&str>) -> bool {
        name.is_some_and(|name| name.to_lowercase().ends_with(".com"))
    }

    /// `ComLoader.findSupportedLoadSpecs`: the extension, a non-empty image
    /// no larger than [`COM_MAX_LEN`], no `MZ` signature, and a score of at
    /// least [`SCORE_THRESHOLD`].
    ///
    /// `name` is the file name the reader was given. A reader that has no
    /// name cannot recognise a COM file: the format has no signature, and
    /// Ghidra's loader is a fallback that requires the extension.
    pub fn detect(name: Option<&str>, data: &[u8]) -> bool {
        if !has_extension(name) {
            return false;
        }
        let length = data.len() as u64;
        if length == 0 || length > COM_MAX_LEN {
            return false;
        }
        // Reject MZ executables.
        if data.starts_with(&super::MAGIC) {
            return false;
        }
        score(data) >= SCORE_THRESHOLD
    }

    /// `ComLoader.calculateScore`: the INT patterns DOS programs are made of,
    /// plus the `$`-terminated strings `INT 21h` function `09h` prints.
    pub fn score(data: &[u8]) -> i32 {
        let mut score = 0;
        // `for (int i = 0; i < data.length - 2 && score < SCORE_THRESHOLD; i++)`
        let bound = data.len().saturating_sub(2);
        for i in 0..bound {
            if data[i] != 0xcd {
                continue;
            }
            if data[i + 1] == 0x21 {
                // INT 21h (DOS services).
                score += 2;
                // MOV AH, imm8 or MOV AL, imm8 before INT 21h.
                if i >= 2 && (data[i - 2] == 0xb4 || data[i - 2] == 0xb0) {
                    score += 3;
                }
                // MOV AX, imm16 before INT 21h.
                if i >= 3 && data[i - 3] == 0xb8 {
                    score += 2;
                }
                if score >= SCORE_THRESHOLD {
                    return score;
                }
            } else if data[i + 1] == 0x20 {
                // INT 20h (program terminate).
                score += 2;
                if score >= SCORE_THRESHOLD {
                    return score;
                }
            }
            // Other INT patterns preceded by register setup.
            if i > 1 && (data[i - 2] == 0xb4 || data[i - 2] == 0xb0) {
                score += 2;
            }
            if i > 2 && data[i - 3] == 0xb8 {
                score += 2;
            }
            if score >= SCORE_THRESHOLD {
                return score;
            }
        }
        let dollar_strings = count_dollar_strings(data);
        if dollar_strings > 0 {
            score += 3;
        }
        if dollar_strings > 2 {
            score += 2;
        }
        score
    }

    /// `ComLoader.countDollarStrings`: printable runs of at least four bytes
    /// followed by `$`, counted up to three.
    fn count_dollar_strings(data: &[u8]) -> usize {
        let mut count = 0;
        const MIN_LEN: usize = 4;
        let bound = data.len().saturating_sub(MIN_LEN);
        let mut i = 0;
        while i < bound && count < 3 {
            let mut len = 0;
            while i + len < data.len() && (0x20..=0x7e).contains(&data[i + len]) {
                len += 1;
                if i + len < data.len() && data[i + len] == b'$' && len >= MIN_LEN {
                    count += 1;
                    i += len;
                    break;
                }
            }
            i += 1;
        }
        count
    }

    /// The `PSP` and `CODE` blocks `ComLoader.load` creates, and what the
    /// entry is.
    ///
    /// `PSP` is read/write and not executable; `CODE` holds the whole file
    /// from `0x100`. Ghidra's `ComLoader` passes `x = false` for `CODE`,
    /// which would leave every byte of the program outside the executable
    /// ranges an analysis reads. This reader marks it executable for the
    /// reason `MzLoader` marks its `CODE_i` blocks executable: a load module
    /// is code, and zword derives its code ranges from the block flags.
    pub fn layout(length: u64) -> BlockLayout {
        BlockLayout {
            // A COM file declares no segments and no relocations: the only
            // segment is the PSP's, which `ComLoader` does not add to the
            // loader's known segments either.
            known_segments: Vec::new(),
            blocks: vec![
                Block {
                    name: PSP_NAME.to_owned(),
                    address: PSP_START_ADDRESS,
                    file_offset: 0,
                    file_size: 0,
                    memory_size: PSP_BYTES,
                    initialized: true,
                    executable: false,
                },
                Block {
                    name: CODE_NAME.to_owned(),
                    address: COM_START_ADDRESS,
                    file_offset: 0,
                    file_size: length,
                    memory_size: length,
                    initialized: true,
                    executable: true,
                },
            ],
            messages: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 512-byte image: one page with all 512 bytes of it used, which is how
    /// the loader's `endOffset = (e_cp - 1) * 512 + e_cblp` reaches 512.
    fn fixture() -> Vec<u8> {
        let mut bytes = vec![0_u8; 512];
        bytes[..2].copy_from_slice(&MAGIC);
        for (at, value) in [
            (0x02_u16, 0x0200_u16), // e_cblp: all 512 bytes of the page are used
            (0x04, 1),              // e_cp: one page
            (0x06, 1),              // e_crlc: one relocation
            (0x08, 2),              // e_cparhdr: a 32-byte header
            (0x0a, 0x10),           // e_minalloc
            (0x0c, 0xffff),         // e_maxalloc
            (0x0e, 0x0002),         // e_ss
            (0x10, 0x0100),         // e_sp
            (0x14, 0x0004),         // e_ip
            (0x16, 0x0001),         // e_cs
            (0x18, 0x1c),           // e_lfarlc
        ] {
            bytes[usize::from(at)..usize::from(at) + 2].copy_from_slice(&value.to_le_bytes());
        }
        // One relocation: segment 0x0003, offset 0x0010.
        bytes[0x1c..0x1e].copy_from_slice(&0x0010_u16.to_le_bytes());
        bytes[0x1e..0x20].copy_from_slice(&0x0003_u16.to_le_bytes());
        bytes
    }

    fn header_of(bytes: &[u8]) -> MzHeader {
        MzHeader::parse(bytes, bytes.len() as u64).unwrap()
    }

    fn geometry_of(bytes: &[u8]) -> Geometry {
        header_of(bytes).geometry(bytes.len() as u64)
    }

    fn fixups_of(bytes: &[u8]) -> Vec<RelocationFixup> {
        let header = header_of(bytes);
        let mut source = std::io::Cursor::new(bytes.to_vec());
        header
            .relocation_fixups(&mut source, bytes.len() as u64)
            .unwrap()
    }

    fn layout_of(bytes: &[u8]) -> BlockLayout {
        let header = header_of(bytes);
        let geometry = header.geometry(bytes.len() as u64);
        let fixups = fixups_of(bytes);
        let mut source = std::io::Cursor::new(bytes.to_vec());
        header
            .blocks(&geometry, &fixups, bytes.len() as u64, &mut source)
            .unwrap()
    }

    fn is_dos(bytes: &[u8]) -> bool {
        is_dos_mz(&mut std::io::Cursor::new(bytes), bytes.len() as u64).unwrap()
    }

    fn write_fixture(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("zword-{name}-{}.exe", std::process::id()));
        std::fs::write(&path, bytes).unwrap();
        path
    }

    /// A COM fixture must carry the `.com` extension: Ghidra's loader
    /// recognises the format by its name, so a fixture without one would test
    /// a file the loader refuses.
    fn write_com_fixture(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("zword-{name}-{}.com", std::process::id()));
        std::fs::write(&path, bytes).unwrap();
        path
    }

    /// `mov dx,0x010c`; `mov ah,09`; `int 21h`; `mov ax,0x4c00`; `int 21h`;
    /// `Hello$`: a DOS program that prints a string and exits. The loader's
    /// score is 13.
    fn com_fixture() -> Vec<u8> {
        let mut bytes = vec![
            0xba, 0x0c, 0x01, // mov dx, 0x010c
            0xb4, 0x09, // mov ah, 0x09
            0xcd, 0x21, // int 0x21
            0xb8, 0x00, 0x4c, // mov ax, 0x4c00
            0xcd, 0x21, // int 0x21
        ];
        bytes.extend_from_slice(b"Hello$");
        bytes
    }

    #[test]
    fn com_score_reproduces_the_loader_heuristics() {
        let fixture = com_fixture();
        // Two INT 21h calls, one behind `mov ah,imm8` and one behind
        // `mov ax,imm16`: 2 + 3 + 2 + 2 + 2 + 2.
        assert_eq!(com::score(&fixture), 13);
        assert!(com::score(&fixture) >= com::SCORE_THRESHOLD);
        // A scan window shorter than three bytes scores nothing.
        assert_eq!(com::score(b""), 0);
        assert_eq!(com::score(b"\xcd"), 0);
        assert_eq!(com::score(b"\xcd\x21"), 0);
        // A bare `INT 21h` is worth 2: the threshold is not reached.
        assert_eq!(com::score(b"\xcd\x21\x90\x90\x90"), 2);
        // `INT 20h` alone is worth 2.
        assert_eq!(com::score(b"\xcd\x20\x90\x90\x90"), 2);
        // `countDollarStrings` stops once `i` reaches `len - 4`, so a second
        // string that only begins at that bound is not counted.
        assert_eq!(com::score(b"Nope$"), 3);
        assert_eq!(com::score(b"One$Two$"), 3);
        assert_eq!(com::score(b"AAAA$BBBB$CCCC$"), 5);
        // Random bytes with no DOS services score 0.
        assert_eq!(com::score(&[0xff; 64]), 0);
    }

    #[test]
    fn com_detection_requires_the_extension_and_a_scoring_image() {
        let fixture = com_fixture();
        assert!(com::detect(Some("hello.com"), &fixture));
        // Ghidra lowercases the provider name before the suffix test.
        assert!(com::detect(Some("HELLO.COM"), &fixture));
        assert!(com::detect(Some("a.b.com"), &fixture));
        // No name: the format has no signature, so it cannot be recognised.
        assert!(!com::detect(None, &fixture));
        assert!(!com::detect(Some("hello.exe"), &fixture));
        assert!(!com::detect(Some("hello.com.txt"), &fixture));
        // `len == 0 || len > COM_MAX_LEN`.
        assert!(!com::detect(Some("hello.com"), b""));
        assert!(!com::detect(
            Some("hello.com"),
            &vec![0xff; com::COM_MAX_LEN as usize + 1]
        ));
        // An MZ signature is an MZ executable, which ComLoader rejects.
        let mut mz = fixture.clone();
        mz[..2].copy_from_slice(&MAGIC);
        assert!(!com::detect(Some("hello.com"), &mz));
        // An image below the score threshold is data, not a program.
        assert!(!com::detect(Some("hello.com"), &[0_u8; 64]));
    }

    #[test]
    fn com_layout_is_a_psp_and_one_executable_code_block() {
        let layout = com::layout(0x1234);
        assert!(layout.known_segments.is_empty());
        assert!(layout.messages.is_empty());
        let [psp, code] = layout.blocks.as_slice() else {
            panic!("a COM image has exactly two blocks: {:?}", layout.blocks);
        };
        assert_eq!(psp.name, com::PSP_NAME);
        assert_eq!((psp.address, psp.memory_size), (0x0, 0x100));
        assert_eq!((psp.file_offset, psp.file_size), (0, 0));
        assert!(!psp.executable);
        assert_eq!(code.name, com::CODE_NAME);
        assert_eq!((code.address, code.memory_size), (0x100, 0x1234));
        assert_eq!((code.file_offset, code.file_size), (0, 0x1234));
        // The one stated difference from ComLoader: its CODE block passes
        // `x = false`, which would leave the whole program outside the code
        // ranges an analysis reads.
        assert!(code.executable);
    }

    #[test]
    fn the_pipeline_classifies_and_analyzes_a_com_executable() {
        let bytes = com_fixture();
        let path = write_com_fixture("dos-com", &bytes);
        assert_eq!(
            crate::artifact::kind(&path).unwrap(),
            crate::artifact::ArtifactKind::DosCom
        );
        let image = crate::image::Image::open(&path).unwrap();
        assert_eq!(image.info.format, com::FORMAT);
        assert_eq!(image.info.architecture, ARCHITECTURE);
        assert_eq!(image.native_entry(), Some(com::COM_START_ADDRESS));
        assert_eq!(
            image
                .info
                .segments
                .first()
                .map(|segment| segment.name.clone()),
            Some(Some(com::PSP_NAME.to_owned()))
        );
        let code = image.info.segments.last().unwrap();
        assert_eq!(code.address, com::COM_START_ADDRESS);
        assert!(code.executable);
        assert!(image.is_executable_address(com::COM_START_ADDRESS));
        assert!(!image.is_executable_address(0x0));
        // The bytes an analysis reads are the file bytes, unchanged: a COM
        // image declares no relocations.
        let read = image.read_mapped_bytes(0x100, bytes.len()).unwrap();
        assert_eq!(read.bytes, bytes);
        assert_eq!(read.file_offset, 0);
        // `inspect` reports the same thing: the artifact kind and an opened
        // image whose entry is the load module's start.
        let info = crate::artifact::inspect(&path, 16).unwrap();
        assert_eq!(info.kind, crate::artifact::ArtifactKind::DosCom);
        let reported = info.image.expect("inspect opens the COM image");
        assert_eq!(reported.format, com::FORMAT);
        assert_eq!(reported.entry, Some(com::COM_START_ADDRESS));

        // The entry decodes with the real-mode rules and lifts under the DOS
        // profile: the moves are exact, and `int 21h` lifts as ia.sinc's
        // `call [intloc]` with its return frame. Because `INT` is a call
        // through the interrupt vector, the traversal continues past it and the
        // `Hello$` tail behind it decodes as instructions: `dec ax` and the
        // `6c`/`6c`/`6f` port string forms lift exactly (schema 91), and the
        // truncated `24` (`and al, imm8` without its immediate) stays opaque.
        let isa = crate::analysis::InstructionSet::for_image(&image).unwrap();
        assert!(isa == crate::analysis::InstructionSet::X86_16);
        let graph = crate::analysis::analyze_function(
            &image,
            0x100,
            crate::analysis::Limits {
                max_instructions: 16,
                max_blocks: 8,
            },
        )
        .unwrap();
        let profile =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        assert_eq!(
            profile.ir_schema,
            crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION
        );
        let ir = crate::ir::lift_function_for_schema(&graph, profile.ir_schema);
        // From schema 78 `int 21h` and the call lift partially: the pushed
        // return frame is modelled, the callee effects are not. `int 20h`
        // terminates, so its block ends there and it is not lifted.
        assert_eq!(
            (ir.exact_count, ir.partial_count, ir.opaque_count),
            (7, 2, 1)
        );
        std::fs::remove_file(path).unwrap();
    }

    /// `mov ah,09`; `int 21h`; `call 0x10a`; `int 20h`; `nop`;
    /// `mov ax,1`; `ret`; `Hello$`. The interrupt returns, so the call after
    /// it is reachable; `int 20h` terminates, so the `nop` is not.
    fn com_interrupt_fixture() -> Vec<u8> {
        let mut bytes = vec![
            0xb4, 0x09, // mov ah, 0x09
            0xcd, 0x21, // int 0x21
            0xe8, 0x03, 0x00, // call 0x10a
            0xcd, 0x20, // int 0x20 (terminate)
            0x90, // nop: unreachable
            0xb8, 0x01, 0x00, // mov ax, 0x0001
            0xc3, // ret
        ];
        bytes.extend_from_slice(b"Hello$");
        bytes
    }

    #[test]
    fn a_dos_interrupt_returns_to_the_instruction_after_it() {
        let bytes = com_interrupt_fixture();
        assert!(com::detect(Some("x.com"), &bytes));
        let path = write_com_fixture("dos-int-return", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x100,
            crate::analysis::Limits {
                max_instructions: 32,
                max_blocks: 8,
            },
        )
        .unwrap();
        // The interrupt does not end the function: the call after it is in
        // the graph, and `int 20h` ends the traversal.
        assert!(
            graph
                .blocks
                .iter()
                .flat_map(|block| &block.instructions)
                .any(|instruction| instruction.address == 0x104),
            "the instruction after `int 21h` is unreachable: {:?}",
            graph.warnings
        );
        // `int 20h` terminates: the `nop` behind it is not decoded.
        assert!(
            !graph
                .blocks
                .iter()
                .flat_map(|block| &block.instructions)
                .any(|instruction| instruction.address == 0x109),
            "the instruction after `int 20h` is reachable"
        );
        // No instruction of this function is an unresolved trap: the two
        // interrupts are modelled, not warnings.
        assert!(
            !graph
                .warnings
                .iter()
                .any(|warning| warning.contains("trap")),
            "{:?}",
            graph.warnings
        );
        std::fs::remove_file(path).unwrap();
    }

    /// A store snapshot is always `input.bin`; the import records the source
    /// extension beside it. Without that record a `.com` cannot be recognised
    /// at all, because `ComLoader` has no signature to read.
    #[test]
    fn a_snapshot_named_input_bin_is_still_a_com_through_its_recorded_name() {
        let dir = std::env::temp_dir().join(format!(
            "zword-com-snapshot-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let snapshot = dir.join("input.bin");
        std::fs::write(&snapshot, com_fixture()).unwrap();
        assert_eq!(
            crate::artifact::kind(&snapshot).unwrap(),
            crate::artifact::ArtifactKind::Unknown
        );

        std::fs::write(dir.join("input.ext"), b"com").unwrap();
        assert_eq!(
            crate::artifact::kind(&snapshot).unwrap(),
            crate::artifact::ArtifactKind::DosCom
        );
        let image = crate::image::Image::open(&snapshot).unwrap();
        assert_eq!(image.info.format, com::FORMAT);
        assert_eq!(image.native_entry(), Some(com::COM_START_ADDRESS));
        assert_eq!(image.info.segments.len(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn discovery_follows_a_call_after_a_dos_interrupt() {
        let path = write_com_fixture("dos-int-discovery", &com_interrupt_fixture());
        let image = crate::image::Image::open(&path).unwrap();
        let discovery =
            crate::discovery::discover(&image, crate::discovery::DiscoveryLimits::default());
        assert_eq!(
            discovery
                .candidates
                .iter()
                .map(|candidate| candidate.address)
                .collect::<Vec<_>>(),
            vec![0x100, 0x10a]
        );
        assert_eq!(
            discovery.candidates[1].evidence,
            vec![crate::discovery::CandidateEvidence::DirectCall { source: 0x104 }]
        );
        assert_eq!(
            discovery.candidates[0].confidence,
            crate::discovery::CandidateConfidence::ImageEntry
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn header_fields_are_read_as_declared() {
        let bytes = fixture();
        let header = header_of(&bytes);
        assert_eq!(header.e_magic, 0x5a4d);
        assert_eq!(header.e_cblp, 0x200);
        assert_eq!(header.e_cp, 1);
        assert_eq!(header.e_crlc, 1);
        assert_eq!(header.e_cparhdr, 2);
        assert_eq!(header.e_ss, 2);
        assert_eq!(header.e_sp, 0x100);
        assert_eq!(header.e_ip, 4);
        assert_eq!(header.e_cs, 1);
        assert_eq!(header.e_lfarlc, 0x1c);
        assert_eq!(header.e_ovno, 0);
        // The fixture is 512 bytes, so the full header is present and
        // `e_lfanew` reads as zero rather than as an absent field.
        assert_eq!(header.e_lfanew, Some(0));
        assert!(!header.has_overlays());
    }

    #[test]
    fn geometry_is_the_loaders_end_offset() {
        let geometry = geometry_of(&fixture());
        assert_eq!(geometry.header_bytes, 32);
        // (1 - 1) * 512 + 512
        assert_eq!(geometry.declared_end_offset, 512);
        assert_eq!(geometry.end_offset, 512);
        assert_eq!(geometry.load_module_bytes, 480);
        assert!(!geometry.clamped);
    }

    #[test]
    fn a_last_page_with_no_bytes_used_is_not_a_full_page() {
        // The loader reads `e_cblp` as the bytes the last page uses, so zero
        // is an empty last page, not a full one.
        let mut bytes = fixture();
        bytes[0x02..0x04].copy_from_slice(&0_u16.to_le_bytes());
        let geometry = geometry_of(&bytes);
        assert_eq!(geometry.declared_end_offset, 0);
        assert_eq!(geometry.end_offset, 0);
        assert_eq!(geometry.load_module_bytes, 0);

        // A zero page count is negative in the loader arithmetic, and it then
        // finds no file data for any segment.
        let mut none = bytes.clone();
        none[0x04..0x06].copy_from_slice(&0_u16.to_le_bytes());
        assert_eq!(geometry_of(&none).declared_end_offset, -512);
        assert!(
            layout_of(&none)
                .blocks
                .iter()
                .all(|block| !block.initialized)
        );
    }

    #[test]
    fn an_end_offset_past_the_file_is_clamped_to_the_file() {
        let mut bytes = fixture();
        // Two full pages declared, one page present.
        bytes[0x04..0x06].copy_from_slice(&2_u16.to_le_bytes());
        let geometry = geometry_of(&bytes);
        assert_eq!(geometry.declared_end_offset, 1024);
        assert_eq!(geometry.end_offset, 512);
        assert_eq!(geometry.load_module_bytes, 480);
        assert!(geometry.clamped);
    }

    #[test]
    fn the_entry_is_labelled_whether_or_not_a_block_maps_it() {
        let bytes = fixture();
        let header = header_of(&bytes);
        let entry = header.entry();
        assert_eq!(entry.segment, 0x1001);
        assert_eq!(entry.offset, 4);
        assert_eq!(entry.linear, 0x10014);
        assert_eq!(header.stack(), (0x1002, 0x100));
        assert_eq!(linear(0xffff, 0xffff), 0x10_ffef);

        // `e_cs` of 0xfff0 is -16 paragraphs: the loader labels the address
        // anyway, 256 bytes below the load module.
        let mut below = fixture();
        below[0x16..0x18].copy_from_slice(&0xfff0_u16.to_le_bytes());
        let entry = header_of(&below).entry();
        assert_eq!(entry.segment, 0x0ff0);
        assert_eq!(entry.linear, 0x0ff04);
    }

    #[test]
    fn relocations_are_read_from_the_declared_table() {
        let bytes = fixture();
        let header = header_of(&bytes);
        assert_eq!(
            header.relocations(&bytes).unwrap(),
            vec![Relocation {
                offset: 0x0010,
                segment: 0x0003
            }]
        );
        // A prefix that stops inside the table is malformed, not empty.
        assert!(matches!(
            header.relocations(&bytes[..0x1e]),
            Err(ParseError::Malformed(_))
        ));
    }

    #[test]
    fn relocation_fixups_add_the_load_segment_to_the_relocated_word() {
        let mut bytes = fixture();
        // The declared relocation names segment 3, offset 0x10: the loader
        // puts that word at 3 * 16 + 0x10 + 32 = 0x60.
        bytes[0x60..0x62].copy_from_slice(&0x0005_u16.to_le_bytes());
        let fixups = fixups_of(&bytes);
        assert_eq!(fixups.len(), 1);
        let fixup = fixups[0];
        assert_eq!(
            fixup.relocation,
            Relocation {
                offset: 0x10,
                segment: 3
            }
        );
        assert!(fixup.valid);
        assert_eq!(fixup.file_offset, 0x60);
        assert_eq!(fixup.address, 0x10040);
        // The word held segment 5 of the module; a loader adds 0x1000 to it.
        assert_eq!(fixup.fixed_segment, 0x1005);
    }

    #[test]
    fn a_relocation_past_the_file_stays_invalid() {
        // Both fields of a relocation are unsigned, so a relocation can only
        // point past the file, never below it.
        let mut beyond = fixture();
        beyond[0x1c..0x1e].copy_from_slice(&0xfff0_u16.to_le_bytes());
        beyond[0x1e..0x20].copy_from_slice(&0x001f_u16.to_le_bytes());
        let fixups = fixups_of(&beyond);
        assert_eq!(fixups.len(), 1);
        assert!(!fixups[0].valid);
        assert_eq!(fixups[0].fixed_segment, 0);
        assert_eq!(fixups[0].file_offset, 0x001f * 16 + 0xfff0 + 32);
    }

    #[test]
    fn blocks_follow_the_known_segments() {
        let mut bytes = fixture();
        // The relocated word names segment 5 of the module, so the loader
        // knows three segments: the load segment, the entry one and that one.
        bytes[0x60..0x62].copy_from_slice(&0x0005_u16.to_le_bytes());
        let layout = layout_of(&bytes);
        assert_eq!(layout.known_segments, vec![0x1000, 0x1001, 0x1005]);
        assert!(layout.messages.is_empty(), "{:?}", layout.messages);

        // Each block runs to the file offset of the next known segment.
        let first = &layout.blocks[0];
        assert_eq!(first.name, "CODE_0");
        assert_eq!(first.address, 0x10000);
        assert_eq!(first.file_offset, 32);
        assert_eq!(first.file_size, 16);
        assert_eq!(first.memory_size, 16);
        assert!(first.initialized && first.executable);

        let second = &layout.blocks[1];
        assert_eq!(second.name, "CODE_1");
        assert_eq!(second.address, 0x10010);
        assert_eq!(second.file_offset, 48);
        assert_eq!(second.file_size, 112 - 48);

        // The last one runs to `endOffset`.
        let third = &layout.blocks[2];
        assert_eq!(third.name, "CODE_2");
        assert_eq!(third.address, 0x10050);
        assert_eq!(third.file_offset, 112);
        assert_eq!(third.file_size, 512 - 112);

        // `e_minalloc` becomes an uninitialized DATA block after the last one.
        let data = &layout.blocks[3];
        assert_eq!(data.name, "DATA");
        assert_eq!(data.address, 0x10050 + (512 - 112));
        assert_eq!(data.memory_size, 0x10 * 16);
        assert_eq!(data.file_size, 0);
        assert!(!data.initialized && !data.executable);
    }

    #[test]
    fn a_block_past_the_end_offset_becomes_uninitialized() {
        let mut bytes = fixture();
        // Segment 0x20 of the module starts 512 bytes in: past `endOffset`.
        bytes[0x60..0x62].copy_from_slice(&0x0020_u16.to_le_bytes());
        let layout = layout_of(&bytes);
        assert_eq!(layout.known_segments, vec![0x1000, 0x1001, 0x1020]);
        let second = &layout.blocks[1];
        assert_eq!(second.name, "CODE_1");
        assert_eq!(second.file_size, 512 - 48);
        // What it declares past `endOffset` is uninitialized memory.
        let tail = &layout.blocks[2];
        assert_eq!(tail.name, "CODE_1u");
        assert_eq!(tail.address, 0x10010 + (512 - 48));
        assert_eq!(tail.memory_size, 544 - 512);
        assert!(!tail.initialized && !tail.executable);
        // And the segment that starts past the end has no file data at all.
        assert!(
            layout.messages.iter().any(|message| message
                .contains("No file data available for defined segment at: 1020:0000")),
            "{:?}",
            layout.messages
        );
    }

    #[test]
    fn a_far_return_moves_a_block_head_into_the_previous_block() {
        let mut bytes = fixture();
        // A far return four bytes into the second block: that code belongs to
        // the segment before it.
        bytes[48 + 3] = FAR_RETURN_OPCODE;
        let layout = layout_of(&bytes);
        let first = &layout.blocks[0];
        assert_eq!(first.file_offset, 32);
        assert_eq!(first.file_size, 16 + 4);
        assert_eq!(first.address, 0x10000);
        let second = &layout.blocks[1];
        assert_eq!(second.file_offset, 48 + 4);
        assert_eq!(second.address, 0x10010 + 4);
        assert_eq!(second.file_size, 512 - 52);
    }

    #[test]
    fn the_initial_registers_read_ds_from_a_mov_dx_at_the_entry() {
        let bytes = fixture();
        let header = header_of(&bytes);
        let layout = layout_of(&bytes);
        let entry = header.entry();
        let mut source = std::io::Cursor::new(bytes.clone());
        let registers = header
            .initial_registers(&layout, &entry, &mut source, bytes.len() as u64)
            .unwrap();
        assert_eq!((registers.ss, registers.sp), (0x1002, 0x100));
        assert_eq!(registers.ds, None);

        // The entry is at file offset 52: `mov dx, 0x1234` there.
        let mut with_ds = bytes.clone();
        with_ds[52] = MOVW_DS_OPCODE;
        with_ds[53..55].copy_from_slice(&0x1234_u16.to_le_bytes());
        let header = header_of(&with_ds);
        let layout = layout_of(&with_ds);
        let mut source = std::io::Cursor::new(with_ds.clone());
        let registers = header
            .initial_registers(&layout, &header.entry(), &mut source, with_ds.len() as u64)
            .unwrap();
        assert_eq!(registers.ds, Some(0x1234));
    }

    #[test]
    fn a_report_carries_the_declared_layout_and_the_load_segment() {
        let bytes = fixture();
        let report = report(&bytes[..FULL_HEADER_BYTES], bytes.len() as u64).unwrap();
        assert_eq!(report.header.e_cp, 1);
        assert_eq!(report.geometry.load_module_bytes, 480);
        assert_eq!(report.load_segment, LOAD_SEGMENT);
        assert_eq!(report.stack_segment, 0x1002);
        assert_eq!(report.stack_offset, 0x100);
        assert_eq!(report.entry.linear, 0x10014);
    }

    #[test]
    fn a_truncated_or_foreign_header_is_malformed() {
        let truncated = &fixture()[..0x1b];
        assert!(matches!(
            MzHeader::parse(truncated, 0x1b),
            Err(ParseError::Malformed(_))
        ));
        let mut wrong_magic = fixture();
        wrong_magic[0] = b'Z';
        assert!(matches!(
            MzHeader::parse(&wrong_magic, 512),
            Err(ParseError::Malformed(_))
        ));
    }

    #[test]
    fn a_later_format_behind_the_stub_is_not_a_dos_executable() {
        let mut bytes = fixture();
        // `e_lfanew` at 0x40, the full header being present.
        bytes[0x3c..0x40].copy_from_slice(&0x40_u32.to_le_bytes());
        bytes.resize(0x60, 0);
        assert!(is_dos(&bytes));
        for signature in [b"PE", b"NE", b"LE", b"LX"] {
            let mut later = bytes.clone();
            later[0x40..0x42].copy_from_slice(signature);
            assert!(!is_dos(&later), "{signature:?}");
        }
        // A header that starts past the bytes a caller already holds is
        // still a later format: the signature is read from the file, never
        // from a prefix that stops short of it.
        let mut far = fixture();
        far[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        far.resize(0x100, 0);
        far[0x80..0x82].copy_from_slice(b"PE");
        assert!(!is_dos(&far));
        // An `e_lfanew` past the file leaves the file a DOS executable.
        let mut beyond = bytes.clone();
        beyond[0x3c..0x40].copy_from_slice(&0x1_0000_u32.to_le_bytes());
        assert!(is_dos(&beyond));
        // So does a file too short to hold `e_lfanew` at all.
        assert!(is_dos(&fixture()[..0x20]));
        assert!(!is_dos(b"\x7fELF"));
    }

    #[test]
    fn the_pipeline_classifies_and_opens_a_dos_executable() {
        let path = write_fixture("dos-mz", &fixture());
        assert_eq!(
            crate::artifact::kind(&path).unwrap(),
            crate::artifact::ArtifactKind::DosMz
        );
        let image = crate::image::Image::open(&path).unwrap();
        assert_eq!(image.info.format, FORMAT);
        assert_eq!(image.info.architecture, ARCHITECTURE);
        // `CS:IP` of 0001:0004 against the load segment 0x1000.
        assert_eq!(image.info.entry, Some(0x10014));
        assert_eq!(image.info.segments.len(), 3);
        let names: Vec<_> = image
            .info
            .segments
            .iter()
            .map(|segment| segment.name.clone().unwrap())
            .collect();
        assert_eq!(names, vec!["CODE_0", "CODE_1", "DATA"]);
        assert_eq!(image.info.segments[0].address, 0x10000);
        assert_eq!(image.info.segments[0].file_offset, 32);
        assert_eq!(image.info.segments[0].file_size, 16);
        assert_eq!(image.info.segments[1].address, 0x10010);
        assert_eq!(image.info.segments[1].file_size, 512 - 48);
        assert_eq!(image.info.segments[2].file_size, 0);
        assert_eq!(image.info.segments[2].memory_size, 0x10 * 16);
        assert!(!image.info.segments[2].executable);

        let info = crate::artifact::inspect(&path, 16).unwrap();
        assert_eq!(info.kind, crate::artifact::ArtifactKind::DosMz);
        let report = info.dos.expect("inspect reports the DOS header");
        assert_eq!(report.header.e_cp, 1);
        assert_eq!(report.header.e_crlc, 1);
        assert_eq!(report.geometry.load_module_bytes, 480);
        assert!(!report.geometry.clamped);
        assert_eq!(report.entry.linear, 0x10014);
        assert_eq!(report.load_segment, LOAD_SEGMENT);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn dos_graph_decodes_16_bit_operands_and_follows_conditional_edges() {
        let mut bytes = fixture();
        // mov ax,1234h; call +4; jz +1; nop; retf; ret
        bytes[52..63].copy_from_slice(&[
            0xb8, 0x34, 0x12, 0xe8, 0x04, 0x00, 0x74, 0x01, 0x90, 0xcb, 0xc3,
        ]);
        let path = write_fixture("dos-graph", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 32,
                max_blocks: 16,
            },
        )
        .unwrap();
        assert_eq!(graph.architecture, ARCHITECTURE);
        assert_eq!(graph.call_targets, vec![0x1001e]);
        // The current profile selects a new cache identity; old IR schemas
        // must retain their opaque interpretation of this architecture.
        let profile =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        assert_eq!(
            profile.ir_schema,
            crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION
        );
        assert_ne!(profile.id, crate::decompile::profile::current().id);
        let lifted = crate::ir::lift_function_for_schema(&graph, profile.ir_schema);
        let first_lift = lifted
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .find(|record| record.address == 0x10014)
            .unwrap();
        assert_eq!(first_lift.status, crate::ir::LiftStatus::Exact);
        assert!(
            lifted.partial_count > 0,
            "CALL must retain unknown stack effects"
        );
        // Schema 85 lifts the far return, so it is exact and writes the CS
        // base it popped; nothing in this graph stays opaque.
        assert_eq!(lifted.opaque_count, 0);
        let far_return = lifted
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .find(|record| record.address == 0x1001d)
            .expect("the far return is decoded");
        assert_eq!(far_return.status, crate::ir::LiftStatus::Exact);
        assert!(matches!(
            far_return.effects.first(),
            Some(crate::ir::Effect::Write {
                destination: crate::ir::Location::SegmentBase { segment },
                ..
            }) if segment == "cs"
        ));
        let old = crate::ir::lift_function_for_schema(&graph, crate::ir::IR_SCHEMA_VERSION);
        assert_eq!(old.exact_count, 0);
        let records: Vec<_> = graph
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .collect();
        let first = records
            .iter()
            .find(|record| record.address == 0x10014)
            .unwrap();
        assert_eq!(first.size, 3, "MOV must decode with a 16-bit immediate");
        assert!(first.text.contains("ax"), "{}", first.text);
        let branch = records
            .iter()
            .find(|record| record.address == 0x1001a)
            .unwrap();
        assert!(branch.successors.contains(&0x1001c));
        assert!(branch.successors.contains(&0x1001d));
        assert!(
            records
                .iter()
                .any(|record| record.address == 0x1001d && record.flow == "return")
        );
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn dos_stack_graph_uses_new_schema_without_redefining_old_profile() {
        let mut bytes = fixture();
        // PUSH AX; POP BX; RET. Return remains opaque in both profiles.
        bytes[52..55].copy_from_slice(&[0x50, 0x5b, 0xc3]);
        let path = write_fixture("dos-stack-graph", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 16,
                max_blocks: 8,
            },
        )
        .unwrap();
        let selected =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        assert_eq!(
            selected.ir_schema,
            crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION
        );
        let lifted = crate::ir::lift_function_for_schema(&graph, selected.ir_schema);
        assert_eq!(lifted.exact_count, 3);
        assert_eq!(lifted.opaque_count, 0);
        let frozen =
            crate::decompile::profile::profile(crate::decompile::profile::X86_16_PROFILE).unwrap();
        assert_eq!(frozen.ir_schema, crate::ir::X86_16_IR_SCHEMA_VERSION);
        assert_eq!(
            crate::decompile::profile::for_graph(frozen, &graph).id,
            frozen.id
        );
        let old = crate::ir::lift_function_for_schema(&graph, frozen.ir_schema);
        assert_eq!(old.exact_count, 0);
        assert_eq!(old.opaque_count, 3);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn dos_alu_graph_selects_new_profile_and_keeps_old_stack_profile() {
        let mut bytes = fixture();
        // MOV AX,ffff; ADD AX,1; ADC AX,0; CMP AX,1; RET.
        bytes[52..65]
            .copy_from_slice(&[0xb8, 0xff, 0xff, 0x05, 1, 0, 0x15, 0, 0, 0x3d, 1, 0, 0xc3]);
        let path = write_fixture("dos-alu-graph", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 16,
                max_blocks: 8,
            },
        )
        .unwrap();
        let current =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        assert_eq!(
            current.ir_schema,
            crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION
        );
        let ir = crate::ir::lift_function_for_schema(&graph, current.ir_schema);
        assert_eq!((ir.exact_count, ir.opaque_count), (5, 0));
        let old =
            crate::decompile::profile::profile(crate::decompile::profile::X86_16_STACK_PROFILE)
                .unwrap();
        assert_eq!(old.ir_schema, crate::ir::X86_16_STACK_IR_SCHEMA_VERSION);
        assert_eq!(crate::decompile::profile::for_graph(old, &graph).id, old.id);
        let old_ir = crate::ir::lift_function_for_schema(&graph, old.ir_schema);
        assert_eq!((old_ir.exact_count, old_ir.opaque_count), (1, 4));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn dos_exchange_graph_preserves_alu_profile_replay() {
        let mut bytes = fixture();
        // MOV AL,80; CBW; CWD; XCHG AX,BX; XCHG AL,AH; RET.
        bytes[52..60].copy_from_slice(&[0xb0, 0x80, 0x98, 0x99, 0x93, 0x86, 0xc4, 0xc3]);
        let path = write_fixture("dos-exchange-graph", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 16,
                max_blocks: 8,
            },
        )
        .unwrap();
        let current =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        assert_eq!(
            current.ir_schema,
            crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION
        );
        let ir = crate::ir::lift_function_for_schema(&graph, current.ir_schema);
        assert_eq!((ir.exact_count, ir.opaque_count), (6, 0));
        let old = crate::decompile::profile::profile(crate::decompile::profile::X86_16_ALU_PROFILE)
            .unwrap();
        assert_eq!(old.ir_schema, crate::ir::X86_16_ALU_IR_SCHEMA_VERSION);
        assert_eq!(crate::decompile::profile::for_graph(old, &graph).id, old.id);
        let frozen = crate::ir::lift_function_for_schema(&graph, old.ir_schema);
        assert_eq!((frozen.exact_count, frozen.opaque_count), (1, 5));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn dos_memory_exchange_is_one_locked_effect_and_lowers_through_hir() {
        use crate::decompile::{eval, ssa_build};
        let mut bytes = fixture();
        // XCHG [1234h],AX; MOV BX,[1234h]; RET. The load observes the word
        // the exchange stored, so the trace checks both halves of the swap.
        let code = [0x87, 0x06, 0x34, 0x12, 0x8b, 0x1e, 0x34, 0x12, 0xc3];
        bytes[52..52 + code.len()].copy_from_slice(&code);
        let path = write_fixture("dos-memory-exchange", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 16,
                max_blocks: 8,
            },
        )
        .unwrap();
        let selected =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        assert_eq!(
            selected.ir_schema,
            crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION
        );
        let ir = crate::ir::lift_function_for_schema(&graph, selected.ir_schema);
        assert_eq!((ir.exact_count, ir.opaque_count), (3, 0));
        let exchange = ir
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .find(|instruction| instruction.address == 0x10014)
            .unwrap();
        assert!(matches!(
            exchange.effects.as_slice(),
            [crate::ir::Effect::X86Exchange {
                register,
                bits: 16,
                ..
            }] if register.root == "eax" && register.low_bit == 0
        ));
        // Row 125 is frozen: the same memory XCHG stays Opaque there.
        let frozen_profile = crate::decompile::profile::profile(
            crate::decompile::profile::X86_16_ENTER_GROUPED_PROFILE,
        )
        .unwrap();
        let frozen = crate::ir::lift_function_for_schema(&graph, frozen_profile.ir_schema);
        assert_eq!((frozen.exact_count, frozen.opaque_count), (2, 1));
        let options = ssa_build::BuildOptions {
            observe_all_exits: true,
            ..Default::default()
        };
        let hir = ssa_build::build(&ir, &options).unwrap().function;
        for seed in 0..16 {
            let source = eval::run_ir(&ir, seed, 16).unwrap();
            let rebuilt = eval::run_hir(&hir, seed, 16).unwrap();
            eval::check_refines(&source, &rebuilt).unwrap();
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn dos_leave_graph_preserves_exchange_profile_replay() {
        let mut bytes = fixture();
        // PUSH BP; MOV BP,SP; LEAVE; RET.
        bytes[52..57].copy_from_slice(&[0x55, 0x89, 0xe5, 0xc9, 0xc3]);
        let path = write_fixture("dos-leave-graph", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 16,
                max_blocks: 8,
            },
        )
        .unwrap();
        let selected =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        assert_eq!(
            selected.ir_schema,
            crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION
        );
        let ir = crate::ir::lift_function_for_schema(&graph, selected.ir_schema);
        assert_eq!((ir.exact_count, ir.opaque_count), (4, 0));
        let old =
            crate::decompile::profile::profile(crate::decompile::profile::X86_16_EXCHANGE_PROFILE)
                .unwrap();
        assert_eq!(old.ir_schema, crate::ir::X86_16_EXCHANGE_IR_SCHEMA_VERSION);
        let frozen = crate::ir::lift_function_for_schema(&graph, old.ir_schema);
        assert_eq!((frozen.exact_count, frozen.opaque_count), (2, 2));
        assert_eq!(crate::decompile::profile::for_graph(old, &graph).id, old.id);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn dos_near_returns_lower_to_hir_and_preserve_leave_profile() {
        use crate::decompile::{eval, ssa_build};
        for (name, code, count) in [
            ("dos-ret", &[0xc3][..], 1),
            ("dos-ret-imm", &[0xc2, 4, 0][..], 1),
            // PUSH BP; MOV BP,SP; MOV AX,ffff; ADD AX,1; LEAVE; RET.
            (
                "dos-frame-ret",
                &[0x55, 0x89, 0xe5, 0xb8, 0xff, 0xff, 0x05, 1, 0, 0xc9, 0xc3][..],
                6,
            ),
        ] {
            let mut bytes = fixture();
            bytes[52..52 + code.len()].copy_from_slice(code);
            let path = write_fixture(name, &bytes);
            let image = crate::image::Image::open(&path).unwrap();
            let graph = crate::analysis::analyze_function(
                &image,
                0x10014,
                crate::analysis::Limits {
                    max_instructions: 16,
                    max_blocks: 8,
                },
            )
            .unwrap();
            let selected =
                crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
            assert_eq!(
                selected.ir_schema,
                crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION
            );
            let ir = crate::ir::lift_function_for_schema(&graph, selected.ir_schema);
            assert_eq!((ir.exact_count, ir.opaque_count), (count, 0));
            let old =
                crate::decompile::profile::profile(crate::decompile::profile::X86_16_LEAVE_PROFILE)
                    .unwrap();
            assert_eq!(old.ir_schema, crate::ir::X86_16_LEAVE_IR_SCHEMA_VERSION);
            let frozen = crate::ir::lift_function_for_schema(&graph, old.ir_schema);
            assert_eq!((frozen.exact_count, frozen.opaque_count), (count - 1, 1));
            let options = ssa_build::BuildOptions {
                observe_all_exits: true,
                ..Default::default()
            };
            let hir = ssa_build::build(&ir, &options).unwrap().function;
            for seed in 0..16 {
                let source = eval::run_ir(&ir, seed, 16).unwrap();
                let rebuilt = eval::run_hir(&hir, seed, 16).unwrap();
                eval::check_refines(&source, &rebuilt).unwrap();
            }
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn dos_extending_moves_lower_to_hir_and_preserve_return_profile() {
        use crate::decompile::{eval, ssa_build};
        for (name, code) in [
            (
                "dos-extend-register",
                &[0xb4, 0x80, 0x0f, 0xbe, 0xc4, 0x66, 0x0f, 0xb7, 0xd0, 0xc3][..],
            ),
            (
                "dos-extend-memory",
                &[0x0f, 0xbe, 0x46, 0xfe, 0x26, 0x0f, 0xb6, 0x00, 0xc3][..],
            ),
        ] {
            let mut bytes = fixture();
            bytes[52..52 + code.len()].copy_from_slice(code);
            let path = write_fixture(name, &bytes);
            let image = crate::image::Image::open(&path).unwrap();
            let graph = crate::analysis::analyze_function(
                &image,
                0x10014,
                crate::analysis::Limits {
                    max_instructions: 16,
                    max_blocks: 8,
                },
            )
            .unwrap();
            let selected =
                crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
            assert_eq!(
                selected.ir_schema,
                crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION
            );
            let ir = crate::ir::lift_function_for_schema(&graph, selected.ir_schema);
            assert_eq!(ir.opaque_count, 0);
            assert!(ir.exact_count >= 3);
            let old = crate::decompile::profile::profile(
                crate::decompile::profile::X86_16_RETURN_PROFILE,
            )
            .unwrap();
            assert_eq!(old.ir_schema, crate::ir::X86_16_RETURN_IR_SCHEMA_VERSION);
            assert_eq!(crate::decompile::profile::for_graph(old, &graph).id, old.id);
            let frozen = crate::ir::lift_function_for_schema(&graph, old.ir_schema);
            assert_eq!(frozen.opaque_count, 2);
            let options = ssa_build::BuildOptions {
                observe_all_exits: true,
                ..Default::default()
            };
            let hir = ssa_build::build(&ir, &options).unwrap().function;
            for seed in 0..32 {
                let source = eval::run_ir(&ir, seed, 16).unwrap();
                let rebuilt = eval::run_hir(&hir, seed, 16).unwrap();
                eval::check_refines(&source, &rebuilt).unwrap();
            }
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn dos_lea_lowers_offset_only_and_preserves_extension_profile_replay() {
        use crate::decompile::{eval, ssa_build};
        let mut bytes = fixture();
        // LEA AX,[BX+SI+4]; LEA DX,[1234h]; RET.
        let code = [0x8d, 0x40, 0x04, 0x8d, 0x16, 0x34, 0x12, 0xc3];
        bytes[52..52 + code.len()].copy_from_slice(&code);
        let path = write_fixture("dos-lea-graph", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 16,
                max_blocks: 8,
            },
        )
        .unwrap();
        let selected =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        assert_eq!(
            selected.ir_schema,
            crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION
        );
        let ir = crate::ir::lift_function_for_schema(&graph, selected.ir_schema);
        assert_eq!((ir.exact_count, ir.opaque_count), (3, 0));
        // The lifted word is the offset alone: no segment base is read.
        let lea = ir
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .find(|instruction| instruction.address == 0x10014)
            .unwrap();
        assert!(matches!(
            lea.effects.as_slice(),
            [crate::ir::Effect::Write {
                value: crate::ir::Value::Address { address, .. },
                ..
            }] if address.segment.is_none() && address.linear_bits.is_none()
        ));

        // The extension profile stays frozen at schema 67 and keeps LEA
        // opaque, while the return is lifted as before.
        let old =
            crate::decompile::profile::profile(crate::decompile::profile::X86_16_EXTEND_PROFILE)
                .unwrap();
        assert_eq!(old.ir_schema, crate::ir::X86_16_EXTEND_IR_SCHEMA_VERSION);
        assert_eq!(crate::decompile::profile::for_graph(old, &graph).id, old.id);
        let frozen = crate::ir::lift_function_for_schema(&graph, old.ir_schema);
        assert_eq!((frozen.exact_count, frozen.opaque_count), (1, 2));

        let options = ssa_build::BuildOptions {
            observe_all_exits: true,
            ..Default::default()
        };
        let hir = ssa_build::build(&ir, &options).unwrap().function;
        for seed in 0..32 {
            let source = eval::run_ir(&ir, seed, 16).unwrap();
            let rebuilt = eval::run_hir(&hir, seed, 16).unwrap();
            eval::check_refines(&source, &rebuilt).unwrap();
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn dos_graph_resolves_a_relocated_far_call() {
        let mut bytes = fixture();
        // call 0005:0000; retf. The relocation patches the selector to 1005.
        bytes[52..58].copy_from_slice(&[0x9a, 0x00, 0x00, 0x05, 0x00, 0xcb]);
        bytes[0x1c..0x1e].copy_from_slice(&0x17_u16.to_le_bytes());
        bytes[0x1e..0x20].copy_from_slice(&0_u16.to_le_bytes());
        let path = write_fixture("dos-far-graph", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 16,
                max_blocks: 8,
            },
        )
        .unwrap();
        assert_eq!(graph.call_targets, vec![0x10050]);
        assert!(
            graph
                .blocks
                .iter()
                .flat_map(|block| &block.instructions)
                .any(|record| record.address == 0x10019 && record.flow == "return")
        );
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn dos_segment_moves_lower_to_hir_and_preserve_lea_profile_replay() {
        use crate::decompile::{eval, ssa_build};
        let mut bytes = fixture();
        // MOV DS,AX; MOV ES,BX; RET.
        let code = [0x8e, 0xd8, 0x8e, 0xc3, 0xc3];
        bytes[52..52 + code.len()].copy_from_slice(&code);
        let path = write_fixture("dos-segment-graph", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 16,
                max_blocks: 8,
            },
        )
        .unwrap();
        let selected =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        assert_eq!(
            selected.ir_schema,
            crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION
        );
        let ir = crate::ir::lift_function_for_schema(&graph, selected.ir_schema);
        assert_eq!((ir.exact_count, ir.opaque_count), (3, 0));
        // ia.sinc:4018 writes the selector; the tree's base is that selector
        // shifted left four (x86-16-real.pspec's segmentop).
        let move_ds = ir
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .find(|instruction| instruction.address == 0x10014)
            .unwrap();
        assert!(matches!(
            move_ds.effects.as_slice(),
            [crate::ir::Effect::Write {
                destination: crate::ir::Location::SegmentBase { segment },
                value: crate::ir::Value::Binary {
                    op: crate::ir::BinaryOp::ShiftLeft,
                    ..
                },
                zero_extend_upper: false,
            }] if segment == "ds"
        ));

        // The LEA profile stays frozen at schema 68: the same transfer is
        // opaque there while the return keeps its schema-66 interpretation.
        let old = crate::decompile::profile::profile(crate::decompile::profile::X86_16_LEA_PROFILE)
            .unwrap();
        assert_eq!(old.ir_schema, crate::ir::X86_16_LEA_IR_SCHEMA_VERSION);
        assert_eq!(crate::decompile::profile::for_graph(old, &graph).id, old.id);
        let frozen = crate::ir::lift_function_for_schema(&graph, old.ir_schema);
        assert_eq!((frozen.exact_count, frozen.opaque_count), (1, 2));

        let options = ssa_build::BuildOptions {
            observe_all_exits: true,
            ..Default::default()
        };
        let hir = ssa_build::build(&ir, &options).unwrap().function;
        for seed in 0..32 {
            let source = eval::run_ir(&ir, seed, 16).unwrap();
            let rebuilt = eval::run_hir(&hir, seed, 16).unwrap();
            eval::check_refines(&source, &rebuilt).unwrap();
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn dos_frames_report_ss_sp_stack_accesses() {
        // PUSH BP; MOV BP,SP; SUB SP,8; MOV AX,[BP-2]; MOV BX,[BP+6]; RET.
        // ia.sinc:1119-1135 gives the BP forms SS, and the copy of SP in BP
        // keeps the frame fixed while SP moves.
        let mut bytes = fixture();
        let code = [
            0x55, 0x89, 0xe5, 0x83, 0xec, 0x08, 0x8b, 0x46, 0xfe, 0x8b, 0x5e, 0x06, 0xc3,
        ];
        bytes[52..52 + code.len()].copy_from_slice(&code);
        let path = write_fixture("dos-stack-accesses", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 16,
                max_blocks: 8,
            },
        )
        .unwrap();
        let profile =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        let ir = crate::ir::lift_function_for_schema(&graph, profile.ir_schema);
        assert_eq!(ir.opaque_count, 0);
        let ssa = crate::ssa::build_ssa(&ir);
        let rendered = crate::decompile::render(&ir, &ssa);
        let accesses: Vec<_> = rendered
            .lines
            .iter()
            .flat_map(|line| &line.stack_accesses)
            .map(|access| {
                (
                    access.kind,
                    access.entry_register,
                    access.displacement,
                    access.width_bits,
                )
            })
            .collect();
        assert_eq!(
            accesses,
            vec![
                // PUSH BP stores the word at the entry SP minus two.
                (
                    crate::decompile::StackAccessKind::Write,
                    crate::decompile::StackRegister::Esp16,
                    -2,
                    16
                ),
                // [BP-2]: BP is the post-push SP, so the local sits at -4.
                (
                    crate::decompile::StackAccessKind::Read,
                    crate::decompile::StackRegister::Esp16,
                    -4,
                    16
                ),
                // [BP+6] is the caller's second word, at entry SP plus four.
                (
                    crate::decompile::StackAccessKind::Read,
                    crate::decompile::StackRegister::Esp16,
                    4,
                    16
                ),
                // SUB SP,8 moved the pointer; RET reads at entry SP minus ten.
                (
                    crate::decompile::StackAccessKind::Read,
                    crate::decompile::StackRegister::Esp16,
                    -10,
                    16
                ),
            ]
        );

        // Replay: the LEA schema predates SS:SP recovery, so the same graph
        // reports no stack access at all.
        let frozen =
            crate::decompile::profile::profile(crate::decompile::profile::X86_16_LEA_PROFILE)
                .unwrap();
        assert_eq!(frozen.ir_schema, crate::ir::X86_16_LEA_IR_SCHEMA_VERSION);
        let frozen_ir = crate::ir::lift_function_for_schema(&graph, frozen.ir_schema);
        let frozen_ssa = crate::ssa::build_ssa(&frozen_ir);
        let frozen_render = crate::decompile::render(&frozen_ir, &frozen_ssa);
        assert!(
            frozen_render
                .lines
                .iter()
                .all(|line| line.stack_accesses.is_empty())
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn dos_near_calls_push_the_return_offset_and_still_render() {
        // CALL 0x1001c (E8 05 00); RET; NOP NOP NOP; RET at 0x1001c.
        let mut bytes = fixture();
        let code = [0xe8, 0x05, 0x00, 0xc3, 0x90, 0x90, 0x90, 0xc3];
        bytes[52..52 + code.len()].copy_from_slice(&code);
        let path = write_fixture("dos-near-call", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 16,
                max_blocks: 8,
            },
        )
        .unwrap();
        let profile =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        assert_eq!(
            profile.ir_schema,
            crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION
        );
        let ir = crate::ir::lift_function_for_schema(&graph, profile.ir_schema);
        let call = ir
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .find(|instruction| instruction.address == 0x10014)
            .unwrap();
        // ia.sinc:2913: `push22(&:2 inst_next)` runs before the transfer, so
        // the pushed word is the 16-bit offset of the next instruction.
        let [
            crate::ir::Effect::Write {
                destination: crate::ir::Location::Memory { address, bits: 16 },
                value:
                    crate::ir::Value::Constant {
                        value: 0x17,
                        bits: 16,
                    },
                ..
            },
            crate::ir::Effect::Write {
                destination: crate::ir::Location::Register { slice },
                ..
            },
            crate::ir::Effect::Call { .. },
            crate::ir::Effect::Opaque { .. },
        ] = call.effects.as_slice()
        else {
            panic!("unexpected call effects {:?}", call.effects);
        };
        assert_eq!(
            (address.segment.as_deref(), address.displacement),
            (Some("ss"), -2)
        );
        assert_eq!((slice.root.as_str(), slice.bits), ("esp", 16));

        // The stack pass reports the pushed return address, and the SSA and
        // the renderer still accept the shape.
        let ssa = crate::ssa::build_ssa(&ir);
        let rendered = crate::decompile::render(&ir, &ssa);
        let pushed: Vec<_> = rendered
            .lines
            .iter()
            .flat_map(|line| &line.stack_accesses)
            .filter(|access| {
                access.kind == crate::decompile::StackAccessKind::Write && access.displacement == -2
            })
            .collect();
        assert_eq!(pushed.len(), 1);
        assert_eq!(
            pushed[0].entry_register,
            crate::decompile::StackRegister::Esp16
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn dos_one_operand_divide_renders_with_its_named_pair() {
        // MOV DX,0; MOV AX,10; MOV BX,3; DIV BX; RET at 0x10014.
        let mut bytes = fixture();
        let code = [
            0xba, 0x00, 0x00, 0xb8, 0x0a, 0x00, 0xbb, 0x03, 0x00, 0xf7, 0xf3, 0xc3,
        ];
        bytes[52..52 + code.len()].copy_from_slice(&code);
        let path = write_fixture("dos-divide-render", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 16,
                max_blocks: 8,
            },
        )
        .unwrap();
        let profile =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        assert_eq!(
            profile.ir_schema,
            crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION
        );
        let ir = crate::ir::lift_function_for_schema(&graph, profile.ir_schema);
        let ssa = crate::ssa::build_ssa(&ir);
        assert_eq!(ssa.status, crate::ssa::SsaStatus::Complete);
        assert!(ssa.issues.is_empty(), "{:?}", ssa.issues);
        let rendered = crate::decompile::render(&ir, &ssa);
        let text = rendered
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join(
                "
",
            );
        assert!(text.contains("x86_divideU16"), "text = {text:?}");
        assert!(!text.contains("x86_divideU16(rax"), "text = {text:?}");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn dos_far_calls_and_far_loads_reach_the_ssa_and_still_render() {
        // CALL FAR 1000h:1554h; RETF -- the frame pushes the old CS selector
        // above the return offset, exactly the pair RETF pops.
        let mut bytes = fixture();
        let code = [0x9a, 0x54, 0x15, 0x00, 0x10, 0xcb];
        bytes[52..52 + code.len()].copy_from_slice(&code);
        let path = write_fixture("dos-far-call", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 16,
                max_blocks: 8,
            },
        )
        .unwrap();
        let profile =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        assert_eq!(
            profile.ir_schema,
            crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION
        );
        let ir = crate::ir::lift_function_for_schema(&graph, profile.ir_schema);
        assert_eq!(ir.opaque_count, 0, "the far call is lifted");
        let call = ir
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .find(|instruction| instruction.address == 0x10014)
            .expect("the far call is lifted");
        assert_eq!(call.status, crate::ir::LiftStatus::Partial);
        let ssa = crate::ssa::build_ssa(&ir);
        assert_eq!(ssa.status, crate::ssa::SsaStatus::Partial);
        // The only issues are the partial lift and the unmodeled callee, not
        // the frame itself.
        assert!(
            ssa.issues.iter().all(|issue| matches!(
                issue,
                crate::ssa::SsaIssue::UnmodeledInstruction { .. }
                    | crate::ssa::SsaIssue::SourcePartial { .. }
            )),
            "{:?}",
            ssa.issues
        );
        let rendered = crate::decompile::render(&ir, &ssa);
        let text = rendered
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join(
                "
",
            );
        // Both frame words: the CS selector and the return offset.
        assert_eq!(text.matches("store16(").count(), 2, "text = {text:?}");
        assert!(text.contains(">> u64(0x4)"), "text = {text:?}");
        std::fs::remove_file(path).unwrap();

        // LDS DX,ES:[25Eh]; RET -- the register takes the offset word and DS
        // the selector after it.
        let code = [0x26, 0xc5, 0x16, 0x5e, 0x02, 0xc3];
        bytes[52..52 + code.len()].copy_from_slice(&code);
        let path = write_fixture("dos-far-load", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 16,
                max_blocks: 8,
            },
        )
        .unwrap();
        let profile =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        let ir = crate::ir::lift_function_for_schema(&graph, profile.ir_schema);
        assert_eq!(ir.opaque_count, 0, "the far load is lifted");
        let ssa = crate::ssa::build_ssa(&ir);
        assert_eq!(ssa.status, crate::ssa::SsaStatus::Complete);
        assert!(ssa.issues.is_empty(), "{:?}", ssa.issues);
        let rendered = crate::decompile::render(&ir, &ssa);
        let text = rendered
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join(
                "
",
            );
        // The offset and selector are halves of one dword at the ES effective
        // offset the operand names: both uses render that same 25Eh read and
        // neither walks to the next offset for a second word.
        assert_eq!(text.matches("wrap16(0x25e)").count(), 2, "text = {text:?}");
        assert!(text.contains("load32(d6"), "text = {text:?}");
        assert!(!text.contains("wrap16(0x260)"), "text = {text:?}");
        assert!(text.contains(">> u32(0x10)"), "text = {text:?}");
        assert!(text.contains("segment_base_ds("), "text = {text:?}");
        std::fs::remove_file(path).unwrap();
    }

    /// Schema 100: `ia.sinc:3781` `:JMPF ptr1616` publishes the `CS = j16`
    /// state and branches to the flat `j16*0x10 + imm16` target. Here
    /// `jmp 1000h:0019h` reaches the `ret` at 10019h.
    #[test]
    fn dos_direct_far_jumps_publish_cs_and_reach_the_ssa() {
        let mut bytes = fixture();
        let code = [0xea, 0x19, 0x00, 0x00, 0x10, 0xc3];
        bytes[52..52 + code.len()].copy_from_slice(&code);
        let path = write_fixture("dos-direct-far-jump", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 16,
                max_blocks: 8,
            },
        )
        .unwrap();
        let profile =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        assert_eq!(
            profile.ir_schema,
            crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION
        );
        let ir = crate::ir::lift_function_for_schema(&graph, profile.ir_schema);
        let jump = ir
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .find(|instruction| instruction.address == 0x10014)
            .expect("the direct far jump is lifted");
        assert_eq!(jump.status, crate::ir::LiftStatus::Exact);
        let [
            crate::ir::Effect::Write {
                destination: crate::ir::Location::SegmentBase { segment },
                ..
            },
            crate::ir::Effect::Branch {
                target: crate::ir::ControlTarget::Direct { address },
                condition: None,
            },
        ] = jump.effects.as_slice()
        else {
            panic!("unexpected direct far jump {:?}", jump.effects);
        };
        assert_eq!(segment, "cs");
        assert_eq!(*address, 0x10019);
        assert_eq!(ir.opaque_count, 0);
        let ssa = crate::ssa::build_ssa(&ir);
        assert_eq!(ssa.status, crate::ssa::SsaStatus::Complete);
        assert!(ssa.issues.is_empty(), "{:?}", ssa.issues);
        let rendered = crate::decompile::render(&ir, &ssa);
        let text = rendered
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains("segment_base_cs("), "text = {text:?}");
        assert!(text.contains("0x1000"), "text = {text:?}");
        assert!(text.contains("return"), "text = {text:?}");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn dos_nested_enter_preserves_old_replay_and_rejects_unmodeled_overlap() {
        // ENTER 8,2; LEAVE; RET -- `ia.sinc:3447` saves BP, copies one word of
        // the caller's frame chain down, pushes the frame word and allocates.
        let mut bytes = fixture();
        let code = [0xc8, 0x08, 0x00, 0x02, 0xc9, 0xc3];
        bytes[52..52 + code.len()].copy_from_slice(&code);
        let path = write_fixture("dos-enter-frames", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 16,
                max_blocks: 8,
            },
        )
        .unwrap();
        let profile =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        assert_eq!(
            profile.ir_schema,
            crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION
        );
        // The frozen schema102 must still reject the ungrouped frame.
        let current = crate::ir::lift_function_for_schema(
            &graph,
            crate::ir::X86_16_ENTER_FRAMES_OVERLAP_IR_SCHEMA_VERSION,
        );
        let grouped = crate::ir::lift_function_for_schema(&graph, profile.ir_schema);
        assert_eq!(grouped.opaque_count, 0);
        assert!(matches!(
            grouped.blocks[0].instructions[0].effects.as_slice(),
            [crate::ir::Effect::X86EnterFrame { frames: 2, .. }]
        ));
        // Ghidra's sequential stores may feed later reads; the linear effect
        // list cannot represent that. Never report the simultaneous copy Exact.
        assert_eq!(current.opaque_count, 1);
        let enter = &current.blocks[0].instructions[0];
        assert_eq!(enter.status, crate::ir::LiftStatus::Opaque);
        assert!(
            matches!(enter.effects.as_slice(), [crate::ir::Effect::Opaque { reason }]
            if reason.contains("overlap"))
        );
        // Frozen schema 101 must still replay its original three stores.
        let ir = crate::ir::lift_function_for_schema(
            &graph,
            crate::ir::X86_16_STRING_SEGMENT_IR_SCHEMA_VERSION,
        );
        assert_eq!(
            ir.opaque_count, 0,
            "the old nested ENTER replay is unchanged"
        );
        let enter = ir
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .find(|instruction| instruction.address == 0x10014)
            .expect("the nested ENTER is lifted");
        // The saved BP, the copied frame word and the frame word itself.
        assert_eq!(enter.effects.len(), 5, "{:?}", enter.effects);
        let ssa = crate::ssa::build_ssa(&ir);
        assert!(
            ssa.issues.iter().all(|issue| matches!(
                issue,
                crate::ssa::SsaIssue::UnmodeledInstruction { .. }
                    | crate::ssa::SsaIssue::SourcePartial { .. }
            )),
            "{:?}",
            ssa.issues
        );
        let rendered = crate::decompile::render(&ir, &ssa);
        let text = rendered
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join(
                "
",
            );
        assert_eq!(text.matches("store16(").count(), 3, "text = {text:?}");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn dos_ah_flag_forms_reach_the_ssa_and_still_render() {
        // LAHF; SAHF; RET -- `ia.sinc:3798` packs the five flags into AH,
        // `ia.sinc:4676` loads them back and preserves OF.
        let mut bytes = fixture();
        let code = [0x9f, 0x9e, 0xc3];
        bytes[52..52 + code.len()].copy_from_slice(&code);
        let path = write_fixture("dos-ah-flags", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 16,
                max_blocks: 8,
            },
        )
        .unwrap();
        let profile =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        assert_eq!(
            profile.ir_schema,
            crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION
        );
        let ir = crate::ir::lift_function_for_schema(&graph, profile.ir_schema);
        assert_eq!(ir.opaque_count, 0, "LAHF and SAHF are lifted");
        let ssa = crate::ssa::build_ssa(&ir);
        assert!(
            ssa.issues.iter().all(|issue| matches!(
                issue,
                crate::ssa::SsaIssue::UnmodeledInstruction { .. }
                    | crate::ssa::SsaIssue::SourcePartial { .. }
            )),
            "{:?}",
            ssa.issues
        );
        // LAHF writes the accumulator root and reads the flags; SAHF writes
        // the flags from the same byte.
        let lahf = ssa
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .find(|instruction| instruction.address == 0x10014)
            .expect("LAHF is lifted");
        let writes = &lahf.effects[0].writes;
        assert_eq!(writes.len(), 1);
        assert_eq!(
            ssa.definitions[writes[0] as usize].variable,
            crate::ssa::Variable::Register { root: "eax".into() }
        );
        let rendered = crate::decompile::render(&ir, &ssa);
        let text = rendered
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join(
                "
",
            );
        let packed: Vec<_> = text
            .lines()
            .filter(|line| line.contains("insert_bits(") && line.contains("x86_lahf("))
            .collect();
        assert_eq!(packed.len(), 1, "text = {text:?}");
        assert!(packed[0].contains(", 8, 8, x86_lahf("), "text = {text:?}");
        // SAHF is the flag rule over the same byte, so it names the store in
        // the flag vocabulary rather than an assignment to AH.
        assert!(text.contains("x86_sahf_flags("), "text = {text:?}");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn dos_rotates_and_translate_reach_the_ssa_and_still_render() {
        // ROL AX,1; ROR AL,1; RCL AX,1; RCR AL,1; XLAT; RET -- ia.sinc:4645,
        // :4660, :4468, :4526 and :5235.
        let mut bytes = fixture();
        let code = [0xd1, 0xc0, 0xd0, 0xc8, 0xd1, 0xd0, 0xd0, 0xd8, 0xd7, 0xc3];
        bytes[52..52 + code.len()].copy_from_slice(&code);
        let path = write_fixture("dos-rotates-translate", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 16,
                max_blocks: 8,
            },
        )
        .unwrap();
        let profile =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        assert_eq!(
            profile.ir_schema,
            crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION
        );
        let ir = crate::ir::lift_function_for_schema(&graph, profile.ir_schema);
        assert_eq!(ir.opaque_count, 0, "the rotates and XLAT are lifted");
        // Schema 93, the previous row, lifts only the RET.
        let old = crate::ir::lift_function_for_schema(
            &graph,
            crate::ir::X86_16_ENTER_FRAMES_IR_SCHEMA_VERSION,
        );
        assert_eq!((old.exact_count, old.opaque_count), (1, 5));

        let ssa = crate::ssa::build_ssa(&ir);
        assert!(
            ssa.issues.iter().all(|issue| matches!(
                issue,
                crate::ssa::SsaIssue::UnmodeledInstruction { .. }
                    | crate::ssa::SsaIssue::SourcePartial { .. }
            )),
            "{:?}",
            ssa.issues
        );
        // XLAT writes the AL slice of the accumulator from memory, so its one
        // effect reads tracked memory and writes the register root.
        let xlat = ssa
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .find(|instruction| instruction.address == 0x1001c)
            .expect("XLAT is lifted");
        let effect = &xlat.effects[0];
        assert_eq!(effect.writes.len(), 1);
        assert_eq!(
            ssa.definitions[effect.writes[0] as usize].variable,
            crate::ssa::Variable::Register { root: "eax".into() }
        );
        assert!(
            effect.reads.iter().any(
                |read| ssa.definitions[*read as usize].variable == crate::ssa::Variable::Memory
            ),
            "{:?}",
            effect.reads
        );

        let rendered = crate::decompile::render(&ir, &ssa);
        let text = rendered
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        // The plain rotates share the x86 rotate flag rule; the carry rotates
        // name their own intrinsic over the CF:dest ring.
        for expected in [
            "x86_rotate_flags(16, RotateLeft",
            "x86_rotate_flags(8, RotateRight",
            // New schema names the preserved-OF semantics explicitly.
            ") = x86_rcl16_ghidra(",
            ") = x86_rcr8_ghidra(",
            "load8(",
            "wrap16(",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in:\n{text}");
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn dos_multi_bit_carry_rotates_reach_schema_100() {
        // RCL AX,CL; RCR AL,9; RCL AX,18; RET. Ghidra's rcl8/rcl16/rcr8/rcr16
        // reduce the count modulo 9 or 17 and preserve OF unless it is one.
        let mut bytes = fixture();
        let code = [0xd3, 0xd0, 0xc0, 0xd8, 0x09, 0xc1, 0xd0, 0x12, 0xc3];
        bytes[52..52 + code.len()].copy_from_slice(&code);
        let path = write_fixture("dos-carry-rotates-multi", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 16,
                max_blocks: 8,
            },
        )
        .unwrap();
        let profile =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        assert_eq!(
            profile.ir_schema,
            crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION
        );
        let ir = crate::ir::lift_function_for_schema(&graph, profile.ir_schema);
        assert_eq!(ir.opaque_count, 0, "the three carry rotates lift");
        // Schema 98 keeps all three multi-bit carry rotates opaque and lifts
        // only the RET.
        let previous =
            crate::ir::lift_function_for_schema(&graph, crate::ir::X86_16_SYSTEM_IR_SCHEMA_VERSION);
        assert_eq!((previous.exact_count, previous.opaque_count), (1, 3));

        let carries: Vec<_> = ir
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .flat_map(|instruction| &instruction.effects)
            .filter(|effect| {
                matches!(
                    effect,
                    crate::ir::Effect::X86RotateCarry {
                        semantics: crate::ir::X86RotateCarrySemantics::Ghidra,
                        ..
                    }
                )
            })
            .collect();
        assert_eq!(carries.len(), 3, "{:?}", ir.blocks);

        let ssa = crate::ssa::build_ssa(&ir);
        assert!(
            ssa.issues.iter().all(|issue| matches!(
                issue,
                crate::ssa::SsaIssue::UnmodeledInstruction { .. }
                    | crate::ssa::SsaIssue::SourcePartial { .. }
            )),
            "{:?}",
            ssa.issues
        );
        let rendered = crate::decompile::render(&ir, &ssa);
        let text = rendered
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        // Distinct names preserve the old intrinsic's frozen flag behavior.
        for expected in [") = x86_rcl16_ghidra(", ") = x86_rcr8_ghidra("] {
            assert!(text.contains(expected), "missing {expected:?} in:\n{text}");
        }

        // A memory destination whose reduced count may be zero stays opaque:
        // this IR has no conditional write.
        for (name, form) in [
            ("dos-rcl-mem-zero", &[0xc0, 0x17, 0x09, 0xc3][..]), // rcl word ptr [bx], 9
            ("dos-rcl-mem-cl", &[0xd3, 0x17, 0xc3][..]),         // rcl word ptr [bx], cl
        ] {
            let mut bytes = fixture();
            bytes[52..52 + form.len()].copy_from_slice(form);
            let path = write_fixture(name, &bytes);
            let image = crate::image::Image::open(&path).unwrap();
            let graph = crate::analysis::analyze_function(
                &image,
                0x10014,
                crate::analysis::Limits {
                    max_instructions: 16,
                    max_blocks: 8,
                },
            )
            .unwrap();
            let ir = crate::ir::lift_function_for_schema(
                &graph,
                crate::ir::X86_16_ENTER_FRAMES_OVERLAP_IR_SCHEMA_VERSION,
            );
            assert_eq!((ir.exact_count, ir.opaque_count), (1, 1), "{name}");
            std::fs::remove_file(path).unwrap();
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn dos_decimal_adjust_reaches_the_ssa_and_still_renders() {
        // DAA; DAS; AAA; AAS; AAM 0Ah; AAD 0Ah; RET -- ia.sinc:3239, :3247,
        // :2495, :2503, :2491 and :2487.
        let mut bytes = fixture();
        let code = [0x27, 0x2f, 0x37, 0x3f, 0xd4, 0x0a, 0xd5, 0x0a, 0xc3];
        bytes[52..52 + code.len()].copy_from_slice(&code);
        let path = write_fixture("dos-decimal-adjust", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 16,
                max_blocks: 8,
            },
        )
        .unwrap();
        let profile =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        assert_eq!(
            profile.ir_schema,
            crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION
        );
        let ir = crate::ir::lift_function_for_schema(&graph, profile.ir_schema);
        assert_eq!(ir.opaque_count, 0, "the decimal forms are lifted");
        // Schema 95, the previous row, lifts only the RET.
        let old = crate::ir::lift_function_for_schema(
            &graph,
            crate::ir::X86_16_ROTATE_MULTI_IR_SCHEMA_VERSION,
        );
        assert_eq!((old.exact_count, old.opaque_count), (1, 6));

        let ssa = crate::ssa::build_ssa(&ir);
        for (address, name) in [
            (0x10014, "daa"),
            (0x10015, "das"),
            (0x10016, "aaa"),
            (0x10017, "aas"),
            (0x10018, "aam"),
            (0x1001a, "aad"),
        ] {
            let instruction = ssa
                .blocks
                .iter()
                .flat_map(|block| &block.instructions)
                .find(|instruction| instruction.address == address)
                .unwrap_or_else(|| panic!("{name} is lifted"));
            let effect = &instruction.effects[0];
            assert_eq!(effect.writes.len(), 2, "{name}: {effect:?}");
            let written = |index: usize| &ssa.definitions[effect.writes[index] as usize].variable;
            assert_eq!(
                written(0),
                &crate::ssa::Variable::Register { root: "eax".into() },
                "{name}"
            );
            assert_eq!(written(1), &crate::ssa::Variable::Flags, "{name}");
        }

        let rendered = crate::decompile::render(&ir, &ssa);
        let text = rendered
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        for expected in [
            "x86_daa(", "x86_das(", "x86_aaa(", "x86_aas(", "x86_aam(", "x86_aad(", "u8(0xa)",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in:\n{text}");
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn dos_iret_and_indirect_jumps_reach_the_newest_schema() {
        // IRET (`ia.sinc:3728`), JMP AX (`:3773`) and JMPF [0] (`:3783`).
        // Each graph is one terminal instruction, so its schema selection and
        // replay are visible without unreachable successors.
        for (name, code) in [
            ("dos-iret", [0xcf, 0, 0, 0].as_slice()),
            ("dos-near-jmp", [0xff, 0xe0, 0, 0].as_slice()),
            ("dos-far-jmp", [0xff, 0x2e, 0, 0].as_slice()),
        ] {
            let mut bytes = fixture();
            bytes[52..52 + code.len()].copy_from_slice(code);
            let path = write_fixture(name, &bytes);
            let image = crate::image::Image::open(&path).unwrap();
            let graph = crate::analysis::analyze_function(
                &image,
                0x10014,
                crate::analysis::Limits {
                    max_instructions: 16,
                    max_blocks: 8,
                },
            )
            .unwrap();
            let profile =
                crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
            assert_eq!(
                profile.ir_schema,
                crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION,
                "{name}"
            );
            let ir = crate::ir::lift_function_for_schema(&graph, profile.ir_schema);
            assert_eq!((ir.exact_count, ir.opaque_count), (1, 0), "{name}");
            // Schema 97 lifts the same three instructions, so a v129 replay
            // keeps their shape.
            let previous = crate::ir::lift_function_for_schema(
                &graph,
                crate::ir::X86_16_IRET_JUMP_IR_SCHEMA_VERSION,
            );
            assert_eq!(
                (previous.exact_count, previous.opaque_count),
                (1, 0),
                "{name}"
            );
            // The frozen schema 96 keeps all three opaque for replay.
            let old = crate::ir::lift_function_for_schema(
                &graph,
                crate::ir::X86_16_DECIMAL_IR_SCHEMA_VERSION,
            );
            assert_eq!(old.opaque_count, 1, "{name}");
            let ssa = crate::ssa::build_ssa(&ir);
            if name == "dos-iret" {
                let writes: Vec<_> = ssa
                    .blocks
                    .iter()
                    .flat_map(|b| &b.instructions)
                    .flat_map(|i| &i.effects)
                    .flat_map(|e| &e.writes)
                    .map(|id| &ssa.definitions[*id as usize].variable)
                    .collect();
                assert!(writes.contains(&&crate::ssa::Variable::Register {
                    root: "flags".into()
                }));
                assert!(!writes.contains(&&crate::ssa::Variable::Flags));
                assert!(!writes.contains(&&crate::ssa::Variable::DirectionFlag));
                assert!(
                    !writes
                        .iter()
                        .any(|v| matches!(v, crate::ssa::Variable::X86ControlFlag { .. }))
                );
            }
            let rendered = crate::decompile::render(&ir, &ssa);
            assert!(!rendered.lines.is_empty(), "{name}");
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn dos_halt_keeps_ghidras_self_branch_in_rendering() {
        let mut bytes = fixture();
        bytes[52] = 0xf4;
        let path = write_fixture("dos-halt-loop", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 16,
                max_blocks: 8,
            },
        )
        .unwrap();
        let ir = crate::ir::lift_function_for_schema(
            &graph,
            crate::ir::X86_16_ENTER_FRAMES_OVERLAP_IR_SCHEMA_VERSION,
        );
        assert_eq!((ir.exact_count, ir.opaque_count), (1, 0));
        let ssa = crate::ssa::build_ssa(&ir);
        let rendered = crate::decompile::render(&ir, &ssa);
        let text = rendered
            .lines
            .iter()
            .map(|l| l.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            text.contains("goto"),
            "HLT must keep Ghidra's self-branch: {text}"
        );
        assert!(!text.contains("unknown_successor"), "{text}");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn dos_wait_and_fixed_vector_interrupts_reach_schema_100() {
        // WAIT (`ia.sinc:5165`) followed by INT3 (`:3702`) or INT1 (`:3701`).
        // The DOS analysis has no fall-through after a fixed trap, so each
        // graph is exactly the two instructions.
        for (name, code) in [
            ("dos-wait-int3", [0x9b, 0xcc, 0, 0]),
            ("dos-wait-int1", [0x9b, 0xf1, 0, 0]),
        ] {
            let mut bytes = fixture();
            bytes[52..52 + code.len()].copy_from_slice(&code);
            let path = write_fixture(name, &bytes);
            let image = crate::image::Image::open(&path).unwrap();
            let graph = crate::analysis::analyze_function(
                &image,
                0x10014,
                crate::analysis::Limits {
                    max_instructions: 16,
                    max_blocks: 8,
                },
            )
            .unwrap();
            let profile =
                crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
            assert_eq!(
                profile.ir_schema,
                crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION,
                "{name}"
            );
            let ir = crate::ir::lift_function_for_schema(&graph, profile.ir_schema);
            assert_eq!(
                (ir.exact_count, ir.partial_count, ir.opaque_count),
                // WAIT is exact; Ghidra swi is unresolved, not a guessed IVT load.
                (1, 0, 1),
                "{name}"
            );
            // A v129 plan requests row 119, and `for_graph` keeps it instead
            // of upgrading the plan to the newest DOS row.
            let frozen = crate::decompile::profile::profile(
                crate::decompile::profile::X86_16_IRET_JUMP_PROFILE,
            )
            .unwrap();
            let replay = crate::decompile::profile::for_graph(frozen, &graph);
            assert_eq!(
                replay.id,
                crate::decompile::profile::X86_16_IRET_JUMP_PROFILE,
                "{name}"
            );
            assert_eq!(
                replay.ir_schema,
                crate::ir::X86_16_IRET_JUMP_IR_SCHEMA_VERSION,
                "{name}"
            );
            // Schema 97 keeps WAIT and both fixed-vector traps opaque.
            let previous = crate::ir::lift_function_for_schema(
                &graph,
                crate::ir::X86_16_IRET_JUMP_IR_SCHEMA_VERSION,
            );
            assert_eq!(
                (
                    previous.exact_count,
                    previous.partial_count,
                    previous.opaque_count
                ),
                (0, 0, 2),
                "{name}"
            );
            let ssa = crate::ssa::build_ssa(&ir);
            let rendered = crate::decompile::render(&ir, &ssa);
            assert!(!rendered.lines.is_empty(), "{name}");
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn dos_port_io_reaches_the_ssa_and_still_renders() {
        // INSB; INSW; OUTSB; OUTSW; REP INSB; RET -- the string forms take the
        // port from DX and move the element through ES:DI or DS:SI
        // (`ia.sinc:3696`, `:3712`, `:4298`, `:4311`).
        let mut bytes = fixture();
        let code = [0x6c, 0x6d, 0x6e, 0x6f, 0xf3, 0x6c, 0xc3];
        bytes[52..52 + code.len()].copy_from_slice(&code);
        let path = write_fixture("dos-port-io-string", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 16,
                max_blocks: 8,
            },
        )
        .unwrap();
        let profile =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        assert_eq!(
            profile.ir_schema,
            crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION
        );
        let ir = crate::ir::lift_function_for_schema(&graph, profile.ir_schema);
        assert_eq!(ir.opaque_count, 0, "the port forms are lifted");
        let ssa = crate::ssa::build_ssa(&ir);
        assert!(
            ssa.issues.iter().all(|issue| matches!(
                issue,
                crate::ssa::SsaIssue::UnmodeledInstruction { .. }
                    | crate::ssa::SsaIssue::SourcePartial { .. }
            )),
            "{:?}",
            ssa.issues
        );
        let rendered = crate::decompile::render(&ir, &ssa);
        let text = rendered
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join(
                "
",
            );
        // Each string form names the memory side, the index and the direction
        // flag; `rep` adds the count.
        for form in [
            "x86_in8(",
            "x86_in16(",
            "x86_out8(",
            "x86_out16(",
            "x86_rep_in8(",
        ] {
            assert!(text.contains(form), "{form} missing: text = {text:?}");
        }
        assert!(
            text.contains("x86_rep_in8(") && !text.contains("repne"),
            "{text:?}"
        );
        std::fs::remove_file(path).unwrap();

        // IN AL,60h; OUT 61h,AL; IN AX,DX; OUT DX,AX; RET -- the immediate
        // forms name a one-byte port (`tmp:1 = imm8`), the DX forms read the
        // register (`ia.sinc:3672`-`:3704`, `:4291`-`:4323`).
        let code = [0xe4, 0x60, 0xe6, 0x61, 0xed, 0xef, 0xc3];
        bytes[52..52 + code.len()].copy_from_slice(&code);
        let path = write_fixture("dos-port-io-register", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 16,
                max_blocks: 8,
            },
        )
        .unwrap();
        let profile =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        let ir = crate::ir::lift_function_for_schema(&graph, profile.ir_schema);
        assert_eq!(ir.opaque_count, 0, "the register forms are lifted");
        let ssa = crate::ssa::build_ssa(&ir);
        let rendered = crate::decompile::render(&ir, &ssa);
        let text = rendered
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join(
                "
",
            );
        assert_eq!(text.matches("x86_in8(").count(), 1, "text = {text:?}");
        assert_eq!(text.matches("x86_out8(").count(), 1, "text = {text:?}");
        assert_eq!(text.matches("x86_in16(").count(), 1, "text = {text:?}");
        assert_eq!(text.matches("x86_out16(").count(), 1, "text = {text:?}");
        // The immediate ports are the accumulator's own byte, the DX forms read
        // the port register.
        assert!(text.contains("x86_in8(u8(0x60))"), "text = {text:?}");
        assert!(text.contains("x86_out8(u8(0x61)"), "text = {text:?}");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn dos_segment_stores_reach_the_ssa_and_still_render() {
        // MOV SS:[BX],SS; MOV SS:[2090H],DS; MOV DS:[260H],ES; RET
        let mut bytes = fixture();
        let code = [
            0x36, 0x8c, 0x17, 0x36, 0x8c, 0x1e, 0x90, 0x20, 0x8c, 0x06, 0x60, 0x02, 0xc3,
        ];
        bytes[52..52 + code.len()].copy_from_slice(&code);
        let path = write_fixture("dos-segment-store", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 16,
                max_blocks: 8,
            },
        )
        .unwrap();
        let profile =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        assert_eq!(
            profile.ir_schema,
            crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION
        );
        let ir = crate::ir::lift_function_for_schema(&graph, profile.ir_schema);
        assert_eq!(ir.opaque_count, 0, "the segment stores are lifted");
        // 0x10014 ss:[bx] (3), 0x10017 ss:[2090h] (5), 0x1001c ds:[260h] (4).
        for address in [0x10014, 0x10017, 0x1001c] {
            let store = ir
                .blocks
                .iter()
                .flat_map(|block| &block.instructions)
                .find(|instruction| instruction.address == address)
                .unwrap_or_else(|| panic!("{address:#x} is lifted"));
            assert_eq!(store.status, crate::ir::LiftStatus::Exact);
            assert!(matches!(
                store.effects.first(),
                Some(crate::ir::Effect::Write {
                    destination: crate::ir::Location::Memory { bits: 16, .. },
                    ..
                })
            ));
        }
        let ssa = crate::ssa::build_ssa(&ir);
        assert_eq!(ssa.status, crate::ssa::SsaStatus::Complete);
        assert!(ssa.issues.is_empty(), "{:?}", ssa.issues);
        let rendered = crate::decompile::render(&ir, &ssa);
        let text = rendered
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join(
                "
",
            );
        // Three word stores, each holding a tracked segment base >> 4.
        assert_eq!(text.matches("store16(").count(), 3, "text = {text:?}");
        assert_eq!(text.matches(">> u64(0x4)").count(), 3, "text = {text:?}");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn dos_far_return_restores_the_code_segment_and_still_renders() {
        // PUSH 0x1000 (the selector); PUSH 0x0014 (the offset); RETF, so the
        // far frame at SS:SP is offset 0x0014:selector 0x1000 and execution
        // continues at flat 0x10014. RET follows it as unreachable filler.
        let mut bytes = fixture();
        let code = [0x68, 0x00, 0x10, 0x68, 0x14, 0x00, 0xcb, 0xc3];
        bytes[52..52 + code.len()].copy_from_slice(&code);
        let path = write_fixture("dos-far-return", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 16,
                max_blocks: 8,
            },
        )
        .unwrap();
        let profile =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        assert_eq!(
            profile.ir_schema,
            crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION
        );
        let ir = crate::ir::lift_function_for_schema(&graph, profile.ir_schema);
        let retf = ir
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .find(|instruction| instruction.address == 0x1001a)
            .expect("retf is lifted");
        assert_eq!(retf.status, crate::ir::LiftStatus::Exact);
        let ssa = crate::ssa::build_ssa(&ir);
        assert_eq!(ssa.status, crate::ssa::SsaStatus::Complete);
        assert!(ssa.issues.is_empty(), "{:?}", ssa.issues);
        let rendered = crate::decompile::render(&ir, &ssa);
        let text = rendered
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join(
                "
",
            );
        // The popped selector becomes the CS base the return target uses.
        assert!(text.contains("segment_base_cs("), "text = {text:?}");
        assert!(text.contains("return_to_address("), "text = {text:?}");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn dos_pushf_moves_the_flag_word_and_still_renders() {
        // PUSHF (9C); POPF (9D); RET at 0x10014.
        let mut bytes = fixture();
        let code = [0x9c, 0x9d, 0xc3];
        bytes[52..52 + code.len()].copy_from_slice(&code);
        let path = write_fixture("dos-flags", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 8,
                max_blocks: 4,
            },
        )
        .unwrap();
        let profile =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        assert_eq!(
            profile.ir_schema,
            crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION
        );
        let ir = crate::ir::lift_function_for_schema(&graph, profile.ir_schema);
        let pushf = ir
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .find(|instruction| instruction.address == 0x10014)
            .expect("pushf is lifted");
        let [
            crate::ir::Effect::X86PushFlags { address },
            crate::ir::Effect::Write {
                destination: crate::ir::Location::Register { slice },
                ..
            },
        ] = pushf.effects.as_slice()
        else {
            panic!("unexpected pushf effects {:?}", pushf.effects);
        };
        assert_eq!(
            (address.segment.as_deref(), address.displacement),
            (Some("ss"), -2)
        );
        assert_eq!((slice.root.as_str(), slice.bits), ("esp", 16));

        let ssa = crate::ssa::build_ssa(&ir);
        assert_eq!(ssa.status, crate::ssa::SsaStatus::Complete);
        assert!(ssa.issues.is_empty(), "{:?}", ssa.issues);
        let rendered = crate::decompile::render(&ir, &ssa);
        let text = rendered
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join(
                "
",
            );
        // Every state bit `packflags` reads is an argument: the flag tuple,
        // DF, IF, TF and NT.
        assert_eq!(text.matches("x86_pushf16(").count(), 1, "text = {text:?}");
        let line = text
            .lines()
            .find(|line| line.contains("x86_pushf16("))
            .expect("pushf line");
        assert_eq!(line.matches(", d").count(), 5, "line = {line:?}");
        assert!(text.contains("x86_popf16("), "text = {text:?}");
        // The flag word store is a stack access like any other push.
        let writes: Vec<_> = rendered
            .lines
            .iter()
            .flat_map(|line| &line.stack_accesses)
            .filter(|access| {
                access.kind == crate::decompile::StackAccessKind::Write && access.displacement == -2
            })
            .collect();
        assert_eq!(writes.len(), 1, "{writes:#?}");
        assert_eq!(
            writes[0].entry_register,
            crate::decompile::StackRegister::Esp16
        );
        // POPF reads the slot it then steps past. `RET` reads `[SS:SP]` too,
        // so the read is taken from the `popf` line only.
        let reads: Vec<_> = rendered
            .lines
            .iter()
            .filter(|line| line.text.contains("x86_popf16("))
            .flat_map(|line| &line.stack_accesses)
            .filter(|access| access.kind == crate::decompile::StackAccessKind::Read)
            .collect();
        assert_eq!(reads.len(), 1);
        // The displacement is relative to the entry stack pointer, and the
        // `PUSHF` above already moved it down one word.
        assert_eq!(reads[0].displacement, -2);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn dos_string_instructions_render_through_the_real_mode_slices() {
        // MOV AX,0x1234; MOV DS,AX; MOV ES,AX; MOV SI,0; MOV DI,0x10;
        // MOV CX,3; REP MOVSB; RET at 0x10014.
        let mut bytes = fixture();
        let code = [
            0xb8, 0x34, 0x12, 0x8e, 0xd8, 0x8e, 0xc0, 0xbe, 0x00, 0x00, 0xbf, 0x10, 0x00, 0xb9,
            0x03, 0x00, 0xf3, 0xa4, 0xc3,
        ];
        bytes[52..52 + code.len()].copy_from_slice(&code);
        let path = write_fixture("dos-string", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 32,
                max_blocks: 8,
            },
        )
        .unwrap();
        let profile =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        assert_eq!(
            profile.ir_schema,
            crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION
        );
        let ir = crate::ir::lift_function_for_schema(&graph, profile.ir_schema);
        let movsb = ir
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .find(|instruction| instruction.address == 0x10014 + 16)
            .expect("rep movsb is lifted");
        assert_eq!(
            movsb.effects.as_slice(),
            [crate::ir::Effect::X86StringReal {
                op: crate::ir::X86StringOp::Move,
                element_bits: 8,
                repeat: crate::ir::X86Repeat::Count,
                source_segment: None,
            }]
        );
        let ssa = crate::ssa::build_ssa(&ir);
        assert_eq!(ssa.status, crate::ssa::SsaStatus::Complete);
        assert!(ssa.issues.is_empty(), "{:?}", ssa.issues);
        let rendered = crate::decompile::render(&ir, &ssa);
        let text = rendered
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join(
                "
",
            );
        // The real-mode operands are the 16-bit slices, not rsi/rdi/rcx.
        assert!(text.contains("x86_rep_movs8("), "text = {text:?}");
        assert!(!text.contains("rsi"), "text = {text:?}");
        assert!(!text.contains("rdi"), "text = {text:?}");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn dos_string_source_segment_overrides_reach_current_render_and_ssa() {
        // MOV SI,0; MOV DI,0x10; MOV CX,3; CS: REP MOVSB; CS: CMPSB;
        // ES: LODSW; RET at 0x10014.
        let mut bytes = fixture();
        let code = [
            0xbe, 0x00, 0x00, 0xbf, 0x10, 0x00, 0xb9, 0x03, 0x00, 0x2e, 0xf3, 0xa4, 0x2e, 0xa6,
            0x26, 0xad, 0xc3,
        ];
        bytes[52..52 + code.len()].copy_from_slice(&code);
        let path = write_fixture("dos-string-segment", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 16,
                max_blocks: 8,
            },
        )
        .unwrap();
        let profile =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        assert_eq!(
            profile.ir_schema,
            crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION
        );
        assert_eq!(
            crate::decompile::profile::base_profile_id(profile.id),
            crate::decompile::profile::X86_16_MEMORY_EXCHANGE_PROFILE
        );
        let ir = crate::ir::lift_function_for_schema(&graph, profile.ir_schema);
        let effects: Vec<_> = ir
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .flat_map(|instruction| instruction.effects.clone())
            .filter(|effect| matches!(effect, crate::ir::Effect::X86StringReal { .. }))
            .collect();
        assert_eq!(
            effects,
            [
                crate::ir::Effect::X86StringReal {
                    op: crate::ir::X86StringOp::Move,
                    element_bits: 8,
                    repeat: crate::ir::X86Repeat::Count,
                    source_segment: Some("cs".into()),
                },
                crate::ir::Effect::X86StringReal {
                    op: crate::ir::X86StringOp::Compare,
                    element_bits: 8,
                    repeat: crate::ir::X86Repeat::None,
                    source_segment: Some("cs".into()),
                },
                crate::ir::Effect::X86StringReal {
                    op: crate::ir::X86StringOp::Load,
                    element_bits: 16,
                    repeat: crate::ir::X86Repeat::None,
                    source_segment: Some("es".into()),
                },
            ]
        );
        let ssa = crate::ssa::build_ssa(&ir);
        assert_eq!(ssa.status, crate::ssa::SsaStatus::Complete);
        assert!(ssa.issues.is_empty(), "{:?}", ssa.issues);
        let rendered = crate::decompile::render(&ir, &ssa);
        let text = rendered
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join(
                "
",
            );
        // Ghidra eseDI requires ES even with a source override. Both bases
        // are explicit inputs in the current schema; no 64-bit register appears.
        let arguments = |needle: &str| {
            let line = text.lines().find(|line| line.contains(needle)).unwrap();
            let call = line.split_once(needle).unwrap().1;
            call[..call.find(')').unwrap()]
                .split(", ")
                .filter(|argument| !argument.is_empty())
                .count()
        };
        assert_eq!(arguments("x86_rep_movs8("), 7, "text = {text:?}");
        assert_eq!(arguments("x86_cmps8("), 7, "text = {text:?}");
        assert_eq!(arguments("x86_lods16("), 5, "text = {text:?}");
        for (needle, count) in [("x86_rep_movs8(", 4), ("x86_cmps8(", 3), ("x86_lods16(", 2)] {
            let line = text.lines().find(|line| line.contains(needle)).unwrap();
            let left = line.trim().split_once(" = ").unwrap().0;
            let outputs = left
                .trim_matches(|c| c == '(' || c == ')')
                .split(", ")
                .filter(|id| !id.is_empty())
                .count();
            assert_eq!(outputs, count, "{needle}: {line:?}");
        }
        assert!(!text.contains("rsi"), "text = {text:?}");
        assert!(!text.contains("rdi"), "text = {text:?}");
        // A v132 plan keeps row 122 / schema 100, where these prefixes are
        // opaque rather than replayed with a source the old row cannot state.
        let frozen = crate::decompile::profile::profile(
            crate::decompile::profile::X86_16_FAR_POINTER_PROFILE,
        )
        .unwrap();
        let old = crate::ir::lift_function_for_schema(&graph, frozen.ir_schema);
        assert_eq!(
            frozen.ir_schema,
            crate::ir::X86_16_FAR_POINTER_IR_SCHEMA_VERSION
        );
        assert!(
            old.blocks
                .iter()
                .flat_map(|block| &block.instructions)
                .any(|instruction| matches!(instruction.status, crate::ir::LiftStatus::Opaque))
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn dos_one_operand_multiply_renders_with_its_named_halves() {
        // MOV AX,7; MOV BX,3; MUL BX; RET at 0x10014.
        let mut bytes = fixture();
        let code = [0xb8, 0x07, 0x00, 0xbb, 0x03, 0x00, 0xf7, 0xe3, 0xc3];
        bytes[52..52 + code.len()].copy_from_slice(&code);
        let path = write_fixture("dos-multiply", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 16,
                max_blocks: 8,
            },
        )
        .unwrap();
        let profile =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        assert_eq!(
            profile.ir_schema,
            crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION
        );
        let ir = crate::ir::lift_function_for_schema(&graph, profile.ir_schema);
        let multiply = ir
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .find(|instruction| instruction.address == 0x1001a)
            .expect("mul is lifted");
        assert_eq!(multiply.status, crate::ir::LiftStatus::Exact);
        let ssa = crate::ssa::build_ssa(&ir);
        assert_eq!(ssa.status, crate::ssa::SsaStatus::Complete);
        assert!(ssa.issues.is_empty(), "{:?}", ssa.issues);
        let rendered = crate::decompile::render(&ir, &ssa);
        let text = rendered
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join(
                "
",
            );
        assert!(text.contains("x86_multiplyU16"), "text = {text:?}");
        // ia.sinc:4225 names DX as the high half, so the renderer's operands
        // are the two real-mode registers rather than RAX/RDX.
        assert!(!text.contains("x86_multiplyU16(rax"), "text = {text:?}");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn dos_one_operand_multiply_splits_the_product_into_dx_ax() {
        // ia.sinc:4225 `DX=tmp(2); AX=tmp(0)`, so 0x4000 * 4 lands entirely
        // in DX and 7 * 3 lands entirely in AX.
        for (code, ax, dx) in [
            (
                vec![0xb8, 0x07, 0x00, 0xbb, 0x03, 0x00, 0xf7, 0xe3, 0xc3],
                21,
                0,
            ),
            (
                vec![0xb8, 0x00, 0x40, 0xbb, 0x04, 0x00, 0xf7, 0xe3, 0xc3],
                0,
                1,
            ),
        ] {
            let mut bytes = fixture();
            bytes[52..52 + code.len()].copy_from_slice(&code);
            let path = write_fixture("dos-multiply-split", &bytes);
            let image = crate::image::Image::open(&path).unwrap();
            let graph = crate::analysis::analyze_function(
                &image,
                0x10014,
                crate::analysis::Limits {
                    max_instructions: 16,
                    max_blocks: 8,
                },
            )
            .unwrap();
            let profile =
                crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
            let ir = crate::ir::lift_function_for_schema(&graph, profile.ir_schema);
            let trace = crate::decompile::eval::run_ir(&ir, 1, 8).unwrap();
            let low = |root: &str| trace.machine.register(root).map(|value| value & 0xffff);
            assert_eq!(low("eax"), Some(ax), "AX for {code:02x?}");
            assert_eq!(low("edx"), Some(dx), "DX for {code:02x?}");
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn dos_one_operand_divide_splits_the_quotient_and_remainder() {
        // ia.sinc:3278: DX:AX / operand, quotient to AX and remainder to DX.
        // MOV DX,0; MOV AX,10; MOV BX,3; DIV BX; RET -> AX=3, DX=1.
        for (code, ax, dx, signed) in [
            (
                vec![
                    0xba, 0x00, 0x00, 0xb8, 0x0a, 0x00, 0xbb, 0x03, 0x00, 0xf7, 0xf3, 0xc3,
                ],
                3,
                Some(1),
                false,
            ),
            // -10 / 3: IDIV truncates toward zero, so the remainder is -1.
            (
                vec![
                    0xba, 0xff, 0xff, 0xb8, 0xf6, 0xff, 0xbb, 0x03, 0x00, 0xf7, 0xfb, 0xc3,
                ],
                0xfffd,
                Some(0xffff),
                true,
            ),
            // 8-bit form: AX = 10, divisor 3 -> AL = 3, AH = 1. DX is not
            // written by this form, so it keeps its seeded value.
            (
                vec![0xb8, 0x0a, 0x00, 0xb3, 0x03, 0xf6, 0xf3, 0xc3],
                0x0103,
                None,
                false,
            ),
        ] {
            let mut bytes = fixture();
            bytes[52..52 + code.len()].copy_from_slice(&code);
            let path = write_fixture("dos-divide", &bytes);
            let image = crate::image::Image::open(&path).unwrap();
            let graph = crate::analysis::analyze_function(
                &image,
                0x10014,
                crate::analysis::Limits {
                    max_instructions: 16,
                    max_blocks: 8,
                },
            )
            .unwrap();
            let profile =
                crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
            let ir = crate::ir::lift_function_for_schema(&graph, profile.ir_schema);
            let trace = crate::decompile::eval::run_ir(&ir, 1, 8).unwrap();
            let low = |root: &str| trace.machine.register(root).map(|value| value & 0xffff);
            assert_eq!(low("eax"), Some(ax), "AX for {code:02x?} ({signed})");
            if let Some(dx) = dx {
                assert_eq!(low("edx"), Some(dx), "DX for {code:02x?} ({signed})");
            }
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn dos_count_branches_lower_through_ssa() {
        // MOV CX,3; JCXZ +0; LOOP back to the MOV; RET. The counter is the
        // 16-bit slice of ECX, so the SSA lowering must accept it.
        let mut bytes = fixture();
        let code = [0xb9, 0x03, 0x00, 0xe3, 0x01, 0x90, 0xc3];
        bytes[52..52 + code.len()].copy_from_slice(&code);
        let path = write_fixture("dos-count-branch-ssa", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10014,
            crate::analysis::Limits {
                max_instructions: 16,
                max_blocks: 8,
            },
        )
        .unwrap();
        let profile =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        let ir = crate::ir::lift_function_for_schema(&graph, profile.ir_schema);
        let jcxz = ir
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .find(|instruction| instruction.address == 0x10017)
            .expect("jcxz is lifted");
        assert!(matches!(
            jcxz.effects.as_slice(),
            [crate::ir::Effect::X86CountBranch {
                counter,
                decrement: false,
                zero_flag: None,
                ..
            }] if counter.root.as_str() == "ecx" && counter.bits == 16
        ));
        // The SSA gate rejects a counter slice it cannot lower, and the
        // instruction then carries no effect bindings; the function status
        // alone does not show it.
        // Both SSA gates rejected a non-`rcx` counter before this schema, and
        // a rejected effect clears every block, so the instruction has to be
        // present with its effects for this to hold.
        let ssa = crate::ssa::build_ssa(&ir);
        assert_eq!(ssa.status, crate::ssa::SsaStatus::Complete);
        assert!(ssa.issues.is_empty(), "{:?}", ssa.issues);
        let lifted = ssa
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .find(|instruction| instruction.address == 0x10017)
            .expect("jcxz is lowered into the SSA");
        assert_eq!(lifted.effects.len(), 1);
        std::fs::remove_file(path).unwrap();
    }

    /// Every 16-bit form the lifter marks `Exact`, in one straight-line COM.
    /// The SSA clears every block when one effect is rejected, so a form that
    /// lifts but does not lower shows up as an issue rather than as a silently
    /// empty function.
    #[test]
    fn com_straight_line_forms_all_lower_into_the_ssa() {
        // Trailing data the loader scores: `mov dx,0x010c`; `mov ah,09`;
        // `int 21h`; `mov ax,0x4c00`; `int 21h`; `Hello$`. It follows the
        // final `ret`, so it is never decoded and adds no issue.
        let tail: &[u8] = &[
            0xba, 0x0c, 0x01, 0xb4, 0x09, 0xcd, 0x21, 0xb8, 0x00, 0x4c, 0xcd, 0x21, b'H', b'e',
            b'l', b'l', b'o', b'$',
        ];
        let forms: &[(&str, &[u8])] = &[
            ("nop", &[0x90]),
            ("mov ax,imm16", &[0xb8, 0x34, 0x12]),
            ("push ax", &[0x50]),
            ("pop ax", &[0x58]),
            ("add ax,bx", &[0x01, 0xd8]),
            ("add ax,4", &[0x83, 0xc0, 0x04]),
            ("sub ax,bx", &[0x29, 0xd8]),
            ("cmp ax,bx", &[0x39, 0xd8]),
            ("test ax,bx", &[0x85, 0xd8]),
            ("and ax,bx", &[0x21, 0xd8]),
            ("or ax,bx", &[0x09, 0xd8]),
            ("xor ax,bx", &[0x31, 0xd8]),
            ("inc ax", &[0x40]),
            ("dec ax", &[0x48]),
            ("neg ax", &[0xf7, 0xd8]),
            ("not ax", &[0xf7, 0xd0]),
            ("xchg ax,bx", &[0x93]),
            ("cbw", &[0x98]),
            ("cwd", &[0x99]),
            ("lea ax,[bp+4]", &[0x8d, 0x46, 0x04]),
            ("movzx ax,bx", &[0x0f, 0xb7, 0xc3]),
            ("movsx ax,bx", &[0x0f, 0xbf, 0xc3]),
            ("mul bx", &[0xf7, 0xe3]),
            ("imul bx", &[0xf7, 0xeb]),
            ("mul bl", &[0xf6, 0xe3]),
            ("imul bl", &[0xf6, 0xeb]),
            ("imul ax,bx", &[0x0f, 0xaf, 0xc3]),
            ("div bx", &[0xf7, 0xf3]),
            ("idiv bx", &[0xf7, 0xfb]),
            ("div bl", &[0xf6, 0xf3]),
            ("idiv bl", &[0xf6, 0xfb]),
            ("imul ax,bx,4", &[0x6b, 0xc3, 0x04]),
            ("imul ax,bx,0x1234", &[0x69, 0xc3, 0x34, 0x12]),
            ("mov ds,ax", &[0x8e, 0xd8]),
            ("mov ax,ds", &[0x8c, 0xd8]),
            ("push ds", &[0x1e]),
            ("pop ds", &[0x1f]),
            ("mov ds,[0]", &[0x8e, 0x1e, 0x00, 0x00]),
            ("pusha", &[0x60]),
            ("popa", &[0x61]),
            ("enter 8,0", &[0xc8, 0x08, 0x00, 0x00]),
            ("mov ax,cs:[bx]", &[0x2e, 0x8b, 0x07]),
            ("movsb", &[0xa4]),
            ("movsw", &[0xa5]),
            ("rep movsb", &[0xf3, 0xa4]),
            ("stosb", &[0xaa]),
            ("stosw", &[0xab]),
            ("lodsw", &[0xad]),
            ("cmpsb", &[0xa6]),
            ("scasb", &[0xae]),
            ("repe cmpsw", &[0xf3, 0xa7]),
            ("repne scasb", &[0xf2, 0xae]),
            ("pushf", &[0x9c]),
            ("popf", &[0x9d]),
            ("cli", &[0xfa]),
            ("sti", &[0xfb]),
            ("clc", &[0xf8]),
            ("stc", &[0xf9]),
            ("cmc", &[0xf5]),
            ("cld", &[0xfc]),
            ("std", &[0xfd]),
            ("shl ax,1", &[0xd1, 0xe0]),
            ("shr ax,1", &[0xd1, 0xe8]),
            ("sar ax,1", &[0xd1, 0xf8]),
            // `int 21h` is deliberately `Partial` (its handler effects are
            // not modeled) and has its own test, so it is not listed here.
            ("ret", &[0xc3]),
        ];
        let mut bytes = Vec::new();
        let mut expected = Vec::with_capacity(forms.len());
        let mut at = 0x100_u64;
        for (name, form) in forms {
            expected.push((*name, at));
            bytes.extend_from_slice(form);
            at += form.len() as u64;
        }
        bytes.extend_from_slice(tail);
        assert!(at - 0x100 <= 0xff00, "a COM image is at most 0xff00 bytes");
        assert!(
            com::score(&bytes) >= com::SCORE_THRESHOLD,
            "the loader scores this {}",
            com::score(&bytes)
        );
        let path = write_com_fixture("dos-forms", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x100,
            crate::analysis::Limits {
                max_instructions: 128,
                max_blocks: 32,
            },
        )
        .unwrap();
        let profile =
            crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
        let ir = crate::ir::lift_function_for_schema(&graph, profile.ir_schema);
        let mut opaque = Vec::new();
        for (name, address) in &expected {
            let instruction = ir
                .blocks
                .iter()
                .flat_map(|block| &block.instructions)
                .find(|instruction| instruction.address == *address)
                .unwrap_or_else(|| panic!("{name} at {address:#x} was not decoded"));
            if instruction.status != crate::ir::LiftStatus::Exact {
                opaque.push(format!("{name} at {address:#x}: {:?}", instruction.status));
            }
        }
        assert!(opaque.is_empty(), "{opaque:#?}");
        // A rejected effect clears every block, and a repeated scalar write
        // clobbers every register, so both the issue list and the register
        // clobbers below have to be empty for the forms to be really modeled.
        let ssa = crate::ssa::build_ssa(&ir);
        assert!(ssa.issues.is_empty(), "{:?}", ssa.issues);
        assert_eq!(ssa.status, crate::ssa::SsaStatus::Complete);
        let clobbered = ssa
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .filter(|instruction| !instruction.clobbers.is_empty())
            .map(|instruction| instruction.address)
            .collect::<Vec<_>>();
        assert!(clobbered.is_empty(), "clobbered at {clobbered:#x?}");
        let missing = expected
            .iter()
            .filter(|(_, address)| {
                !ssa.blocks
                    .iter()
                    .flat_map(|block| &block.instructions)
                    .any(|instruction| instruction.address == *address)
            })
            .map(|(name, address)| format!("{name} at {address:#x}"))
            .collect::<Vec<_>>();
        assert!(missing.is_empty(), "not lowered: {missing:#?}");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_relocated_word_reads_with_the_load_segment_added() {
        let mut bytes = fixture();
        // The relocated word at file offset 0x60 holds segment 5 of the module.
        bytes[0x60..0x62].copy_from_slice(&0x0005_u16.to_le_bytes());
        let path = write_fixture("relocated", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        // The word sits at segment 3, offset 0x10 of the module: 0x10040.
        assert_eq!(image.read_code(0x10040, 2).unwrap(), vec![0x05, 0x10]);
        // A read that ends inside the relocated word takes the bytes it covers.
        assert_eq!(image.read_code(0x10041, 1).unwrap(), vec![0x10]);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_pe_stub_is_still_classified_as_pe() {
        let mut bytes = fixture();
        bytes[0x3c..0x40].copy_from_slice(&0x40_u32.to_le_bytes());
        bytes.resize(0x60, 0);
        bytes[0x40..0x44].copy_from_slice(b"PE\0\0");
        let path = write_fixture("pe-stub", &bytes);
        assert_eq!(
            crate::artifact::kind(&path).unwrap(),
            crate::artifact::ArtifactKind::Pe
        );
        std::fs::remove_file(&path).unwrap();
    }

    /// Local acceptance probe: candidate graphs can overlap and contain data;
    /// these counts are not binary-wide code recovery percentages.
    #[test]
    #[ignore = "requires local F:/test/SGYJ DOS corpus"]
    fn local_dos_corpus_semantic_inventory() {
        use std::collections::BTreeMap;
        for name in [
            "REKO3.COM",
            "TFDED.COM",
            "SBOPL2.COM",
            "END.EXE",
            "MAIN.EXE",
            "INSTALL.EXE",
            "OPEN.EXE",
            "GRPDRV.EXE",
        ] {
            let image = crate::image::Image::open(&std::path::Path::new("F:/test/SGYJ").join(name))
                .unwrap();
            let discovery = crate::discovery::discover(
                &image,
                crate::discovery::DiscoveryLimits {
                    max_candidates: 20_000,
                    max_instructions: 1_000_000,
                    max_scan_bytes: 0,
                },
            );
            let mut counts = [0usize; 3];
            let mut opaque = BTreeMap::<String, usize>::new();
            let mut complete_ssa = 0;
            let mut warnings = 0;
            for candidate in &discovery.candidates {
                let graph = crate::analysis::analyze_function(
                    &image,
                    candidate.address,
                    crate::analysis::Limits {
                        max_instructions: 4000,
                        max_blocks: 1000,
                    },
                )
                .unwrap();
                warnings += graph.warnings.len();
                let ir = crate::ir::lift_function_for_schema(
                    &graph,
                    crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION,
                );
                counts[0] += ir.exact_count;
                counts[1] += ir.partial_count;
                counts[2] += ir.opaque_count;
                for instruction in graph.blocks.iter().flat_map(|b| &b.instructions) {
                    if let Some(lifted) = ir
                        .blocks
                        .iter()
                        .flat_map(|b| &b.instructions)
                        .find(|i| i.address == instruction.address)
                    {
                        if lifted.status == crate::ir::LiftStatus::Opaque {
                            let reasons = lifted
                                .effects
                                .iter()
                                .filter_map(|e| match e {
                                    crate::ir::Effect::Opaque { reason } => Some(reason.as_str()),
                                    _ => None,
                                })
                                .collect::<Vec<_>>()
                                .join("; ");
                            let key =
                                format!("{} [{}] {reasons}", instruction.text, instruction.bytes);
                            *opaque.entry(key).or_default() += 1;
                        }
                    }
                }
                complete_ssa += usize::from(
                    crate::ssa::build_ssa(&ir).status == crate::ssa::SsaStatus::Complete,
                );
            }
            println!(
                "CORPUS {name}: discovery={:?}, candidates={}, exact={}, partial={}, opaque={}, ssa_complete={}, warnings={}, opaque_hist={opaque:?}",
                discovery.status,
                discovery.candidates.len(),
                counts[0],
                counts[1],
                counts[2],
                complete_ssa,
                warnings
            );
        }
    }

    /// The rule a 16-bit near branch needs, from `ia.sinc`:
    /// `reloc = ((inst_next >> 16) << 16) | ((inst_next + simm16) & 0xFFFF)`.
    /// iced hands back only the low 16 bits of that, so a 16-bit target is the
    /// next instruction's address with those bits replaced.
    #[test]
    fn a_16_bit_near_branch_target_is_an_offset_inside_the_current_window() {
        use iced_x86::{Decoder, DecoderOptions, OpKind};
        let bytes = [0xEB_u8, 0xFE]; // jmp short -2
        let mut decoder = Decoder::with_ip(16, &bytes, 0x10014, DecoderOptions::NONE);
        let instruction = decoder.decode();
        assert_eq!(instruction.op0_kind(), OpKind::NearBranch16);
        assert_eq!(instruction.next_ip(), 0x10016);
        assert_eq!(instruction.near_branch_target(), 0x14);
        assert_eq!(
            (instruction.next_ip() & !0xffff) | instruction.near_branch_target(),
            0x10014
        );
    }
}
