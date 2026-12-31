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
        // `call [intloc]` with its return frame.
        //
        // The last `int 21h` follows `mov ax,0x4c00`, and RBIL `INT
        // 21/AH=4Ch` (`TERMINATE WITH RETURN CODE`) never returns. So the
        // run ends there and the `Hello$` string behind it is data: no byte
        // of it is decoded as an instruction, which is why this fixture now
        // lifts five instructions and nothing opaque. A DOS service this
        // module does not name still returns, and the fall-through after it
        // is still decoded (`a_dos_interrupt_returns_to_the_instruction_after_it`).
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
        // From schema 78 `int 21h` lifts partially: the pushed return frame
        // is modelled, the callee effects are not. Both interrupts lift that
        // way; the three moves are exact, and nothing is opaque because no
        // byte of the `Hello$` string is decoded.
        assert_eq!(
            (ir.exact_count, ir.partial_count, ir.opaque_count),
            (3, 2, 0)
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

    /// A test body padded with the DOS service signatures `ComLoader` scores,
    /// in bytes the scenario's own analysis never depends on: a `.com` is a
    /// program only at `com::SCORE_THRESHOLD` (12), which one `int 21h` does
    /// not reach.
    fn scored_com(body: &[u8]) -> Vec<u8> {
        let mut bytes = body.to_vec();
        bytes.extend_from_slice(&[0xb4, 0x09, 0xcd, 0x21, 0xb4, 0x09, 0xcd, 0x21]);
        bytes.extend_from_slice(b"Hello$");
        assert!(
            com::detect(Some("x.com"), &bytes),
            "the fixture does not score as a COM program: {}",
            com::score(&bytes)
        );
        bytes
    }

    /// A terminating service never returns: RBIL `INT 21/AH=4Ch`. The bytes
    /// after the `INT` are data, so none of them is decoded.
    #[test]
    fn a_terminating_service_ends_the_run_at_the_interrupt() {
        let bytes = scored_com(&[
            0xb4, 0x4c, // mov ah, 0x4c
            0xcd, 0x21, // int 0x21 (terminate with return code)
            0x90, // nop: unreachable
            0xb8, 0x01, 0x00, // mov ax, 0x0001: unreachable
        ]);
        let path = write_com_fixture("dos-terminate", &bytes);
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
        let reached: Vec<u64> = graph
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .map(|instruction| instruction.address)
            .collect();
        assert!(reached.contains(&0x102), "the interrupt is not decoded: {reached:x?}");
        assert!(
            !reached.contains(&0x104),
            "the byte after a terminating service is reachable: {reached:x?}"
        );
        // Published DosSystem graphs must retain their old fall-through.
        let legacy = crate::analysis::analyze_function_with_profile(
            &image,
            0x100,
            crate::analysis::Limits { max_instructions: 32, max_blocks: 8 },
            crate::analysis::AnalysisProfile::DosSystem,
            None,
        ).unwrap();
        assert!(legacy.blocks.iter().flat_map(|block| &block.instructions)
            .any(|instruction| instruction.address == 0x104),
            "old analyzer identity silently acquired new service semantics");
        let terminating = graph.blocks.iter().flat_map(|block| &block.instructions)
            .find(|instruction| instruction.address == 0x102).unwrap();
        assert!(terminating.successors.is_empty(), "termination has a fall-through edge");
        // A termination is a modelled service, not an unresolved trap.
        assert!(
            !graph
                .warnings
                .iter()
                .any(|warning| warning.contains("interrupt or exception")),
            "{:?}",
            graph.warnings
        );
        std::fs::remove_file(path).unwrap();
    }

    /// A service this module does not reproduce still returns. `AH=09h`
    /// prints a `$`-terminated string (RBIL `INT 21/AH=09h`), so the byte
    /// after it is reachable.
    #[test]
    fn a_returning_service_keeps_the_fall_through_reachable() {
        let bytes = scored_com(&[
            0xb4, 0x09, // mov ah, 0x09
            0xcd, 0x21, // int 0x21
            0x90, // nop
            0xcd, 0x20, // int 0x20 (terminate)
        ]);
        let path = write_com_fixture("dos-return", &bytes);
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
        assert!(
            graph
                .blocks
                .iter()
                .flat_map(|block| &block.instructions)
                .any(|instruction| instruction.address == 0x104),
            "the fall-through after a returning service is unreachable: {:?}",
            graph.warnings
        );
        std::fs::remove_file(path).unwrap();
    }

    /// `AH` is known only from the straight-line path that reached the
    /// `INT`: a `mov ah,4Ch` the run jumped over says nothing about it, so
    /// the service is unresolved and returns.
    #[test]
    fn a_service_number_across_a_branch_does_not_terminate() {
        let bytes = scored_com(&[
            0xeb, 0x03, // 0x100: jmp 0x105
            0xb4, 0x4c, // 0x102: mov ah,4ch -- actually skipped
            0x90, // 0x104: also skipped
            0xcd, 0x21, // 0x105: int 0x21, AH unknown on this path
            0x90, // 0x107: reachable, because the service returns
        ]);
        let path = write_com_fixture("dos-branch", &bytes);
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
        assert!(
            graph
                .blocks
                .iter()
                .flat_map(|block| &block.instructions)
                .any(|instruction| instruction.address == 0x107),
            "an unresolved service was treated as terminating: {:?}",
            graph.warnings
        );
        std::fs::remove_file(path).unwrap();
    }

    /// `mov ax,251Bh`; `mov dx,0x0112`; `int 21h`: `SET INTERRUPT VECTOR`
    /// names the handler at `0x112`, which no branch of the program reaches.
    #[test]
    fn set_interrupt_vector_names_the_handler_to_discover() {
        let bytes = scored_com(&[
            0xb8, 0x1b, 0x25, // mov ax, 0x251b
            0xba, 0x12, 0x01, // mov dx, 0x0112
            0xcd, 0x21, // int 0x21 (set interrupt vector 1Bh)
            0xcd, 0x20, // int 0x20 (terminate)
            0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // padding
            0xb8, 0x01, 0x00, // 0x112: mov ax, 0x0001, the handler
            0xc3, // 0x115: ret
        ]);
        let path = write_com_fixture("dos-register", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let discovery = crate::discovery::discover(
            &image,
            crate::discovery::DiscoveryLimits::default(),
        );
        let handler = discovery
            .candidates
            .iter()
            .find(|candidate| candidate.address == 0x112)
            .unwrap_or_else(|| {
                panic!(
                    "the installed handler is not a candidate: {:?}",
                    discovery.warnings
                )
            });
        let evidence = handler
            .evidence
            .iter()
            .find_map(|evidence| match evidence {
                crate::discovery::CandidateEvidence::DosVectorRegistration { witness } => {
                    Some(**witness)
                }
                _ => None,
            })
            .expect("the handler is discovered through the registration");
        assert_eq!(evidence.source, 0x106);
        assert_eq!(evidence.code_base, 0x0);
        assert_eq!(evidence.handler_offset, 0x112);
        assert_eq!(evidence.vector, Some(0x1b));
        // `DX` alone does not make a registration: the `INT 21/AH=35h`
        // reader is not a registration, and neither is a bare `INT 21h`.
        let bytes = scored_com(&[0xba, 0x12, 0x01, 0xcd, 0x21, 0x90]);
        let path = write_com_fixture("dos-no-register", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let discovery = crate::discovery::discover(
            &image,
            crate::discovery::DiscoveryLimits::default(),
        );
        assert!(
            !discovery.candidates.iter().any(|candidate| candidate.address == 0x112),
            "an interrupt with no proven service names a handler: {:?}",
            discovery.warnings
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn vector_registration_does_not_assume_ds_is_the_code_segment() {
        // COM starts with DS=CS, but an unknown write to DS invalidates it.
        // The valid-looking code at 0112h must not become a handler root.
        let bytes = scored_com(&[
            0x8e, 0xdb, // mov ds,bx: unknown selector
            0xb8, 0x1b, 0x25, // mov ax,251bh
            0xba, 0x12, 0x01, // mov dx,0112h
            0xcd, 0x21, // set vector
            0xcd, 0x20, // terminate
            0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
            0xb8, 0x01, 0x00, 0xc3, // 0112h: plausible but unproven handler
        ]);
        let path = write_com_fixture("dos-register-unknown-ds", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let discovery = crate::discovery::discover(
            &image,
            crate::discovery::DiscoveryLimits::default(),
        );
        assert!(!discovery.candidates.iter().any(|candidate| {
            candidate.evidence.iter().any(|evidence| matches!(
                evidence,
                crate::discovery::CandidateEvidence::DosVectorRegistration { .. }
            ))
        }), "unknown DS manufactured a callback root");
        std::fs::remove_file(path).unwrap();
    }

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
            crate::decompile::profile::X86_16_LEAF_AL_EXIT_PROFILE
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
            let expected_callback = match name {
                "TFDED.COM" => Some((0x104, 0x776, 0, 0x104, 0x62)),
                "END.EXE" => Some((0x12c17, 0x10194, 0x10000, 0x2c17, 0x1c)),
                "MAIN.EXE" => Some((0x1c6bf, 0x1b316, 0x10000, 0xc6bf, 0x1c)),
                "OPEN.EXE" => Some((0x1289f, 0x10194, 0x10000, 0x289f, 0x1c)),
                _ => None,
            };
            if let Some((target, source, base, offset, vector)) = expected_callback {
                assert!(discovery.candidates.iter().any(|candidate| candidate.address == target
                    && candidate.evidence.iter().any(|evidence| matches!(evidence,
                        crate::discovery::CandidateEvidence::DosVectorRegistration { witness }
                            if witness.source == source && witness.code_base == base
                                && witness.handler_offset == offset && witness.vector == Some(vector)))),
                    "{name}: expected registered callback {target:#x} missing");
            }
            let mut counts = [0usize; 3];
            let mut opaque = BTreeMap::<String, usize>::new();
            let mut complete_ssa = 0;
            let mut warnings = 0;
            for candidate in &discovery.candidates {
                for evidence in &candidate.evidence {
                    if let crate::discovery::CandidateEvidence::DosVectorRegistration { witness } = evidence {
                        println!("CALLBACK {name}: target={:#x} source={:#x} ds_base={:#x} offset={:#x} vector={:?}",
                            candidate.address, witness.source, witness.code_base,
                            witness.handler_offset, witness.vector);
                    }
                }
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

    /// Local acceptance probe for one real program. Diagnostic output only:
    /// it reports what discovery and analysis actually reached in TFDED.COM
    /// around `INT 21h`, rather than asserting completeness.
    #[test]
    #[ignore = "requires local F:/test/SGYJ DOS corpus"]
    fn local_tfded_registration_probe() {
        let path = std::path::Path::new("F:/test/SGYJ").join("TFDED.COM");
        let image = crate::image::Image::open(&path).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        println!(
            "IMAGE size={} entry={:?} format={} segments={:?}",
            bytes.len(),
            image.native_entry(),
            image.info.format,
            image.info.segments
        );
        let mut sites = Vec::new();
        for offset in 0..bytes.len().saturating_sub(1) {
            if bytes[offset] == 0xcd && bytes[offset + 1] == 0x21 {
                let start = offset.saturating_sub(24);
                let hex = bytes[start..offset + 2]
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                sites.push(format!(
                    "int21 file={offset:#06x} addr={addr:#06x} before=[{hex}]",
                    addr = offset as u64 + 0x100,
                ));
            }
        }
        println!("INT21 SITES {}\n{}", sites.len(), sites.join("\n"));

        let limits = crate::discovery::DiscoveryLimits {
            max_candidates: 20_000,
            max_instructions: 1_000_000,
            max_scan_bytes: 0,
        };
        let discovery = crate::discovery::discover(&image, limits);
        let handler = discovery.candidates.iter().find(|candidate| candidate.address == 0x104)
            .expect("real INT 62h handler was not recovered");
        assert!(handler.evidence.iter().any(|evidence| matches!(evidence,
            crate::discovery::CandidateEvidence::DosVectorRegistration { witness }
                if witness.source == 0x776 && witness.code_base == 0
                    && witness.handler_offset == 0x104 && witness.vector == Some(0x62))));
        assert_eq!(discovery.candidates.len(), 4);
        assert!(crate::dos_service::function_preserves_ds(&image, 0x7b0));
        assert!(crate::dos_service::function_preserves_ds(&image, 0x7d0));
        println!(
            "DISCOVERY status={:?} candidates={} warnings={:?}",
            discovery.status,
            discovery.candidates.len(),
            discovery.warnings
        );
        for candidate in &discovery.candidates {
            println!(
                "CANDIDATE {:#06x} {:?} evidence={:?}",
                candidate.address, candidate.confidence, candidate.evidence
            );
        }
        let mut reached_int21 = 0usize;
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
            println!(
                "GRAPH {:#06x} blocks={} status={:?} warnings={:?}",
                candidate.address,
                graph.blocks.len(),
                graph.status,
                graph.warnings
            );
            let facts =
                crate::dos_service::function_entry_facts(&image, candidate.address, &graph.blocks);
            for block in &graph.blocks {
                println!(
                    "  BLOCK {:#06x} succ={:x?} entry_facts={:?}",
                    block.start,
                    block.successors,
                    facts.get(&block.start)
                );
                if candidate.address == 0x100 {
                    for instruction in &block.instructions {
                        if instruction.text.contains("int 21") {
                            reached_int21 += 1;
                        }
                        println!(
                            "    {:#06x}:{} {}",
                            instruction.address, instruction.bytes, instruction.text
                        );
                    }
                } else {
                    let text = block
                        .instructions
                        .iter()
                        .map(|instruction| {
                            format!("{:#06x}:{} {}", instruction.address, instruction.bytes, instruction.text)
                        })
                        .collect::<Vec<_>>()
                        .join(" | ");
                    println!("    {text}");
                }
            }
        }
        println!("REACHED INT21 IN GRAPHS {reached_int21}");

        let handler_graph = crate::analysis::analyze_function(&image, 0x104,
            crate::analysis::Limits { max_instructions: 4000, max_blocks: 1000 }).unwrap();
        for (jump, table, rows) in [(0x16e, 0x6c8, 8), (0x340, 0x688, 16), (0x35f, 0x6a8, 24)] {
            let evidence = handler_graph.blocks.iter().flat_map(|block| &block.instructions)
                .find(|record| record.address == jump).and_then(|record| record.jump_table.as_deref())
                .expect("conditional static-image dispatch missing");
            assert_eq!(evidence.table_address, table);
            assert_eq!(evidence.entries.len(), rows);
            assert!(crate::dos_switch::open_selector(evidence));
            assert!(evidence.assumptions.iter().any(|text| text.contains("runtime writes")));
        }
        assert_eq!(handler_graph.status, crate::analysis::AnalysisStatus::Partial);
        assert!(handler_graph.warnings.iter().any(|warning| warning.contains("conditional static-image")));
    }

    /// Local acceptance evidence for TFDED.COM's three CS-relative dispatch
    /// tables: which words are static, which reachable stores provably patch
    /// them, and what the INT 62h installation proves about the handler's CS.
    ///
    /// This does not close any dispatch. It records the opposite for the
    /// "runtime stability" assumption: a reachable `stosb` stores through
    /// `ES:DI` with a caller-derived DI. A local arithmetic witness aliases
    /// a table offset. This is not a complete executed call/redispatch trace;
    /// path feasibility and callee state still need independent validation.
    #[test]
    #[ignore = "requires local F:/test/SGYJ DOS corpus"]
    fn local_tfded_dispatch_table_write_and_cs_evidence() {
        use iced_x86::{
            Decoder, DecoderOptions, InstructionInfoFactory, OpAccess, OpKind, Register,
        };

        const LOAD: u64 = 0x100;
        let path = std::path::Path::new("F:/test/SGYJ").join("TFDED.COM");
        let image = crate::image::Image::open(&path).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let word_at = |at: &[u8], address: u64| -> u16 {
            let offset = (address - LOAD) as usize;
            u16::from_le_bytes([at[offset], at[offset + 1]])
        };
        let executable = |value: u16| -> bool {
            u64::from(value) >= LOAD && u64::from(value) < LOAD + bytes.len() as u64
        };
        let decode = |record: &crate::analysis::InstructionRecord| -> iced_x86::Instruction {
            let mut decoder = Decoder::with_ip(
                16,
                record.bytes.as_slice(),
                record.address,
                DecoderOptions::NONE,
            );
            let instruction = decoder.decode();
            assert!(!instruction.is_invalid(), "{:#x}", record.address);
            assert_eq!(instruction.len() as u32, record.size, "{:#x}", record.address);
            instruction
        };
        let constant_offsets = |address: u64, code: &[u8], size: u32| -> Vec<u64> {
            let mut decoder = Decoder::with_ip(16, code, address, DecoderOptions::NONE);
            let instruction = decoder.decode();
            assert!(!instruction.is_invalid(), "{address:#x}");
            assert_eq!(instruction.len() as u32, size, "{address:#x}");
            let mut info = InstructionInfoFactory::new();
            let details = info.info(&instruction);
            let mut found = Vec::new();
            for index in 0..instruction.op_count() {
                if instruction.op_kind(index) != OpKind::Memory
                    || !matches!(
                        details.op_access(index),
                        OpAccess::Write
                            | OpAccess::CondWrite
                            | OpAccess::ReadWrite
                            | OpAccess::ReadCondWrite
                    )
                {
                    continue;
                }
                // Only an address with no register term is proved by the
                // instruction itself; `[bx]`, `[bx+di]` and strings stay out.
                if instruction.memory_base() == Register::None
                    && instruction.memory_index() == Register::None
                {
                    found.push(instruction.memory_displacement64());
                }
            }
            found
        };

        let limits = crate::analysis::Limits {
            max_instructions: 4000,
            max_blocks: 1000,
        };
        let mut entries = vec![0x104_u64];
        let mut seen = BTreeSet::new();
        let mut graphs = Vec::new();
        while let Some(entry) = entries.pop() {
            if !seen.insert(entry) || seen.len() > 16 {
                continue;
            }
            let graph = crate::analysis::analyze_function(&image, entry, limits).unwrap();
            for target in &graph.call_targets {
                if !seen.contains(target) {
                    entries.push(*target);
                }
            }
            graphs.push(graph);
        }
        let handler = graphs
            .iter()
            .find(|graph| graph.entry == 0x104)
            .expect("the handler graph was analyzed");
        assert_eq!(handler.status, crate::analysis::AnalysisStatus::Partial);

        let audit = crate::dos_switch::write_audit(handler, 0x688, 0x6e7);
        assert!(audit.unresolved_sites.contains(&0x124)); // implicit MOVSW write
        assert!(audit.unresolved_sites.contains(&0x396)); // ES:DI STOSB may alias
        assert!(audit.unresolved_sites.contains(&0x46f)); // DS store, not assumed CS
        println!("HANDLER WRITE AUDIT {audit:?}");
        let mut records = Vec::new();
        for graph in &graphs {
            records.extend(graph.blocks.iter().flat_map(|block| &block.instructions));
        }
        records.sort_by_key(|record| record.address);
        records.dedup_by_key(|record| record.address);
        let record_at = |address: u64| {
            records
                .iter()
                .copied()
                .find(|record| record.address == address)
                .unwrap_or_else(|| panic!("{address:#x} was not decoded"))
        };

        // 1. Each dispatch's static target rows are the image words.
        for (jump, table, rows) in [(0x16e_u64, 0x6c8_u64, 8_usize), (0x340, 0x688, 16), (0x35f, 0x6a8, 24)] {
            let evidence = record_at(jump)
                .jump_table
                .as_deref()
                .unwrap_or_else(|| panic!("{jump:#x}: dispatch evidence missing"));
            assert_eq!(evidence.table_address, table, "{jump:#x}");
            assert_eq!(evidence.entries.len(), rows, "{jump:#x}");
            assert!(crate::dos_switch::open_selector(evidence), "{jump:#x}");
            for (index, entry) in evidence.entries.iter().enumerate() {
                let address = table + 2 * index as u64;
                assert_eq!(entry.entry_address, address, "{jump:#x} row {index}");
                assert_eq!(
                    entry.target_address,
                    u64::from(word_at(&bytes, address)),
                    "{jump:#x} row {index}"
                );
            }
        }
        // The selector spans, from the instructions at each dispatch: a word
        // byte (256 rows), a masked byte (16 rows) and a masked low byte
        // (32 rows). Only the mapped prefix is listed above.
        assert_eq!(&bytes[0x160 - LOAD as usize..0x16e - LOAD as usize],
            &[0x32, 0xe4, 0x2e, 0x88, 0x26, 0x51, 0x02, 0x03, 0xc0, 0x05, 0xc8, 0x06, 0x8b, 0xd8]);
        assert_eq!(0x6c8_u64 + 2 * 0xff, 0x8c6);
        assert_eq!(0x688_u64 + 0x1e, 0x6a6);
        assert_eq!(0x6a8_u64 + 0x3e, 0x6e6);

        // 2. The handler prologue copies four bytes into 0x6d8..0x6db, which
        // is rows 8-9 of the 0x6c8 span and rows 24-25 of the 0x6a8 span.
        assert_eq!(
            &bytes[0x118 - LOAD as usize..0x126 - LOAD as usize],
            &[0x8c, 0xce, 0x8e, 0xde, 0x8e, 0xc6, 0xbe, 0xdc, 0x06, 0xbf, 0xd8, 0x06, 0xa5, 0xa5]
        );
        assert_eq!(word_at(&bytes, 0x6dc), 0xff00);
        assert_eq!(word_at(&bytes, 0x6de), 0xaa55);
        let mut patched = bytes.clone();
        let source = 0x6dc - LOAD as usize;
        let destination = 0x6d8 - LOAD as usize;
        let copied = patched[source..source + 4].to_vec();
        patched[destination..destination + 4].copy_from_slice(&copied);
        assert_eq!(word_at(&bytes, 0x6d8), 0x0000);
        assert_eq!(word_at(&bytes, 0x6da), 0x0000);
        assert_eq!(word_at(&patched, 0x6d8), 0xff00);
        assert_eq!(word_at(&patched, 0x6da), 0xaa55);
        for address in (0x6d8_u64..=0x6e6).step_by(2) {
            assert!(
                !executable(word_at(&patched, address)),
                "{address:#x} becomes an executable target after the prologue copy"
            );
        }

        // 3. Constant-address stores in the reachable handler code. The two
        // DS stores are code-segment writes because the same block executes
        // `push cs; pop ds` first.
        let mut constant_stores = Vec::new();
        for record in &records {
            for displacement in constant_offsets(
                record.address,
                record.bytes.as_slice(),
                record.size,
            ) {
                if (0x688..=0x6e7).contains(&displacement) {
                    constant_stores.push((record.address, displacement, record.text.clone()));
                }
            }
        }
        constant_stores.sort();
        constant_stores.dedup();
        println!("CONSTANT STORES IN 0x688..=0x6e7: {constant_stores:?}");
        assert_eq!(
            constant_stores
                .iter()
                .map(|(_, displacement, _)| *displacement)
                .collect::<Vec<_>>(),
            vec![0x6da_u64, 0x6db]
        );
        assert_eq!(constant_stores[0].0, 0x46f);
        assert_eq!(constant_stores[1].0, 0x473);
        assert_eq!(&bytes[0x46d - LOAD as usize..0x477 - LOAD as usize],
            &[0x0e, 0x1f, 0x86, 0x1e, 0xda, 0x06, 0x88, 0x1e, 0xdb, 0x06]);
        // No constant store writes rows 0-23 of the 0x6a8 span (0x688..0x6d7).
        assert!(constant_stores.iter().all(|(_, displacement, _)| *displacement >= 0x6d8));

        // Control: the same check reports a constant CS store into a table
        // row, so the empty 0x688..0x6d7 result is not vacuous.
        assert_eq!(
            constant_offsets(LOAD, &[0x2e, 0xa3, 0xd8, 0x06], 4),
            vec![0x6d8]
        );

        // 4. ES at the table writes. The handler graph's own ES writes are
        // the entry normalization (ES=CS), `push cs; pop es`, the palette
        // setup (AX=CS), and the final `pop es` of the IRET path. The only
        // ES=A000 write is in the 0x266 callee reached from the 0x18c path,
        // which ends at 0x24d and never reaches the render loop.
        let mut handler_es_writes = Vec::new();
        let mut info = InstructionInfoFactory::new();
        for record in handler.blocks.iter().flat_map(|block| &block.instructions) {
            let instruction = decode(record);
            for used in info.info(&instruction).used_registers() {
                if used.register() == Register::ES
                    && matches!(
                        used.access(),
                        OpAccess::Write
                            | OpAccess::CondWrite
                            | OpAccess::ReadWrite
                            | OpAccess::ReadCondWrite
                    )
                {
                    handler_es_writes.push(record.address);
                }
            }
        }
        handler_es_writes.sort();
        handler_es_writes.dedup();
        assert_eq!(handler_es_writes, vec![0x11c, 0x176, 0x1f8, 0x24d]);
        assert_eq!(&bytes[0x118 - LOAD as usize..0x11e - LOAD as usize],
            &[0x8c, 0xce, 0x8e, 0xde, 0x8e, 0xc6]);
        assert_eq!(&bytes[0x175 - LOAD as usize..0x177 - LOAD as usize], &[0x0e, 0x07]);
        assert_eq!(&bytes[0x1f6 - LOAD as usize..0x1fa - LOAD as usize],
            &[0x8c, 0xc8, 0x8e, 0xc0]);
        assert_eq!(&bytes[0x24d - LOAD as usize..0x25e - LOAD as usize],
            &[0x07, 0x1f, 0x61, 0xb0, 0x00, 0xfa, 0x2e, 0x8b, 0x26, 0x64, 0x02,
              0x2e, 0x8e, 0x16, 0x62, 0x02, 0xcf]);
        assert_eq!(&bytes[0x278 - LOAD as usize..0x27d - LOAD as usize],
            &[0xb8, 0x00, 0xa0, 0x8e, 0xc0]);
        assert_eq!(record_at(0x24a).text, "call 0298h");
        assert_eq!(record_at(0x297).text, "ret");

        // Bounded ES dataflow over the handler CFG: `ES=CS` is the only state
        // at the prologue copy and at the render store.
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        enum Es {
            Cs,
            Other,
        }
        let es_effect = |address: u64| -> Option<Es> {
            match address {
                0x11c | 0x176 | 0x1f8 => Some(Es::Cs),
                0x24d => Some(Es::Other),
                _ => None,
            }
        };
        let block_at = |start: u64| {
            handler
                .blocks
                .iter()
                .find(|block| block.start == start)
                .unwrap_or_else(|| panic!("block {start:#x} missing"))
        };
        let mut es_state = std::collections::BTreeMap::new();
        es_state.insert(handler.entry, Es::Other);
        let mut queue = vec![handler.entry];
        while let Some(start) = queue.pop() {
            let incoming = es_state[&start];
            let mut leaving = incoming;
            for record in &block_at(start).instructions {
                if let Some(effect) = es_effect(record.address) {
                    leaving = effect;
                }
                if record.address == 0x124 {
                    assert_eq!(leaving, Es::Cs, "prologue movsw does not run with ES=CS");
                }
                if record.address == 0x396 {
                    assert_eq!(leaving, Es::Cs, "render stosb does not run with ES=CS");
                }
            }
            for successor in &block_at(start).successors {
                let joined = match es_state.get(successor) {
                    Some(previous) if *previous != leaving => Es::Other,
                    _ => leaving,
                };
                if es_state.get(successor) != Some(&joined) {
                    es_state.insert(*successor, joined);
                    queue.push(*successor);
                }
            }
        }
        assert_eq!(es_state.get(&0x396), Some(&Es::Cs));
        assert_eq!(es_state.get(&0x32e), Some(&Es::Cs));

        // 5. The aliasing witness. `DI` at the render stores is computed from
        // a caller-supplied word (SI stream) and byte, and the arithmetic
        // covers the whole 16-bit offset space: for w0=0x0008, w1=0x0320 the
        // word at 0x142 is 0x688, the first row of the 0x688 table.
        assert_eq!(&bytes[0x138 - LOAD as usize..0x146 - LOAD as usize],
            &[0x8b, 0xf8, 0xd1, 0xe0, 0xd1, 0xe0, 0x03, 0xf8, 0x03, 0xf9, 0x81, 0xc7, 0x80, 0x0c]);
        let mut ax = 0x0320_u16;
        for _ in 0..4 {
            ax = ax.wrapping_shl(1);
        }
        let mut di = ax;
        for _ in 0..2 {
            ax = ax.wrapping_shl(1);
        }
        di = di.wrapping_add(ax);
        di = di.wrapping_add(0x0008);
        di = di.wrapping_add(0x0c80);
        assert_eq!(di, 0x0688);
        // Command 6 of the 0x16e table reaches 0x326 and the 0x340 subcommand
        // 0xA0 selects table row 10 (0x392), whose fall-through is the store.
        assert_eq!(record_at(0x16e).jump_table.as_deref().unwrap().entries[6].target_address, 0x326);
        assert_eq!(record_at(0x340).jump_table.as_deref().unwrap().entries[10].target_address, 0x392);
        assert_eq!(&bytes[0x392 - LOAD as usize..0x397 - LOAD as usize],
            &[0x80, 0xe9, 0x9e, 0xac, 0xaa]);
        // One written byte changes entry 0 from 0x344 to 0x3b7, which is a
        // decoded instruction inside another block. This is a local alias
        // calculation, not an executed end-to-end mutation/redispatch proof.
        assert_eq!(word_at(&bytes, 0x688), 0x0344);
        let redirected = (word_at(&bytes, 0x688) & 0xff00) | 0x00b7;
        assert_eq!(redirected, 0x03b7);
        assert!(executable(redirected));
        record_at(0x3b7);
        // The existing 16-bit IR already models both stores as exact
        // real-mode ES:DI string effects; this test supplies the concrete
        // CS/DI values it does not evaluate.
        let ir = crate::ir::lift_function_for_schema(
            handler,
            crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION,
        );
        for (address, op, bits) in [
            (0x124_u64, crate::ir::X86StringOp::Move, 16_u16),
            (0x396, crate::ir::X86StringOp::Store, 8),
        ] {
            let lifted = ir
                .blocks
                .iter()
                .flat_map(|block| &block.instructions)
                .find(|instruction| instruction.address == address)
                .unwrap_or_else(|| panic!("{address:#x} was not lifted"));
            assert_eq!(lifted.status, crate::ir::LiftStatus::Exact, "{address:#x}");
            assert!(
                lifted.effects.iter().any(|effect| matches!(effect,
                    crate::ir::Effect::X86StringReal { op: found, element_bits, .. }
                        if *found == op && *element_bits == bits)),
                "{address:#x}: {:?}",
                lifted.effects
            );
        }

        // 6. The installation proves CS for the INT entry. DS:DX is the COM
        // load segment:0x104, the TSR keep size covers every handler/table
        // address below 0x710, and the handler itself normalizes DS=ES=CS.
        assert_eq!(&bytes[0x770 - LOAD as usize..0x778 - LOAD as usize],
            &[0xb8, 0x62, 0x25, 0xba, 0x04, 0x01, 0xcd, 0x21]);
        assert_eq!(&bytes[0x7a0 - LOAD as usize..0x7b0 - LOAD as usize],
            &[0xba, 0x18, 0x07, 0xd1, 0xea, 0xd1, 0xea, 0xd1, 0xea, 0xd1, 0xea,
              0xb8, 0x00, 0x31, 0xcd, 0x21]);
        assert_eq!(0x718_u16 >> 4, 0x71);
        assert_eq!(0x71_u64 * 16, 0x710);
        for address in [0x104_u64, 0x16e, 0x340, 0x35f, 0x396, 0x46f, 0x6e7] {
            assert!(address < 0x710, "{address:#x} is outside the TSR resident region");
        }
        assert_eq!(&bytes[0x118 - LOAD as usize..0x11e - LOAD as usize],
            &[0x8c, 0xce, 0x8e, 0xde, 0x8e, 0xc6]);
        let discovery = crate::discovery::discover(
            &image,
            crate::discovery::DiscoveryLimits {
                max_candidates: 20_000,
                max_instructions: 1_000_000,
                max_scan_bytes: 0,
            },
        );
        assert!(
            discovery.candidates.iter().any(|candidate| candidate.address == 0x104
                && candidate.evidence.iter().any(|evidence| matches!(evidence,
                    crate::discovery::CandidateEvidence::DosVectorRegistration { witness }
                        if witness.source == 0x776 && witness.code_base == 0
                            && witness.handler_offset == 0x104 && witness.vector == Some(0x62)))),
            "the INT 62h registration witness is missing"
        );

        println!(
            "TFDED TABLES jump/base/listed/span: 0x16e/0x6c8/8/0x6c8..=0x8c6, \
             0x340/0x688/16/0x688..=0x6a6, 0x35f/0x6a8/24/0x6a8..=0x6e6"
        );
        println!(
            "PROLOGUE 0x124..=0x125 copies 0x6dc..0x6df to 0x6d8..0x6db \
             (non-executable after the copy)"
        );
        println!(
            "LOCAL ALIAS CALCULATION w0=0x0008 w1=0x0320 command=6 subcommand=0xa0 -> DI=0x688; \
             candidate stosb at 0x396; full call-path feasibility not executed"
        );
        println!(
            "CS evidence: install 0x770/0x776 DS:DX=load:0x104, entry normalizes DS=ES=CS, \
             TSR keep 0x710 bytes > highest dispatch address"
        );
    }

    #[test]
    fn current_decompile_pipeline_selects_real_mode_without_rewriting_frozen_rows() {
        use crate::decompile::{pipeline, profile};
        let bytes = scored_com(&[0xb8, 1, 0, 0x05, 2, 0, 0xa3, 0, 2, 0xc3]);
        let path = write_com_fixture("dos-native-pipeline", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let mut graph = crate::analysis::analyze_function(&image, 0x100,
            crate::analysis::Limits { max_instructions: 64, max_blocks: 16 }).unwrap();
        for format in [com::FORMAT, FORMAT] {
            graph.format = format.to_owned();
            let output = pipeline::run(&graph, &pipeline::Context::current());
            assert_eq!(profile::base_profile_id(output.profile.id), profile::X86_16_LEAF_AL_EXIT_PROFILE);
            assert_eq!(output.ir.schema_version, crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION);
            assert!(output.fallback.is_none(), "{:?}", output.fallback);
            assert_eq!(output.ir.opaque_count, 0);
            let text = output.decompilation.lines.iter().map(|line| line.text.as_str()).collect::<Vec<_>>().join("\n");
            assert!(!text.contains("unsupported instruction architecture"), "{text}");
            assert!(text.contains("= 3;"), "{text}");
            let frozen = profile::profile(profile::X86_16_PROFILE).unwrap();
            assert_eq!(profile::for_graph(frozen, &graph).id, frozen.id);
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn current_decompile_keeps_interrupt_inputs_and_row_129_stays_frozen() {
        use crate::decompile::{pipeline, profile};
        // INT 21h AH=09h with DS:DX, and INT 16h AH=0: the writes that
        // define AX and DX were dead before row 130.
        for (name, code, needles) in [
            (
                "dos-int-21-inputs",
                &[0xba, 0xd2, 0x05, 0xb4, 0x09, 0xcd, 0x21, 0xc3][..],
                &["0x84", "__insert8_into16_at8(ax, 9)", "ds_base", "0x5d2"][..],
            ),
            (
                "dos-int-21-exec-pointer-inputs",
                // REKO3 08CAh: BX=056Dh, ES=DS, AX=4B00h.
                &[0xbb, 0x6d, 0x05, 0x8c, 0xd8, 0x8e, 0xc0,
                  0xb8, 0x00, 0x4b, 0xcd, 0x21, 0xc3][..],
                &["0x4b00", "ds_base", "0x56d"][..],
            ),
            (
                "dos-int-16-inputs",
                &[0x32, 0xe4, 0xcd, 0x16, 0xc3][..],
                &["0x58", "__insert8_into16_at8(ax, 0)"][..],
            ),
            (
                "dos-consecutive-int-inputs",
                // The first handler makes DS unknown. The second call
                // must still read that symbolic DS, not drop the argument.
                &[0xba, 0xd2, 0x05, 0xb4, 0x09, 0xcd, 0x21,
                  0xb4, 0x09, 0xcd, 0x21, 0xc3][..],
                &["unknown_ds_base_105", "__insert8_into16_at8(ax, 9)", "0x5d2"][..],
            ),
        ] {
            let path = write_com_fixture(name, &scored_com(code));
            let image = crate::image::Image::open(&path).unwrap();
            let graph = crate::analysis::analyze_function(
                &image,
                0x100,
                crate::analysis::Limits {
                    max_instructions: 64,
                    max_blocks: 16,
                },
            )
            .unwrap();
            let current = pipeline::run(&graph, &pipeline::Context::current());
            assert_eq!(
                profile::base_profile_id(current.profile.id),
                profile::X86_16_LEAF_AL_EXIT_PROFILE
            );
            let text = current
                .decompilation
                .lines
                .iter()
                .map(|line| line.text.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            for needle in needles {
                assert!(text.contains(needle), "{name}: {text}");
            }
            assert!(!text.contains("/* unknown arguments */"), "{name}: {text}");

            // The same graph under frozen row 129 keeps its old text: the
            // call lists no inputs and the writes stay dead. (Row 129 also
            // lacks call-site evidence, so its call prints no argument
            // marker at all: the absence of the value is the freeze.)
            let frozen = profile::profile(profile::X86_16_MEMORY_EXCHANGE_PROFILE).unwrap();
            let old = pipeline::run(&graph, &pipeline::Context::for_profile(frozen));
            assert_eq!(
                profile::base_profile_id(old.profile.id),
                profile::X86_16_MEMORY_EXCHANGE_PROFILE
            );
            assert_eq!(
                old.ir.schema_version,
                crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION
            );
            let old_text = old
                .decompilation
                .lines
                .iter()
                .map(|line| line.text.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            assert!(!old_text.contains(needles[needles.len() - 1]), "{name}: {old_text}");
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn named_dos_services_preserve_only_their_documented_segment_bases() {
        use crate::decompile::{pipeline, profile};
        // After the interrupt the code reads both DS and ES, so an unpreserved
        // base is named as the handler's result. AH=30h and AH=4Ah document no
        // DS/ES output; AH=35h returns ES:BX and keeps only DS; AH=09h keeps
        // neither under this model.
        for (name, ah, ds_preserved, es_preserved) in [
            ("dos-int-30-segments", 0x30, true, true),
            ("dos-int-4a-segments", 0x4a, true, true),
            ("dos-int-35-segments", 0x35, true, false),
            ("dos-int-09-segments", 0x09, false, false),
        ] {
            let path = write_com_fixture(
                name,
                &scored_com(&[
                    0xb4, ah, 0xcd, 0x21, // mov ah, <service>; int 21h
                    0x8c, 0xd8, 0x26, 0xa3, 0x34, 0x12, // mov ax,ds; mov es:[1234h],ax
                    0x8c, 0xc0, 0xa3, 0x36, 0x12, // mov ax,es; mov [1236h],ax
                    0xc3, // ret
                ]),
            );
            let image = crate::image::Image::open(&path).unwrap();
            let graph = crate::analysis::analyze_function(
                &image,
                0x100,
                crate::analysis::Limits {
                    max_instructions: 64,
                    max_blocks: 16,
                },
            )
            .unwrap();
            let current = pipeline::run(&graph, &pipeline::Context::current());
            assert_eq!(
                profile::base_profile_id(current.profile.id),
                profile::X86_16_LEAF_AL_EXIT_PROFILE
            );
            let text = current
                .decompilation
                .lines
                .iter()
                .map(|line| line.text.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            assert_eq!(
                !text.contains("__result_ds_base"),
                ds_preserved,
                "{name}: {text}"
            );
            assert_eq!(
                !text.contains("__result_es_base"),
                es_preserved,
                "{name}: {text}"
            );
            if ds_preserved {
                assert!(text.contains("ds_base >> 4"), "{name}: {text}");
            }
            if es_preserved {
                assert!(text.contains("es_base >> 4"), "{name}: {text}");
            }
            std::fs::remove_file(path).unwrap();
        }
    }

    /// A callee source that answers one function's observed entry reads, as
    /// the stored reader does.
    struct HelperInputs {
        entry: u64,
        inputs: std::sync::Arc<crate::decompile::callee_reads::RealModeInputs>,
    }

    impl crate::decompile::calls::CalleeSource for HelperInputs {
        fn real_mode_inputs(
            &self,
            address: u64,
            profile: &'static crate::decompile::profile::SemanticProfile,
        ) -> Option<std::sync::Arc<crate::decompile::callee_reads::RealModeInputs>> {
            (address == self.entry && profile.has_real_mode_inputs()).then(|| self.inputs.clone())
        }
    }

    #[test]
    fn a_proven_near_leaf_keeps_untouched_dx_but_not_written_ax() {
        use crate::decompile::{callee_reads, pipeline, profile};
        let helper = [0x3c,0x61,0x72,0x06,0x3c,0x7a,0x77,0x02,0x2c,0x20,0xc3];
        let mut body = vec![0xba,0x56,0x05,0xe8,0x0a,0x00,0x89,0x16,0x34,0x12,0xc3];
        body.resize(16,0x90);
        body.extend_from_slice(&helper);
        let path = write_com_fixture("dos-leaf-state", &scored_com(&body));
        let image = crate::image::Image::open(&path).unwrap();
        let row = profile::profile(profile::X86_16_LEAF_STATE_PROFILE).unwrap();
        let inputs = callee_reads::real_mode_inputs(&image,0x110,row).unwrap();
        assert!(inputs.preserved.iter().any(|p| p.name == "edx" && !p.segment));
        assert!(inputs.preserved.iter().any(|p| p.name == "ds" && p.segment));
        assert!(!inputs.preserved.iter().any(|p| p.name == "eax"));
        let answers = HelperInputs { entry:0x110, inputs:std::sync::Arc::new(inputs) };
        let graph = crate::analysis::analyze_function(&image,0x100,
            crate::analysis::Limits {max_instructions:64,max_blocks:16}).unwrap();
        let text = |id| pipeline::run_with(&graph,&pipeline::Context::for_profile(profile::profile(id).unwrap()),&answers)
            .decompilation.lines.iter().map(|l|l.text.as_str()).collect::<Vec<_>>().join("\n");
        let current = text(profile::X86_16_LEAF_STATE_PROFILE);
        assert!(current.contains("= 0x556;"),"{current}");
        assert!(!current.contains("__result_edx"),"{current}");
        assert!(current.contains("real-mode callee effects are not modeled"),"{current}");
        let old = text(profile::X86_16_SERVICE_NOTES_PROFILE);
        assert!(old.contains("__result_edx"),"{old}");
        assert!(!old.contains("= 0x556;"),"{old}");
        let frozen = callee_reads::real_mode_inputs(&image,0x110,
            profile::profile(profile::X86_16_SERVICE_NOTES_PROFILE).unwrap()).unwrap();
        assert!(frozen.preserved.is_empty());
        std::fs::remove_file(path).unwrap();
    }

    /// A complete near leaf that writes only `AL` leaves `AH` proved: row137
    /// merges that preserved slice into the call's symbolic result, so `AL`
    /// stays a call result while `AH` is the value from before the call.
    /// Row136 keeps its whole-register certificate unchanged.
    #[test]
    fn a_leaf_that_writes_al_only_keeps_ah_across_the_call() {
        use crate::decompile::hir::Op;
        use crate::decompile::{callee_reads, pipeline, profile};
        // 0x100: mov ah,[0x1234]; mov al,7; call 0x115; mov dl,ah;
        //        mov [0x1234],dl; mov [0x1235],al; ret
        // 0x115: inc al; ret
        let body = [
            0x8a, 0x26, 0x34, 0x12, // mov ah, [0x1234]
            0xb0, 0x07, // mov al, 7
            0xe8, 0x0c, 0x00, // call 0x115
            0x88, 0xe2, // mov dl, ah
            0x88, 0x16, 0x34, 0x12, // mov [0x1234], dl
            0x88, 0x06, 0x35, 0x12, // mov [0x1235], al
            0xc3, // ret
            0x90, // filler
            0xfe, 0xc0, // inc al
            0xc3, // ret
        ];
        let path = write_com_fixture("dos-leaf-slices", &scored_com(&body));
        let image = crate::image::Image::open(&path).unwrap();
        let slices = profile::profile(profile::X86_16_LEAF_SLICES_PROFILE).unwrap();
        let inputs = callee_reads::real_mode_inputs(&image, 0x115, slices).unwrap();
        let ah = inputs
            .preserved
            .iter()
            .find(|input| input.name == "eax" && !input.segment)
            .expect("AH is untouched by a leaf that writes only AL");
        assert_eq!((ah.low_bit, ah.bits), (8, 24), "{inputs:?}");
        assert!(
            !inputs
                .preserved
                .iter()
                .any(|input| input.name == "eax" && input.low_bit == 0 && input.bits == 8)
        );
        let whole = profile::profile(profile::X86_16_LEAF_STATE_PROFILE).unwrap();
        let frozen = callee_reads::real_mode_inputs(&image, 0x115, whole).unwrap();
        assert!(!frozen.preserved.iter().any(|input| input.name == "eax"));
        // Row 138 inherits row 137's bit-range certificate unchanged.
        let inherited =
            callee_reads::real_mode_inputs(&image, 0x115,
                profile::profile(profile::X86_16_LOAD_ADDRESS_INPUTS_PROFILE).unwrap()).unwrap();
        assert_eq!(inherited.preserved, inputs.preserved, "{inherited:?}");
        let graph = crate::analysis::analyze_function(
            &image,
            0x100,
            crate::analysis::Limits {
                max_instructions: 32,
                max_blocks: 8,
            },
        )
        .unwrap();
        let answers = HelperInputs {
            entry: 0x115,
            inputs: std::sync::Arc::new(inputs),
        };
        let run = |id| {
            pipeline::run_with(
                &graph,
                &pipeline::Context::for_profile(profile::profile(id).unwrap()),
                &answers,
            )
        };
        // Which value the store at `address` writes, traced through the
        // operations simplification leaves.
        fn contains(
            function: &crate::decompile::hir::Function,
            root: crate::decompile::hir::ValueId,
            want: impl Fn(&Op) -> bool + Copy,
        ) -> bool {
            let mut stack = vec![root];
            let mut seen = vec![false; function.values.len()];
            while let Some(id) = stack.pop() {
                let Some(flag) = seen.get_mut(id as usize) else {
                    continue;
                };
                if *flag {
                    continue;
                }
                *flag = true;
                match &function.values[id as usize].op {
                    op if want(op) => return true,
                    Op::Not(v) | Op::Neg(v) | Op::Ext { v, .. } | Op::Extract { v, .. } => {
                        stack.push(*v)
                    }
                    Op::Bin(_, a, b) => {
                        stack.push(*a);
                        stack.push(*b);
                    }
                    Op::Insert { into, v, .. } => {
                        stack.push(*into);
                        stack.push(*v);
                    }
                    Op::Select { c, t, f } => {
                        stack.push(*c);
                        stack.push(*t);
                        stack.push(*f);
                    }
                    Op::Phi { inputs, .. } => {
                        stack.extend(inputs.iter().map(|(_, value)| *value));
                    }
                    Op::Load { addr, .. } => stack.push(*addr),
                    _ => {}
                }
            }
            false
        }
        fn function_of(output: &pipeline::Output) -> &crate::decompile::hir::Function {
            match &output.ssa {
                pipeline::SsaDocument::Pruned(ssa) => &ssa.function,
                _ => panic!("DOS profiles keep a pruned SSA document"),
            }
        }
        let stored_at =
            |function: &crate::decompile::hir::Function, address: u128| {
                function.values.iter().find_map(|value| match &value.op {
                    Op::Store { addr, v, .. }
                        if contains(function, *addr, |op| {
                            matches!(op, Op::Const(c) if c.get() == address)
                        }) =>
                    {
                        Some(*v)
                    }
                    _ => None,
                })
            };
        let from_call = |function: &crate::decompile::hir::Function, id| {
            contains(function, id, |op| matches!(op, Op::CallResult { .. }))
        };
        let current = run(profile::X86_16_LEAF_SLICES_PROFILE);
        let text = current
            .decompilation
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let old = run(profile::X86_16_LEAF_STATE_PROFILE);
        let old_text = old
            .decompilation
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        // Row136 keeps AH from the whole call result; row137 takes AH from the
        // value before the call and only AL from the symbolic result.
        let ah = stored_at(function_of(&old), 0x1234).expect("row136 stores AH");
        assert!(from_call(function_of(&old), ah), "row136: {old_text}");
        let al = stored_at(function_of(&old), 0x1235).expect("row136 stores AL");
        assert!(from_call(function_of(&old), al), "row136: {old_text}");
        let ah = stored_at(function_of(&current), 0x1234).expect("row137 stores AH");
        assert!(!from_call(function_of(&current), ah), "row137: {text}");
        let al = stored_at(function_of(&current), 0x1235).expect("row137 stores AL");
        assert!(from_call(function_of(&current), al), "row137: {text}");
        assert!(text.contains("__result_eax"), "{text}");
        assert!(old_text.contains("__result_eax"), "{old_text}");
        // Malformed/replayed ranges never reach Extract/Insert or preserve AH.
        for (low_bit, bits) in [(8, 0), (32, 8), (8, 255), (255, 8)] {
            let invalid = HelperInputs { entry: 0x115, inputs: std::sync::Arc::new(
                callee_reads::RealModeInputs { inputs: Vec::new(), preserved: vec![
                    callee_reads::RealModeInput { name: "eax".into(), segment: false, low_bit, bits }
                ] }) };
            let output = pipeline::run_with(&graph, &pipeline::Context::for_profile(slices), &invalid);
            let f = function_of(&output);
            let ah = stored_at(f, 0x1234).unwrap();
            assert!(from_call(f, ah), "invalid range {low_bit}/{bits}");
        }
        std::fs::remove_file(path).unwrap();
    }

    /// Row138's load-address seed: a register that forms a modeled load's
    /// address is an entry read even when an unknown near call kills the
    /// loaded value. A pointer written first, or one an earlier call left
    /// unknown, is not entry state. Row137 keeps its answer.
    #[test]
    fn a_load_address_is_entry_state_only_under_row_138() {
        use crate::decompile::{callee_reads, pipeline, profile};
        // 0x10A: mov ah,[di]; call 0x117; mov [0x200],ah; ret
        let pre_call = &[
            0x8a, 0x25, // mov ah, [di]
            0xe8, 0x08, 0x00, // call 0x117
            0x88, 0x26, 0x00, 0x02, // mov [0x200], ah
            0xc3, // ret
            0x90, 0x90, 0x90, // filler
            0xc3, // 0x117: ret
        ][..];
        // 0x10A: mov di,0x1234; mov ah,[di]; call 0x118; mov [0x200],ah; ret
        let written = &[
            0xbf, 0x34, 0x12, // mov di, 0x1234
            0x8a, 0x25,
            0xe8, 0x06, 0x00, // call 0x118
            0x88, 0x26, 0x00, 0x02,
            0xc3,
            0x90, // filler
            0xc3, // 0x118: ret
        ][..];
        // 0x10A: call 0x115; mov ah,[di]; mov [0x200],ah; ret
        let after_call = &[
            0xe8, 0x08, 0x00, // call 0x115
            0x8a, 0x25,
            0x88, 0x26, 0x00, 0x02,
            0xc3,
            0x90, // filler
            0xc3, // 0x115: ret
        ][..];
        let row137 = profile::profile(profile::X86_16_LEAF_SLICES_PROFILE).unwrap();
        let row138 = profile::profile(profile::X86_16_LOAD_ADDRESS_INPUTS_PROFILE).unwrap();
        for (name, body, keeps) in [
            ("load-address-pre-call", pre_call, true),
            ("load-address-overwritten", written, false),
            ("load-address-post-call", after_call, false),
        ] {
            let path = write_com_fixture(name, &helper_caller(body));
            let image = crate::image::Image::open(&path).unwrap();
            let frozen = callee_reads::real_mode_inputs(&image, 0x10a, row137).unwrap();
            assert!(
                !frozen.inputs.iter().any(|input| input.name == "edi"),
                "{name} row137: {frozen:?}"
            );
            let observed = callee_reads::real_mode_inputs(&image, 0x10a, row138).unwrap();
            let di = observed
                .inputs
                .iter()
                .find(|input| input.name == "edi" && !input.segment);
            assert_eq!(di.is_some(), keeps, "{name} row138: {observed:?}");
            if let Some(di) = di {
                assert_eq!(di.low_bit, 0, "{name}: {observed:?}");
                assert!(di.bits >= 16, "{name}: {observed:?}");
            }
            std::fs::remove_file(path).unwrap();
        }
        // The caller's `mov di,0x1391` stays live because the callee's own
        // body reads DI to form a load address.
        let mut body = vec![
            0xbf, 0x91, 0x13, // mov di, 0x1391
            0xe8, 0x04, 0x00, // call 0x10a
            0xc3, // ret
            0x90, 0x90, 0x90,
        ];
        body.extend_from_slice(pre_call);
        let path = write_com_fixture("load-address-caller", &scored_com(&body));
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
        let observed = callee_reads::real_mode_inputs(&image, 0x10a, row138).unwrap();
        let answers = HelperInputs {
            entry: 0x10a,
            inputs: std::sync::Arc::new(observed),
        };
        let output = pipeline::run_with(&graph, &pipeline::Context::current(), &answers);
        let text = output
            .decompilation
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let call = text.lines().find(|line| line.contains("sub_10a(")).unwrap_or(&text);
        assert!(call.contains("di input"), "{text}");
        assert!(call.contains("0x1391"), "{text}");
        std::fs::remove_file(path).unwrap();
    }

    /// A leaf that writes `AH`, `AX`, or `EAX` cannot certify AH,
    /// and a partial, transferred, or storing body proves nothing at all.
    #[test]
    fn leaf_slices_refuse_any_write_that_overlaps_ah() {
        use crate::decompile::{callee_reads, profile};
        let row = profile::profile(profile::X86_16_LEAF_SLICES_PROFILE).unwrap();
        for (name, helper) in [
            ("write-ah", &[0xb4, 0x01, 0xc3][..]),
            ("write-ax", &[0xb8, 0x01, 0x00, 0xc3][..]),
            ("write-eax", &[0x66, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3][..]),
            ("interrupt", &[0xb4, 0x30, 0xcd, 0x21, 0xc3][..]),
            ("nested", &[0xe8, 0x00, 0x00, 0xc3][..]),
            ("store", &[0x89, 0x16, 0x34, 0x12, 0xc3][..]),
            ("far-ret", &[0xcb][..]),
            ("indirect", &[0xff, 0xe0][..]),
            ("far-jump", &[0xea, 0x0a, 0x01, 0, 0][..]),
            ("partial", &[0xd9, 0xe8, 0xc3][..]),
            ("implicit-ax", &[0xf6, 0xe3, 0xc3][..]),
            ("implicit-ah", &[0x9f, 0xc3][..]),
            ("popa", &[0x61, 0xc3][..]),
        ] {
            let path = write_com_fixture(&format!("dos-leaf-slice-negative-{name}"), &helper_caller(helper));
            let image = crate::image::Image::open(&path).unwrap();
            let summary = callee_reads::real_mode_inputs(&image, 0x10a, row);
            // The write overlaps AH, so no preserved range may cover bit 8.
            let overlaps_ah = |inputs: &callee_reads::RealModeInputs| inputs.preserved.iter().any(|input| {
                input.name == "eax" && !input.segment
                    && input.low_bit <= 8
                    && u16::from(input.low_bit) + u16::from(input.bits) > 8
            });
            assert!(
                summary.as_ref().is_none_or(|summary| !overlaps_ah(summary)),
                "{name}: {summary:?}"
            );
            std::fs::remove_file(path).unwrap();
        }
        // `INC AL` alone still certifies the rest of EAX.
        let path = write_com_fixture("dos-leaf-slice-inc-al", &helper_caller(&[0xfe, 0xc0, 0xc3]));
        let image = crate::image::Image::open(&path).unwrap();
        let summary = callee_reads::real_mode_inputs(&image, 0x10a, row).unwrap();
        assert!(summary.preserved.iter().any(|input| input.name == "eax" && !input.segment));
        std::fs::remove_file(path).unwrap();
    }

    /// The actual `11CA` body of SBOPL2, at `0x100`: `MOV AX,ES:[DI]` or
    /// zero, selected by the flags of `REPE CMPSB`. Row 139 prints the low
    /// 16 bits of EAX at the return as machine exit state, keeping the
    /// branch and the memory operand. Row 138 keeps `return;` alone, and the
    /// function stays `void`: the observation is not a result.
    #[test]
    fn a_real_mode_return_shows_its_machine_exit_state_only_under_row_139() {
        use crate::decompile::hir::{Op, RetLoc, Terminator};
        use crate::decompile::{pipeline, profile};
        let body: &[u8] = &[
            0x06, 0x56, 0x57, // push es, si, di
            0xb8, 0x65, 0x35, // mov ax, 0x3565
            0xcd, 0x21, // int 21h (get vector 0x65)
            0xb9, 0x13, 0x00, // mov cx, 0x13
            0xbe, 0x6e, 0x13, // mov si, 0x136e
            0x8b, 0xfb, // mov di, bx
            0x83, 0xef, 0x18, // sub di, 0x18
            0x26, 0x8b, 0x05, // mov ax, es:[di]
            0x83, 0xc7, 0x02, // add di, 2
            0xf3, 0xa6, // repe cmpsb
            0x74, 0x02, // je +2
            0x2b, 0xc0, // sub ax, ax
            0x5f, 0x5e, 0x07, // pop di, si, es
            0xc3, // ret
        ];
        let path = write_com_fixture("dos-machine-exit-11ca", &scored_com(body));
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x100,
            crate::analysis::Limits {
                max_instructions: 64,
                max_blocks: 16,
            },
        )
        .unwrap();
        assert_eq!(graph.instruction_count, 18, "{:?}", graph.warnings);
        let joined = |output: &pipeline::Output| {
            output
                .decompilation
                .lines
                .iter()
                .map(|line| line.text.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        };
        let live = pipeline::run(&graph, &pipeline::Context::current());
        assert_eq!(
            profile::base_profile_id(live.profile.id),
            profile::X86_16_LEAF_AL_EXIT_PROFILE
        );
        let text = joined(&live);
        assert!(text.contains("void sub_100("), "{text}");
        assert!(
            text.contains("machine exit state: ax = (uint16_t)"),
            "{text}"
        );
        assert!(text.contains("not a result */"), "{text}");
        // The live row is 140; the whole word is proved for `11CA`, so the
        // full-word comment is kept and the low byte is not narrowed.
        assert!(!text.contains("al = (uint8_t)"), "{text}");
        // The value keeps the branch and the memory operand: both the load
        // and the zero reach the observation.
        assert!(text.contains("es_base"), "{text}");
        // It is a comment after `return;`, never a C result.
        assert!(text.contains("return; /* machine exit state"), "{text}");
        assert!(!text.contains("return (uint16_t)"), "{text}");
        let function = match &live.ssa {
            pipeline::SsaDocument::Pruned(ssa) => &ssa.function,
            _ => panic!("DOS profiles keep a pruned SSA document"),
        };
        let (state, value) = function
            .blocks
            .iter()
            .find_map(|block| match &block.term {
                Terminator::Return { values, .. } => values
                    .iter()
                    .find(|(loc, _)| matches!(loc, RetLoc::Machine(_)))
                    .copied(),
                _ => None,
            })
            .expect("row 139 observes the machine exit state");
        assert!(matches!(
            function.value(value).op,
            Op::Phi { .. } | Op::Select { .. } | Op::Insert { .. }
        ));
        assert!(function.var_is(state.var(), "eax"), "{state:?}");

        let frozen = profile::profile(profile::X86_16_LOAD_ADDRESS_INPUTS_PROFILE).unwrap();
        let old = pipeline::run(&graph, &pipeline::Context::for_profile(frozen));
        let old_text = joined(&old);
        assert!(!old_text.contains("machine exit state"), "{old_text}");
        // Frozen138 elides the final empty return, as the actual baseline
        // does; a new test must not force that historical text to change.
        assert!(old_text.contains("void sub_100("), "{old_text}");
        assert!(!old_text.contains("return (uint16_t)"), "{old_text}");
        std::fs::remove_file(path).unwrap();
    }

    /// Machine exit state needs a write of all 16 low bits on every path: a
    /// whole `AX` write shows it; the entry value, a partial `AL`/`AH` write,
    /// a call's result and a join with an unwritten path do not.
    #[test]
    fn machine_exit_state_needs_a_known_low_16_bit_write_on_every_path() {
        use crate::decompile::{pipeline, profile};
        let row = profile::profile(profile::X86_16_MACHINE_EXIT_STATE_PROFILE).unwrap();
        for (name, body, shown) in [
            ("known", &[0xb8, 1, 0, 0xc3][..], true),
            ("zero-identical-slices", &[0x2b, 0xc0, 0xc3][..], true),
            ("different-register-slices", &[0x2b, 0xc3, 0xc3][..], false),
            ("ret-imm16", &[0xb8, 1, 0, 0xc2, 2, 0][..], true),
            ("ret-operand32", &[0xb8, 1, 0, 0x66, 0xc3][..], false),
            ("entry", &[0xc3][..], false),
            ("partial-al", &[0xb0, 1, 0xc3][..], false),
            ("partial-ah", &[0xb4, 1, 0xc3][..], false),
            ("call-result", &[0xcd, 0x21, 0xc3][..], false),
            ("far-return", &[0xb8, 1, 0, 0xcb][..], false),
            ("interrupt-return", &[0xb8, 1, 0, 0xcf][..], false),
            // IN AL's whole-EAX intrinsic result still carries old AH.
            ("port-partial-al", &[0xe4, 0x60, 0xc3][..], false),
            ("port-after-unknown", &[0xcd, 0x21, 0xe4, 0x60, 0x24, 0xfe, 0xc3][..], false),
            // `test bx,bx; je +3; mov ax,1; ret`: one path leaves AX alone.
            ("join-with-entry", &[0x85, 0xdb, 0x74, 0x03, 0xb8, 1, 0, 0xc3][..], false),
        ] {
            let path = write_com_fixture(
                &format!("dos-machine-exit-negative-{name}"),
                &scored_com(body),
            );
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
            let output = pipeline::run(&graph, &pipeline::Context::for_profile(row));
            let text = output
                .decompilation
                .lines
                .iter()
                .map(|line| line.text.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            assert_eq!(
                text.contains("machine exit state"),
                shown,
                "{name}: {text}"
            );
            std::fs::remove_file(path).unwrap();
        }
    }

    /// The actual `125B` body of SBOPL2, at `0x100`: `CMP AL,61h; JB ret;
    /// CMP AL,7Ah; JA ret; SUB AL,20h; RET`. Row 139's whole-word proof
    /// refuses it (AL is written on one branch only), so `SUB AL,20h` is
    /// unobserved and dropped. Row 140 observes the low byte as machine exit
    /// state: the subtraction becomes a real use, and the comment says what
    /// AL holds without making the function return anything.
    #[test]
    fn a_real_mode_al_exit_keeps_the_subtraction_row_139_drops() {
        use crate::decompile::hir::{RetLoc, Terminator};
        use crate::decompile::{pipeline, profile};
        let body: &[u8] = &[
            0x3c, 0x61, // cmp al, 0x61
            0x72, 0x06, // jb 0x10a
            0x3c, 0x7a, // cmp al, 0x7a
            0x77, 0x02, // ja 0x10a
            0x2c, 0x20, // sub al, 0x20
            0xc3, // ret
        ];
        let path = write_com_fixture("dos-machine-al-exit-125b", &scored_com(body));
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
        let joined = |output: &pipeline::Output| {
            output
                .decompilation
                .lines
                .iter()
                .map(|line| line.text.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        };

        let live = pipeline::run(&graph, &pipeline::Context::current());
        assert_eq!(
            profile::base_profile_id(live.profile.id),
            profile::X86_16_LEAF_AL_EXIT_PROFILE
        );
        let text = joined(&live);
        // The function is still `void` and the observation is a comment.
        assert!(text.contains("void sub_100("), "{text}");
        assert!(text.contains("return; /* machine exit state"), "{text}");
        assert!(text.contains("machine exit state: al = (uint8_t)("), "{text}");
        assert!(text.contains("not a result */"), "{text}");
        assert!(!text.contains("return (uint8_t)"), "{text}");
        assert!(!text.contains("ax = (uint16_t)"), "{text}");
        // The subtraction is now observed, so it survives DCE and the two
        // bounds that guard it stay live as well.
        assert!(text.contains("- 0x20"), "{text}");
        assert!(text.contains("0x61") && text.contains("0x7a"), "{text}");
        let function = match &live.ssa {
            pipeline::SsaDocument::Pruned(ssa) => &ssa.function,
            _ => panic!("DOS profiles keep a pruned SSA document"),
        };
        let (state, value) = function
            .blocks
            .iter()
            .find_map(|block| match &block.term {
                Terminator::Return { values, .. } => values
                    .iter()
                    .find(|(loc, _)| matches!(loc, RetLoc::MachineAl(_)))
                    .copied(),
                _ => None,
            })
            .expect("row 140 observes the low byte of the exit state");
        assert!(function.var_is(state.var(), "eax"), "{state:?}");
        assert!(
            !matches!(function.value(value).op, crate::decompile::hir::Op::LiveIn(_)),
            "the observation is a value, not the entry state"
        );
        assert!(
            !function.blocks.iter().any(|block| matches!(&block.term,
                Terminator::Return { values, .. }
                    if values.iter().any(|(loc, _)| matches!(loc, RetLoc::Machine(_))))),
            "row 140 does not also claim the whole word"
        );

        // Row 139 keeps its frozen text: no observation, and `SUB AL,20h` is
        // dropped because nothing observes it.
        let row139 = profile::profile(profile::X86_16_MACHINE_EXIT_STATE_PROFILE).unwrap();
        let old = joined(&pipeline::run(&graph, &pipeline::Context::for_profile(row139)));
        assert!(!old.contains("machine exit state"), "{old}");
        assert!(!old.contains("- 0x20"), "{old}");
        assert!(old.contains("void sub_100("), "{old}");
        // Row 138 prints neither.
        let row138 = profile::profile(profile::X86_16_LOAD_ADDRESS_INPUTS_PROFILE).unwrap();
        let older = joined(&pipeline::run(&graph, &pipeline::Context::for_profile(row138)));
        assert!(!older.contains("machine exit state"), "{older}");
        assert!(!older.contains("- 0x20"), "{older}");
        std::fs::remove_file(path).unwrap();
    }

    /// The row-140 observation is bounded: it needs a near return, a complete
    /// exact leaf, an `AL` that is the entry value or this body's own
    /// arithmetic, and an untouched `AH`. The full word, when the body wrote
    /// it on every path, keeps row 139's `ax` comment instead.
    #[test]
    fn a_leaf_al_exit_needs_an_entry_or_body_al_and_an_untouched_ah() {
        use crate::decompile::{pipeline, profile};
        let row = profile::profile(profile::X86_16_LEAF_AL_EXIT_PROFILE).unwrap();
        for (name, body, shown) in [
            // The `125B` shape, and its unconditional counterpart.
            ("conditional-sub", &[0x3c, 0x61, 0x72, 0x06, 0x3c, 0x7a, 0x77, 0x02, 0x2c, 0x20, 0xc3][..], "al"),
            ("sub-al", &[0x2c, 0x20, 0xc3][..], "al"),
            // The full word is proved, so row 139's comment is kept and the
            // low byte is not narrowed to `al`.
            ("whole-ax", &[0xb8, 1, 0, 0xc3][..], "ax"),
            // No write at all: the entry value alone is not observed.
            ("entry", &[0xc3][..], ""),
            ("flags-only", &[0xf9, 0xc3][..], ""),
            // `mov al,al` computes nothing.
            ("self-copy", &[0x8a, 0xc0, 0xc3][..], ""),
            // AH is written, so the word is only partly the body's.
            ("partial-ah", &[0xb4, 1, 0xc3][..], ""),
            // A call, a store, an intrinsic, and an unmodeled port read all
            // leave the leaf gate or the AL walk without a proof.
            ("call", &[0xcd, 0x21, 0xc3][..], ""),
            ("store", &[0x89, 0x16, 0x34, 0x12, 0xc3][..], ""),
            ("store-with-sub", &[0x89, 0x16, 0x34, 0x12, 0x2c, 0x20, 0xc3][..], ""),
            ("port-al", &[0xe4, 0x60, 0xc3][..], ""),
            // Only an unprefixed 16-bit near return is certified.
            ("far-return", &[0xb8, 1, 0, 0xcb][..], ""),
            ("interrupt-return", &[0xb8, 1, 0, 0xcf][..], ""),
            ("ret-operand32", &[0xb8, 1, 0, 0x66, 0xc3][..], ""),
        ] {
            let path = write_com_fixture(
                &format!("dos-leaf-al-exit-{name}"),
                &scored_com(body),
            );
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
            let output = pipeline::run(&graph, &pipeline::Context::for_profile(row));
            let text = output
                .decompilation
                .lines
                .iter()
                .map(|line| line.text.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            let needle = match shown {
                "al" => "machine exit state: al = (uint8_t)(",
                "ax" => "machine exit state: ax = (uint16_t)(",
                _ => "",
            };
            if needle.is_empty() {
                assert!(!text.contains("machine exit state"), "{name}: {text}");
            } else {
                assert!(text.contains(needle), "{name}: {text}");
                // One role per return: every printed return carries this
                // comment and never the other width's.
                assert_eq!(
                    text.matches("return;").count(),
                    text.matches(needle).count(),
                    "{name}: {text}"
                );
                let other = if shown == "al" { "ax = (uint16_t)" } else { "al = (uint8_t)" };
                assert!(!text.contains(other), "{name}: {text}");
            }
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn leaf_state_certificates_refuse_transfers_stores_and_partial_writes() {
        use crate::decompile::{callee_reads, profile};
        let row=profile::profile(profile::X86_16_LEAF_STATE_PROFILE).unwrap();
        for (name,helper,dx_kept) in [
            ("write-dl", &[0xb2,1,0xc3][..], false),
            ("interrupt", &[0xb4,0x30,0xcd,0x21,0xc3][..], false),
            ("nested", &[0xe8,0,0,0xc3][..], false),
            ("far", &[0xcb][..], false),
            ("store", &[0x89,0x16,0x34,0x12,0xc3][..], false),
        ] {
            let path=write_com_fixture(&format!("dos-leaf-negative-{name}"),&helper_caller(helper));
            let image=crate::image::Image::open(&path).unwrap();
            let summary=callee_reads::real_mode_inputs(&image,0x10a,row);
            assert_eq!(summary.as_ref().is_some_and(|s|s.preserved.iter().any(|p|p.name=="edx")),dx_kept,"{name}: {summary:?}");
            if name != "write-dl" {assert!(summary.as_ref().is_none_or(|s|s.preserved.is_empty()),"{name}: {summary:?}");}
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    #[ignore = "requires the local SGYJ corpus; diagnostic, not a production repair"]
    fn local_sbopl2_helper_di_input_boundary_diagnostic() {
        use crate::decompile::{callee_reads, profile};
        let original = std::path::Path::new("F:/test/SGYJ/SBOPL2.COM");
        let row = profile::profile(profile::X86_16_LEAF_SLICES_PROFILE).unwrap();
        let image = crate::image::Image::open(original).unwrap();
        let baseline = callee_reads::real_mode_inputs(&image, 0x1266, row).unwrap();
        println!("SBOPL2_DI_BASELINE {baseline:?}");
        assert!(!baseline.inputs.iter().any(|p| p.name == "edi"));
        let mut bytes = std::fs::read(original).unwrap();
        assert_eq!(&bytes[0x117a..0x1182], &[0x8a,0x25,0xe8,0xdc,0xff,0x47,0x3a,0xc4]);
        // Controlled diagnostic only: never modify the original corpus file.
        // Removing the opaque boundary tests whether the pre-call AH load
        // becomes observable without installing any callee preservation facts.
        bytes[0x117c..0x117f].copy_from_slice(&[0x90,0x90,0x90]);
        let path = write_com_fixture("sbopl2-di-boundary-diagnostic", &bytes);
        let changed = crate::image::Image::open(&path).unwrap();
        let without_call = callee_reads::real_mode_inputs(&changed, 0x1266, row).unwrap();
        println!("SBOPL2_DI_WITHOUT_CALL {without_call:?}");
        assert!(without_call.inputs.iter().any(|p| p.name == "edi" && p.low_bit == 0 && p.bits >= 16));
        std::fs::remove_file(path).unwrap();
    }

    /// The actual indexed SBOPL2 caller sets DI to 0x1391/0x1395 before its
    /// two calls to 0x1266. Row138's observed DI input keeps both values in
    /// the caller text. Ignored: requires the local SGYJ corpus.
    #[test]
    #[ignore = "requires the local SGYJ corpus; actual caller witness"]
    fn local_sbopl2_caller_keeps_the_observed_di_input() {
        use crate::decompile::{callee_reads, pipeline, profile};
        let image =
            crate::image::Image::open(std::path::Path::new("F:/test/SGYJ/SBOPL2.COM")).unwrap();
        let row137 = profile::profile(profile::X86_16_LEAF_SLICES_PROFILE).unwrap();
        let row138 = profile::profile(profile::X86_16_LOAD_ADDRESS_INPUTS_PROFILE).unwrap();
        let frozen = callee_reads::real_mode_inputs(&image, 0x1266, row137).unwrap();
        assert!(!frozen.inputs.iter().any(|p| p.name == "edi"), "{frozen:?}");
        let observed = callee_reads::real_mode_inputs(&image, 0x1266, row138).unwrap();
        let di = observed
            .inputs
            .iter()
            .find(|p| p.name == "edi" && !p.segment)
            .expect("0x127a MOV AH,[DI] reads DI");
        assert_eq!(di.low_bit, 0);
        assert!(di.bits >= 16);
        let graph = crate::analysis::analyze_function(
            &image,
            0x100,
            crate::analysis::Limits {
                max_instructions: 512,
                max_blocks: 64,
            },
        )
        .unwrap();
        let answers = HelperInputs {
            entry: 0x1266,
            inputs: std::sync::Arc::new(observed),
        };
        let output = pipeline::run_with(&graph, &pipeline::Context::current(), &answers);
        let text = output
            .decompilation
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        for value in ["0x1391", "0x1395"] {
            assert!(
                text.lines()
                    .any(|line| line.contains("edi input") && line.contains(value)),
                "{value} is not an observed DI input:\n{text}"
            );
        }
    }

    #[test]
    #[ignore = "requires the local SGYJ corpus"]
    fn local_sbopl2_leaf_state_keeps_scan_pointer_and_count() {
        use crate::decompile::{callee_reads, pipeline, profile};
        let image = crate::image::Image::open(std::path::Path::new("F:/test/SGYJ/SBOPL2.COM")).unwrap();
        let row = profile::profile(profile::X86_16_LEAF_STATE_PROFILE).unwrap();
        let answer = callee_reads::real_mode_inputs(&image,0x125b,row).unwrap();
        for root in ["ecx","esi","edi","ds","es"] {
            assert!(answer.preserved.iter().any(|p|p.name==root),"{root}: {answer:?}");
        }
        assert!(!answer.preserved.iter().any(|p|p.name=="eax"));
        let source=HelperInputs {entry:0x125b,inputs:std::sync::Arc::new(answer)};
        let graph=crate::analysis::analyze_function(&image,0x1266,
            crate::analysis::Limits {max_instructions:512,max_blocks:64}).unwrap();
        let render=|id| pipeline::run_with(&graph,&pipeline::Context::for_profile(profile::profile(id).unwrap()),&source)
            .decompilation.lines.iter().map(|l|l.text.as_str()).collect::<Vec<_>>().join("\n");
        let before=render(profile::X86_16_SERVICE_NOTES_PROFILE);
        let after=render(profile::X86_16_LEAF_STATE_PROFILE);
        assert!(before.contains("__result_esi") && before.contains("__result_ecx") && before.contains("__result_edi"),"{before}");
        assert!(!after.contains("__result_esi") && !after.contains("__result_ecx") && !after.contains("__result_edi"),"{after}");
        assert!(!after.contains("unknown_ds_base_127c"),"{after}");
        assert!(after.contains("__result_eax"),"{after}");
        println!("SBOPL2 1266 BEFORE:\n{before}\nAFTER:\n{after}");
    }

    #[test]
    fn dos_service_notes_require_local_selectors_and_preserve_unknown_effects() {
        use crate::decompile::{pipeline, profile};
        for (name, code, expected) in [
            ("string", &[0xba,0xd2,0x05,0xb4,0x09,0xcd,0x21,0xc3][..], Some("write '$'-terminated string at DS:DX")),
            ("version", &[0xb4,0x30,0xcd,0x21,0xc3][..], Some("returned AL=major/AH=minor")),
            ("child", &[0xb4,0x4d,0xcd,0x21,0xc3][..], Some("returned AL=code/AH=termination type")),
            ("bios", &[0xb4,0x09,0xcd,0x10,0xc3][..], None),
            ("unknown", &[0xcd,0x21,0xc3][..], None),
            ("overwrite", &[0xb4,0x09,0xb4,0x42,0xcd,0x21,0xc3][..], None),
        ] {
            let path = write_com_fixture(&format!("dos-service-note-{name}"), &scored_com(code));
            let image = crate::image::Image::open(&path).unwrap();
            let graph = crate::analysis::analyze_function(&image, 0x100,
                crate::analysis::Limits { max_instructions: 64, max_blocks: 16 }).unwrap();
            let text = |id| pipeline::run(&graph, &pipeline::Context::for_profile(profile::profile(id).unwrap()))
                .decompilation.lines.iter().map(|l| l.text.as_str()).collect::<Vec<_>>().join("\n");
            let current = text(profile::X86_16_SERVICE_NOTES_PROFILE);
            assert_eq!(current.contains("DOS convention"), expected.is_some(), "{name}: {current}");
            if let Some(expected) = expected { assert!(current.contains(expected), "{current}"); }
            assert!(current.contains("interrupt handler effects are not modeled"), "{current}");
            let old = text(profile::X86_16_EXIT_TEXT_PROFILE);
            assert!(!old.contains("DOS convention"), "{old}");
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn dos_exit_text_labels_only_a_proven_terminal_ah4c() {
        use crate::decompile::{pipeline, profile};
        for (name, code, exit) in [
            ("known", &[0xb4,0x4c,0xcd,0x21,0xc3][..], true),
            ("written-away", &[0xb4,0x4c,0xb4,0x09,0xcd,0x21,0xc3][..], false),
            ("unknown", &[0xcd,0x21,0xc3][..], false),
            ("bios", &[0xb4,0x4c,0xcd,0x16,0xc3][..], false),
        ] {
            let path = write_com_fixture(&format!("dos-exit-{name}"), &scored_com(code));
            let image = crate::image::Image::open(&path).unwrap();
            let graph = crate::analysis::analyze_function(&image, 0x100,
                crate::analysis::Limits { max_instructions: 64, max_blocks: 16 }).unwrap();
            let text_of = |id| {
                let row = profile::profile(id).unwrap();
                pipeline::run(&graph, &pipeline::Context::for_profile(row))
                    .decompilation.lines.iter().map(|l| l.text.as_str()).collect::<Vec<_>>().join("\n")
            };
            let current = text_of(profile::X86_16_EXIT_TEXT_PROFILE);
            assert_eq!(current.contains("DOS INT 21h/AH=4Ch terminates"), exit, "{name}: {current}");
            assert!(current.contains("interrupt handler effects are not modeled"), "{current}");
            let old = text_of(profile::X86_16_LOCAL_INPUTS_PROFILE);
            assert!(!old.contains("DOS INT 21h/AH=4Ch terminates"), "{old}");
            if exit { assert!(old.contains("__trap()"), "{old}"); assert!(!current.contains("__trap()"), "{current}"); }
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn real_mode_helper_keeps_reads_before_a_nested_near_call() {
        use crate::decompile::{callee_reads, profile};
        // MOV BX,DX; MOV DL,[BX]; MOV [1234h],DL; CALL leaf; RET;
        // leaf: RET. DX is visibly consumed before the unknown call.
        let helper = [0x8b,0xda, 0x8a,0x17, 0x88,0x16,0x34,0x12,
                      0xe8,0x01,0x00, 0xc3, 0xc3];
        let path = write_com_fixture("dos-helper-nested-near", &helper_caller(&helper));
        let image = crate::image::Image::open(&path).unwrap();
        let old = profile::profile(profile::X86_16_NARROW_INPUTS_PROFILE).unwrap();
        assert!(callee_reads::real_mode_inputs(&image, 0x10a, old).is_none());
        let row = profile::profile(profile::X86_16_EXIT_TEXT_PROFILE).unwrap();
        let inputs = callee_reads::real_mode_inputs(&image, 0x10a, row)
            .expect("local reads survive a later unresolved callee effect");
        assert!(inputs.inputs.iter().any(|i| i.name == "edx" && i.bits >= 16), "{inputs:?}");
        // Reject a nested indirect call: this layer does not infer its targets.
        let mut indirect = helper.to_vec();
        indirect[8..11].copy_from_slice(&[0xff, 0x17, 0x90]);
        let other = write_com_fixture("dos-helper-nested-indirect", &helper_caller(&indirect));
        let other_image = crate::image::Image::open(&other).unwrap();
        assert!(callee_reads::real_mode_inputs(&other_image, 0x10a, row).is_none());
        std::fs::remove_file(other).unwrap();
        // A far callee is not covered by this narrowly modeled boundary.
        let mut far = helper[..8].to_vec();
        far.extend_from_slice(&[0x9a,0,0,0,0,0xc3]);
        let other = write_com_fixture("dos-helper-nested-far", &helper_caller(&far));
        let other_image = crate::image::Image::open(&other).unwrap();
        assert!(callee_reads::real_mode_inputs(&other_image, 0x10a, row).is_none());
        std::fs::remove_file(other).unwrap();
        // Reads AFTER a call are its unknown post-state, not helper entry
        // inputs. No recursive preservation/forwarding inference is allowed.
        let after = [0xe8,0x09,0x00, 0x8b,0xda, 0x8a,0x17,
                     0x88,0x16,0x34,0x12, 0xc3, 0xc3];
        let other = write_com_fixture("dos-helper-after-call", &helper_caller(&after));
        let other_image = crate::image::Image::open(&other).unwrap();
        let after_inputs = callee_reads::real_mode_inputs(&other_image, 0x10a, row).unwrap();
        assert!(!after_inputs.inputs.iter().any(|i| i.name == "edx"), "{after_inputs:?}");
        std::fs::remove_file(other).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn real_mode_helper_byte_input_stays_narrow_across_a_join() {
        use crate::decompile::{callee_reads, profile};
        // TEST AL,AL; JZ join; MOV DL,1; join: MOV [1234h],DL; RET.
        // One predecessor overwrites DL, neither predecessor reads DH.
        let helper = [0x84, 0xc0, 0x74, 0x02, 0xb2, 0x01,
                      0x88, 0x16, 0x34, 0x12, 0xc3];
        let path = write_com_fixture("dos-helper-byte-join", &helper_caller(&helper));
        let image = crate::image::Image::open(&path).unwrap();
        let row = profile::profile(profile::X86_16_EXIT_TEXT_PROFILE).unwrap();
        let inputs = callee_reads::real_mode_inputs(&image, 0x10a, row).unwrap();
        let dx = inputs.inputs.iter().find(|input| input.name == "edx").unwrap();
        assert_eq!((dx.low_bit, dx.bits), (0, 8), "{inputs:?}");
        let old = profile::profile(profile::X86_16_HELPER_INPUTS_PROFILE).unwrap();
        let legacy = callee_reads::real_mode_inputs(&image, 0x10a, old).unwrap();
        let dx = legacy.inputs.iter().find(|input| input.name == "edx").unwrap();
        assert_eq!((dx.low_bit, dx.bits), (0, 32), "frozen row131: {legacy:?}");
        std::fs::remove_file(path).unwrap();
    }

    /// The body of the caller under test: `mov dx,0x556; call 0x10Ah; ret`,
    /// with a gap the helper follows.
    fn helper_caller(helper: &[u8]) -> Vec<u8> {
        let mut body = vec![
            0xba, 0x56, 0x05, // mov dx, 0x556
            0xe8, 0x04, 0x00, // call 0x10a
            0xc3, // ret
            0x90, 0x90, 0x90, // unreachable filler through 0x109
        ];
        body.extend_from_slice(helper);
        scored_com(&body)
    }

    #[test]
    fn helper_input_fixture_starts_at_the_declared_call_target() {
        use crate::decompile::profile;
        let helper = [
            0xbb, 0x6d, 0x05, 0x8c, 0xd8, 0x8e, 0xc0, 0xb8, 0x00, 0x4b, 0xcd, 0x21, 0xc3,
        ];
        let path = write_com_fixture("dos-helper-debug", &helper_caller(&helper));
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x10a,
            crate::analysis::Limits {
                max_instructions: 64,
                max_blocks: 16,
            },
        )
        .unwrap();
        assert_eq!(graph.status, crate::analysis::AnalysisStatus::Complete);
        let row = profile::profile(profile::X86_16_EXIT_TEXT_PROFILE).unwrap();
        assert!(row.has_real_mode_inputs());
        let ir = crate::ir::lift_function_for_schema(&graph, row.ir_schema);
        let first = &ir.blocks[0].instructions[0];
        assert_eq!(first.address, 0x10a);
        assert_eq!(first.bytes.as_str(), "bb6d05");
        let options = crate::decompile::ssa_build::BuildOptions {
            interrupt_inputs: true,
            ..Default::default()
        };
        let build = crate::decompile::ssa_build::build(&ir, &options);
        assert!(build.is_ok(), "{build:?}");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_direct_real_mode_call_keeps_the_entry_state_its_callee_reads() {
        use crate::decompile::{callee_reads, pipeline, profile};
        // REKO3's 08CAh shape: BX, ES and AX are set before INT 21h/AH=4Bh;
        // DS and DX are read, and DX is the caller's `mov dx,556h`.
        let helper = [
            0xbb, 0x6d, 0x05, // mov bx, 0x56d
            0x8c, 0xd8, // mov ax, ds
            0x8e, 0xc0, // mov es, ax
            0xb8, 0x00, 0x4b, // mov ax, 0x4b00
            0xcd, 0x21, // int 21h
            0xc3, // ret
        ];
        let path = write_com_fixture("dos-helper-inputs", &helper_caller(&helper));
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(
            &image,
            0x100,
            crate::analysis::Limits {
                max_instructions: 64,
                max_blocks: 16,
            },
        )
        .unwrap();

        // The observation: the helper's own body reads DS and the low 16
        // bits of DX. BX, ES and AX are written before anything reads them.
        let row = profile::profile(profile::X86_16_EXIT_TEXT_PROFILE).unwrap();
        let observed =
            callee_reads::real_mode_inputs(&image, 0x10a, row).expect("the helper is closed");
        assert_eq!(
            observed.inputs,
            vec![
                callee_reads::RealModeInput {
                    name: "ds".to_owned(),
                    segment: true,
                    low_bit: 0,
                    bits: 64,
                },
                callee_reads::RealModeInput {
                    name: "edx".to_owned(),
                    segment: false,
                    low_bit: 0,
                    bits: 16,
                },
            ]
        );
        // Row 130 does not observe callee inputs at all.
        let frozen = profile::profile(profile::X86_16_INTERRUPT_INPUTS_PROFILE).unwrap();
        assert!(callee_reads::real_mode_inputs(&image, 0x10a, frozen).is_none());

        let answers = HelperInputs {
            entry: 0x10a,
            inputs: std::sync::Arc::new(observed),
        };
        let output = pipeline::run_with(&graph, &pipeline::Context::current(), &answers);
        assert_eq!(
            profile::base_profile_id(output.profile.id),
            profile::X86_16_LEAF_AL_EXIT_PROFILE
        );
        let text = output
            .decompilation
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        // The caller's `mov dx,556h` reaches the call: the observed input
        // keeps the definition alive and is labeled as the callee's read.
        assert!(text.contains("/* dx input */"), "{text}");
        assert!(text.contains("0x556"), "{text}");
        assert!(text.contains("/* ds_base input */"), "{text}");
        // The observation is a lower bound, so the list stays open.
        assert!(text.contains("more arguments unknown"), "{text}");
        assert!(!text.contains("/* unknown arguments */"), "{text}");
        // Row 140 models the direct near call as a whole boundary, so the
        // redundant opaque note is not printed; the open argument list above
        // is what keeps the callee's other effects unclaimed.
        assert!(
            !text.contains("real-mode callee effects are not modeled"),
            "{text}"
        );

        // Row 130 keeps its output: the call lists no input, and the DX write
        // stays dead because nothing observed reads it.
        let old = pipeline::run_with(&graph, &pipeline::Context::for_profile(frozen), &answers);
        assert_eq!(
            profile::base_profile_id(old.profile.id),
            profile::X86_16_INTERRUPT_INPUTS_PROFILE
        );
        let old_text = old
            .decompilation
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        // Base row 130 has no explicit-arguments twin: its historical
        // rendering may be `sub_10a()`. Compare the exact old output with
        // and without the new source instead of assuming twin wording.
        let baseline = pipeline::run(&graph, &pipeline::Context::for_profile(frozen));
        let baseline_text = baseline.decompilation.lines.iter()
            .map(|line| line.text.as_str()).collect::<Vec<_>>().join("\n");
        assert_eq!(old_text, baseline_text);
        assert!(!old_text.contains("0x556"), "{old_text}");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_real_mode_callee_that_writes_dx_first_reports_no_dx_input() {
        use crate::decompile::{callee_reads, profile};
        // The helper sets DX before INT 21h: DX is no input of the call.
        let helper = [
            0xba, 0x00, 0x00, // mov dx, 0
            0xb8, 0x00, 0x4b, // mov ax, 0x4b00
            0xcd, 0x21, // int 21h
            0xc3, // ret
        ];
        let path = write_com_fixture("dos-helper-dx-written", &helper_caller(&helper));
        let image = crate::image::Image::open(&path).unwrap();
        let row = profile::profile(profile::X86_16_EXIT_TEXT_PROFILE).unwrap();
        let observed =
            callee_reads::real_mode_inputs(&image, 0x10a, row).expect("the helper is closed");
        assert!(
            !observed.inputs.iter().any(|input| input.name == "edx"),
            "{:?}",
            observed.inputs
        );
        assert!(observed.inputs.iter().any(|input| input.name == "ds"));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn an_unmodeled_or_indirect_real_mode_callee_reports_no_inputs() {
        use crate::decompile::{callee_reads, pipeline, profile};
        let row = profile::profile(profile::X86_16_EXIT_TEXT_PROFILE).unwrap();
        // INT3 is opaque, so the helper's body is not fully modeled.
        let helper = [0xcc, 0xc3];
        let path = write_com_fixture("dos-helper-opaque", &helper_caller(&helper));
        let image = crate::image::Image::open(&path).unwrap();
        assert!(callee_reads::real_mode_inputs(&image, 0x10a, row).is_none());
        std::fs::remove_file(path).unwrap();

        // An indirect call names no target to read: the caller keeps the
        // unknown list it printed before the layer.
        let path = write_com_fixture("dos-helper-indirect", &scored_com(&[
            0xff, 0x17, // call word [bx]
            0xc3, // ret
        ]));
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
        let output = pipeline::run(&graph, &pipeline::Context::current());
        assert_eq!(
            profile::base_profile_id(output.profile.id),
            profile::X86_16_LEAF_AL_EXIT_PROFILE
        );
        let text = output
            .decompilation
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains("/* unknown arguments */"), "{text}");
        assert!(!text.contains("input */"), "{text}");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn current_decompile_names_interrupt_results_and_row_129_stays_frozen() {
        use crate::decompile::{pipeline, profile};
        // mov ah,0; int 16h; cmp al,0Dh; jne 0102h; ret. The read of AL
        // after the interrupt is the handler's value in AX, not a fresh
        // unknown of the instruction.
        let bytes = scored_com(&[
            0xb4, 0x00, // mov ah, 0
            0xcd, 0x16, // int 0x16
            0x3c, 0x0d, // cmp al, 0x0d
            0x75, 0xfa, // jne 0x102
            0xc3, // ret
        ]);
        let path = write_com_fixture("dos-int-16-results", &bytes);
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
        let current = pipeline::run(&graph, &pipeline::Context::current());
        assert_eq!(
            profile::base_profile_id(current.profile.id),
            profile::X86_16_LEAF_AL_EXIT_PROFILE
        );
        let text = current
            .decompilation
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains("__result_ax()"), "{text}");
        assert!(!text.contains("unknown_ax_"), "{text}");
        // The vector is still the IVT load, and the AH=0 input is kept.
        assert!(text.contains("0x58"), "{text}");
        assert!(text.contains("__insert8_into16_at8(ax, 0)"), "{text}");

        // Row 129 has neither the input nor the result relation: the same
        // read stays the instruction's unknown.
        let frozen = profile::profile(profile::X86_16_MEMORY_EXCHANGE_PROFILE).unwrap();
        let old = pipeline::run(&graph, &pipeline::Context::for_profile(frozen));
        assert_eq!(
            profile::base_profile_id(old.profile.id),
            profile::X86_16_MEMORY_EXCHANGE_PROFILE
        );
        let old_text = old
            .decompilation
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(old_text.contains("unknown_eax_102"), "{old_text}");
        assert!(!old_text.contains("__result_"), "{old_text}");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn live_interrupt_vector_uses_zero_base_without_inventing_segment_state() {
        use crate::decompile::{pipeline, profile};
        let path = write_com_fixture("dos-ivt-zero", &scored_com(&[
            0xb4, 0x09, 0xcd, 0x21, 0xb4, 0x09, 0xcd, 0x21, 0xc3,
        ]));
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(&image, 0x100,
            crate::analysis::Limits { max_instructions: 32, max_blocks: 8 }).unwrap();
        for live in [true, false] {
            let context = if live { pipeline::Context::current() } else {
                pipeline::Context::for_profile(profile::profile(
                    profile::X86_16_MEMORY_EXCHANGE_PROFILE).unwrap())
            };
            let output = pipeline::run(&graph, &context);
            let text = output.decompilation.lines.iter().map(|line| line.text.as_str())
                .collect::<Vec<_>>().join("\n");
            assert_eq!(text.contains("0_base"), !live, "{text}");
            if live {
                assert!(text.contains("*(uint32_t*)0x84"), "{text}");
                assert!(text.contains("__result_ds_base()"), "{text}");
                assert!(!text.contains("unknown_ds_base_102"), "{text}");
                // Row 140 models `INT imm8` as Ghidra's `call [intloc]`
                // boundary, so the redundant opaque note is not printed
                // there; the frozen row keeps the note.
                assert!(!text.contains("interrupt handler effects are not modeled"), "{text}");
            } else {
                assert!(text.contains("interrupt handler effects are not modeled"), "{text}");
            }
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn interrupt_branch_reads_the_calls_symbolic_flags() {
        use crate::decompile::{pipeline, profile};
        let path = write_com_fixture("dos-int-flags", &scored_com(&[
            0xb4, 0x48, 0xcd, 0x21, // mov ah,48h; int21h
            0x72, 0x01, 0xc3, 0xc3, // jc 107h; ret; ret
        ]));
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(&image, 0x100,
            crate::analysis::Limits { max_instructions: 32, max_blocks: 8 }).unwrap();
        for (row, related) in [(profile::X86_16_INTERRUPT_INPUTS_PROFILE, true),
            (profile::X86_16_MEMORY_EXCHANGE_PROFILE, false)] {
            let context = if related { pipeline::Context::current() } else {
                pipeline::Context::for_profile(profile::profile(row).unwrap())
            };
            let output = pipeline::run(&graph, &context);
            let text = output.decompilation.lines.iter().map(|line| line.text.as_str())
                .collect::<Vec<_>>().join("\n");
            assert_eq!(text.contains("__result_flags()"), related, "{text}");
            assert_eq!(text.contains("unknown_flags_102"), !related, "{text}");
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn real_mode_helper_branch_reads_the_calls_symbolic_flags() {
        use crate::decompile::{pipeline, profile};
        let path = write_com_fixture("dos-call-flags", &scored_com(&[
            0xe8, 0x04, 0x00, // call 107h
            0x72, 0x01, 0xc3, 0xc3, // jc 106h; ret; ret
            0xf9, 0xc3, // helper: stc; ret
        ]));
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(&image, 0x100,
            crate::analysis::Limits { max_instructions: 32, max_blocks: 8 }).unwrap();
        for related in [true, false] {
            let context = if related { pipeline::Context::current() } else {
                pipeline::Context::for_profile(profile::profile(
                    profile::X86_16_MEMORY_EXCHANGE_PROFILE).unwrap())
            };
            let output = pipeline::run(&graph, &context);
            let text = output.decompilation.lines.iter().map(|line| line.text.as_str())
                .collect::<Vec<_>>().join("\n");
            assert_eq!(text.contains("__result_flags()"), related, "{text}");
            assert_eq!(text.contains("unknown_flags_100"), !related, "{text}");
            assert!(!text.contains("__result_eax()"), "no register ABI was established: {text}");
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn indirect_real_mode_call_register_consumer_keeps_poststate_relation() {
        use crate::decompile::{pipeline, profile};
        let path = write_com_fixture("dos-indirect-result", &scored_com(&[
            0xff, 0x17, // call word [bx]
            0x0a, 0xc0, // or al,al
            0x74, 0xfa, // je 100h
            0xc3,
        ]));
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(&image, 0x100,
            crate::analysis::Limits { max_instructions: 32, max_blocks: 8 }).unwrap();
        for related in [true, false] {
            let context = if related { pipeline::Context::current() } else {
                pipeline::Context::for_profile(profile::profile(
                    profile::X86_16_MEMORY_EXCHANGE_PROFILE).unwrap())
            };
            let output = pipeline::run(&graph, &context);
            let text = output.decompilation.lines.iter().map(|line| line.text.as_str())
                .collect::<Vec<_>>().join("\n");
            assert_eq!(text.contains("__result_ax()"), related, "{text}");
            assert_eq!(text.contains("unknown_eax_100"), !related, "{text}");
            // Row 140 models the indirect call as the same real-mode call
            // boundary as the near/far forms, so the redundant opaque note
            // goes away there and stays in the frozen row.
            assert_eq!(
                text.contains("real-mode callee effects are not modeled"),
                !related,
                "{text}"
            );
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn real_mode_call_state_relation_requires_the_lifter_marker_and_a_call() {
        use crate::decompile::{pipeline, profile, ssa_build::BuildOptions, calls::NoCallees};
        // The same `call word [bx]; or al,al; ...` graph the relation test
        // uses: the plain real-mode call, then a read of AL.
        let path = write_com_fixture("dos-indirect-result-gate", &scored_com(&[
            0xff, 0x17, // call word [bx]
            0x0a, 0xc0, // or al,al
            0x74, 0xfa, // je 100h
            0xc3,
        ]));
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(&image, 0x100,
            crate::analysis::Limits { max_instructions: 32, max_blocks: 8 }).unwrap();
        // This test supplies lifted IR directly, bypassing the live graph
        // dispatcher. Select its DOS row explicitly rather than lifting
        // x86_16 under the generic current schema61.
        let current = profile::profile(profile::X86_16_INTERRUPT_INPUTS_PROFILE).unwrap();
        let ir = crate::ir::lift_function_for_profile(&graph, current);
        assert_eq!(ir.schema_version,
            crate::ir::X86_16_MEMORY_EXCHANGE_IR_SCHEMA_VERSION);
        let render = |ir: &crate::ir::FunctionIr,
                      row: &'static profile::SemanticProfile| {
            // The raw native test API takes options explicitly; unlike
            // pipeline::run, it does not derive them from the profile.
            let options = BuildOptions {
                interrupt_inputs: row.has_interrupt_inputs(),
                interrupt_results: row.has_interrupt_results(),
                ..BuildOptions::default()
            };
            let output = pipeline::native(ir.clone(),
                Some(pipeline::GraphSideInfo::from_graph(&graph)), row, &options, &NoCallees);
            output.decompilation.lines.iter().map(|line| line.text.as_str())
                .collect::<Vec<_>>().join("\n")
        };
        // Control: the lifter's own effects carry the relation.
        let baseline = render(&ir, current);
        assert!(baseline.contains("__result_eax()"), "{baseline}");

        // Row 129 lifts the same schema 105 IR but keeps no result relation:
        // the read stays the call's unknown.
        let frozen = profile::profile(profile::X86_16_MEMORY_EXCHANGE_PROFILE).unwrap();
        let old = render(&ir, frozen);
        assert!(!old.contains("__result_"), "{old}");
        assert!(old.contains("unknown_eax_"), "{old}");

        fn call_effects(ir: &mut crate::ir::FunctionIr) -> &mut Vec<crate::ir::Effect> {
            &mut ir.blocks.iter_mut().flat_map(|block| &mut block.instructions)
                .find(|instruction| instruction.effects.iter()
                    .any(|effect| matches!(effect, crate::ir::Effect::Call { .. })))
                .expect("the indirect call lifts as a call")
                .effects
        }
        // An opaque effect with any reason other than the real-mode lifter's
        // marker does not acquire the call-result relation.
        let mut unrelated = ir.clone();
        call_effects(&mut unrelated).push(crate::ir::Effect::Opaque {
            reason: "unmodeled side effect".to_owned(),
        });
        let text = render(&unrelated, current);
        assert!(!text.contains("__result_eax()"), "{text}");
        assert!(text.contains("unknown_eax_"), "{text}");

        // Without a `Call` effect there is no call whose post-state a later
        // read could observe, even with the exact marker retained.
        let mut no_call = ir.clone();
        call_effects(&mut no_call)
            .retain(|effect| !matches!(effect, crate::ir::Effect::Call { .. }));
        let text = render(&no_call, current);
        assert!(!text.contains("__result_eax()"), "{text}");
        assert!(text.contains("unknown_eax_"), "{text}");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn table_write_audit_keeps_aliases_and_detects_partial_word_overlap() {
        let bytes = scored_com(&[
            0x2e, 0xa3, 0x87, 0x06, // CS word store at 0687 overlaps table byte 0688
            0x2e, 0xa3, 0x90, 0x06, // CS word store outside audited table
            0xa3, 0x88, 0x06, // DS direct store: segment alias unresolved
            0xaa, // STOSB: ES:DI unresolved
            0x2e, 0xa3, 0xff, 0xff, // word wraps to offset zero
            0xc3,
        ]);
        let path = write_com_fixture("table-write-audit", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let graph = crate::analysis::analyze_function(&image, 0x100,
            crate::analysis::Limits { max_instructions: 64, max_blocks: 16 }).unwrap();
        let audit = crate::dos_switch::write_audit(&graph, 0x688, 0x689);
        assert_eq!(audit.direct_cs_overlaps, vec![0x100]);
        assert!(audit.unresolved_sites.contains(&0x108));
        assert!(audit.unresolved_sites.contains(&0x10b));
        assert_eq!(crate::dos_switch::write_audit(&graph, 0, 0).direct_cs_overlaps, vec![0x10c]);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn callee_ds_summary_refuses_writes_nested_calls_and_unresolved_paths() {
        for (name, body, preserves) in [
            ("leaf", vec![0x40, 0xc3], true), // inc ax; ret
            ("writes-ds", vec![0x8e, 0xd8, 0xc3], false), // mov ds,ax; ret
            ("pop-ds", vec![0x1f, 0xc3], false),
            ("nested-call", vec![0xe8, 0x01, 0x00, 0xc3, 0xc3], false),
            ("interrupt", vec![0xcd, 0x21, 0xc3], false),
            ("indirect", vec![0xff, 0xe0], false), // jmp ax
            ("branch-ds-write", vec![0x74, 0x02, 0x8e, 0xd8, 0xc3], false),
        ] {
            let path = write_com_fixture(name, &scored_com(&body));
            let image = crate::image::Image::open(&path).unwrap();
            assert_eq!(crate::dos_service::function_preserves_ds(&image, 0x100), preserves, "{name}");
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn cross_block_service_facts_require_agreement_on_all_predecessors() {
        for (name, body, fallthrough, reachable) in [
            ("known", vec![0xb4, 0x4c, 0xeb, 0x00, 0xcd, 0x21, 0x90, 0xc3], 0x106, false),
            // One arm sets AH=4Ch, the other sets AH=09h. Both enter 010Ah.
            ("disagree", vec![0x74, 0x04, 0xb4, 0x4c, 0xeb, 0x04,
                0xb4, 0x09, 0xeb, 0x00, 0xcd, 0x21, 0x90, 0xc3], 0x10c, true),
            // The arm that falls through a call cannot keep the earlier AH.
            ("call-clobber", vec![0xb4, 0x4c, 0x74, 0x03,
                0xe8, 0x04, 0x00, 0xcd, 0x21, 0x90, 0xc3, 0xc3], 0x109, true),
        ] {
            let path = write_com_fixture(name, &scored_com(&body));
            let image = crate::image::Image::open(&path).unwrap();
            let graph = crate::analysis::analyze_function(
                &image, 0x100, crate::analysis::Limits { max_instructions: 64, max_blocks: 16 },
            ).unwrap();
            let has = graph.blocks.iter().flat_map(|block| &block.instructions)
                .any(|instruction| instruction.address == fallthrough);
            assert_eq!(has, reachable, "{name}: {:?}", graph.warnings);
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn discovery_does_not_invent_a_registration_at_a_call_fallthrough_join() {
        let bytes = scored_com(&[
            0xb8, 0x1b, 0x25, // 0100h: mov ax,251bh
            0xba, 0x0d, 0x01, // 0103h: mov dx,010dh (valid executable RET)
            0x74, 0x03, // 0106h: jz 010bh, known registration arguments
            0xe8, 0x02, 0x00, // 0108h: call 010dh, invalidates arguments
            0xcd, 0x21, // 010bh: join; AH is not unanimous
            0xc3, // 010dh: return
        ]);
        let path = write_com_fixture("dos-call-join-registration", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        for max_instructions in [5, 128] {
            let result = crate::discovery::discover(&image,
                crate::discovery::DiscoveryLimits {
                    max_instructions,
                    ..crate::discovery::DiscoveryLimits::default()
                });
            assert!(!result.candidates.iter().flat_map(|candidate| &candidate.evidence)
                .any(|evidence| matches!(evidence,
                    crate::discovery::CandidateEvidence::DosVectorRegistration { .. })),
                "budget {max_instructions}: missing call-fallthrough predecessor manufactured a registration");
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn dos_probe_rejection_is_not_reported_as_fixed_point_nonconvergence() {
        let bytes = scored_com(&[
            0xff, 0xd3, // call bx: unresolved handler/callee
            0xb4, 0x09, 0xcd, 0x21, 0xc3,
        ]);
        let path = write_com_fixture("dos-probe-rejection", &bytes);
        let image = crate::image::Image::open(&path).unwrap();
        let result = crate::discovery::discover(
            &image, crate::discovery::DiscoveryLimits::default());
        assert!(result.warnings.iter().any(|w| w.contains("indirect calls have unresolved targets")));
        assert!(result.warnings.iter().any(|w| w.contains("DOS service probe was rejected")),
            "{:?}", result.warnings);
        assert!(!result.warnings.iter().any(|w| w.contains("did not settle")),
            "{:?}", result.warnings);
        std::fs::remove_file(path).unwrap();
    }

    /// Optional historical inventory probe; resources and saves are excluded
    /// from the active reverse-engineering scope at the user's request.
    /// This is not part of the executable-code acceptance run.
    /// Previously classified the directory by header bytes rather than extensions.
    ///
    /// `MZ` at offset 0 is a DOS executable. A `.COM` name with no header is
    /// the headerless form DOS loads whole at 0x100. `REM ` at offset 0 is a
    /// text script, and `LS11`/`Ls11` is the resource signature of the `.R3`
    /// graphics files. A signature found *inside* a file is not a header:
    /// `NE` and `LX` occur by chance in bitmap data. Everything else here is
    /// data.
    #[test]
    #[ignore = "requires local F:/test/SGYJ DOS corpus"]
    fn local_sgyj_directory_inventory() {
        let root = std::path::Path::new("F:/test/SGYJ");
        let mut entries = std::fs::read_dir(root)
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| entry.file_type().unwrap().is_file())
            .collect::<Vec<_>>();
        entries.sort_by_key(|entry| entry.file_name());
        let mut executable = 0;
        let mut text = 0;
        let mut data = 0;
        for entry in &entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            let bytes = std::fs::read(entry.path()).unwrap();
            let head = bytes
                .iter()
                .take(12)
                .map(|byte| format!("{byte:02x}"))
                .collect::<Vec<_>>()
                .join(" ");
            let verdict = if bytes.starts_with(b"MZ") {
                executable += 1;
                "dos MZ executable"
            } else if name.to_ascii_uppercase().ends_with(".COM") && bytes.len() <= 0x10000 {
                executable += 1;
                "dos COM image (headerless, loads at 0x100)"
            } else if bytes.starts_with(b"REM ") {
                text += 1;
                "text script"
            } else if bytes.starts_with(b"LS11") || bytes.starts_with(b"Ls11") {
                data += 1;
                "LS11 resource"
            } else {
                data += 1;
                "data"
            };
            println!(
                "INVENTORY {name} size={} head=[{head}] {verdict}",
                bytes.len()
            );
        }
        println!(
            "TOTAL files={} executable={executable} text={text} data={data}",
            entries.len()
        );
        assert_eq!(entries.len(), 69);
        assert_eq!(executable, 8);
        assert_eq!(text, 1);

        // INSTALL.SYS is the installer's script, not a resident driver: its
        // first line is `REM`, it carries the script's own commands, and
        // INSTALL.EXE names it. A loadable driver would start with a header.
        let install_sys = std::fs::read(root.join("INSTALL.SYS")).unwrap();
        assert!(install_sys.starts_with(b"REM "));
        for command in [b"GOTO".as_slice(), b"Set ", b"IF "] {
            assert!(
                install_sys.windows(command.len()).any(|window| window == command),
                "INSTALL.SYS lacks {:?}",
                String::from_utf8_lossy(command)
            );
        }
        let printable = install_sys
            .iter()
            .filter(|&&byte| {
                (0x20..0x7f).contains(&byte) || matches!(byte, b'\r' | b'\n' | b'\t')
            })
            .count();
        assert!(
            printable * 4 > install_sys.len(),
            "{printable} of {} bytes printable",
            install_sys.len()
        );
        let install_exe = std::fs::read(root.join("INSTALL.EXE")).unwrap();
        assert!(
            install_exe
                .windows(b"INSTALL.SYS".len())
                .any(|window| window == b"INSTALL.SYS")
        );

        // The two `.16P` files are 16-dot glyph data: no executable header at
        // offset 0, no `int 21h` anywhere in them, and no program here names
        // either file. INSTALL.16P's first bytes are `0xFF` padding, then a
        // glyph row; ZIKU.16P holds 16x16 bitmap rows throughout.
        for name in ["INSTALL.16P", "ZIKU.16P"] {
            let bytes = std::fs::read(root.join(name)).unwrap();
            assert!(!bytes.starts_with(b"MZ"), "{name}");
            assert!(
                !bytes.windows(2).any(|window| window == [0xcd, 0x21]),
                "{name} holds a DOS call"
            );
            if name == "ZIKU.16P" {
                assert!(
                    bytes.windows(6).any(|window| window == [0x08, 0x08, 0x7f, 0x7f, 0x08, 0x08]),
                    "a 16x16 glyph row"
                );
            }
        }
        for probe in [
            "REKO3.COM",
            "TFDED.COM",
            "SBOPL2.COM",
            "END.EXE",
            "MAIN.EXE",
            "INSTALL.EXE",
            "OPEN.EXE",
            "GRPDRV.EXE",
        ] {
            let bytes = std::fs::read(root.join(probe)).unwrap();
            assert!(
                !bytes.windows(3).any(|window| window == b"16P"),
                "{probe} names a .16P file"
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
