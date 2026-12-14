// theme-lint: 0
//! Go to: an address expression (`0x1000`, `strcoll`, `sub_1000007f4+0x10`,
//! `off 0x4f0`) and the image's segments it is checked against.

use crate::overview::Summary;
use crate::theme::text;

/// What the typed text asks for, before any name is looked up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Expr {
    /// A hexadecimal address (`0x1000`, or bare hex with no name to match).
    Address(u64),
    /// A file offset (`off 0x4f0`, `offset 4f0`).
    Offset(u64),
    /// A name, maybe with a hexadecimal displacement (`main+0x10`,
    /// `sub_1000-8`). `hex` is the name's value as bare hex, when it reads
    /// as one, used only when no name matches.
    Name {
        name: String,
        delta: i128,
        hex: Option<u64>,
    },
}

/// The prompt shown when Go to has nothing to go to.
pub(super) const EMPTY: &str = "Enter an address, a name, name+0x10, or off and a file offset.";

/// Parse `input` as Go to reads it. Numbers are hexadecimal, with or
/// without `0x`, as IDA reads them.
pub(super) fn parse(input: &str) -> Result<Expr, String> {
    let input = input.trim();
    if input.is_empty() {
        return Err(EMPTY.into());
    }
    if let Some(offset) = file_offset(input) {
        return offset.map(Expr::Offset);
    }
    if let Some(digits) = input
        .strip_prefix("0x")
        .or_else(|| input.strip_prefix("0X"))
    {
        return hex_number(digits)
            .map(Expr::Address)
            .ok_or_else(|| format!("{input} is not a hexadecimal address."));
    }
    let (name, delta) = split_delta(input);
    if name.is_empty() {
        return Err(EMPTY.into());
    }
    Ok(Expr::Name {
        name: name.to_owned(),
        delta,
        hex: hex_number(name),
    })
}

/// `off 0x4f0`, `off0x4f0`, `offset 4f0`: Some(Ok) for a file offset,
/// Some(Err) when the digits after the word are not hexadecimal, None when
/// the text is not a file offset at all (`offset_table` is a name).
fn file_offset(input: &str) -> Option<Result<u64, String>> {
    let lower = input.to_ascii_lowercase();
    let rest = ["offset", "off"]
        .iter()
        .find_map(|word| lower.strip_prefix(word))?;
    let separated =
        rest.starts_with(char::is_whitespace) || rest.starts_with(':') || rest.starts_with("0x");
    if !separated {
        return None;
    }
    let digits = rest.trim_start_matches(|c: char| c.is_whitespace() || c == ':');
    let digits = digits.strip_prefix("0x").unwrap_or(digits);
    Some(hex_number(digits).ok_or_else(|| "Enter a hexadecimal file offset after off.".to_owned()))
}

fn hex_number(digits: &str) -> Option<u64> {
    if digits.is_empty() || digits.len() > 16 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(digits, 16).ok()
}

/// Split `name+0x10` (or `name-8`) at its last sign when what follows is a
/// hexadecimal number; `operator+` and `a-b` without a number stay whole.
fn split_delta(input: &str) -> (&str, i128) {
    let Some(at) = input.rfind(['+', '-']).filter(|&at| at > 0) else {
        return (input, 0);
    };
    let digits = input[at + 1..].trim();
    let digits = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
        .unwrap_or(digits);
    match hex_number(digits) {
        Some(value) => {
            let value = i128::from(value);
            let delta = if input[at..].starts_with('-') {
                -value
            } else {
                value
            };
            (input[..at].trim_end(), delta)
        }
        None => (input, 0),
    }
}

/// `base + delta`, when it stays an address.
pub(super) fn displace(base: u64, delta: i128) -> Option<u64> {
    u64::try_from(i128::from(base) + delta).ok()
}

/// One segment as Go to checks it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Segment {
    name: String,
    start: u64,
    /// Bytes it spans in memory (at least what the file backs).
    span: u64,
    file_offset: Option<u64>,
    file_size: u64,
    /// Readable, writable or executable. `__PAGEZERO` is none of them: it
    /// reserves the low addresses so that they fault.
    accessible: bool,
}

/// A section by address, to name where a location is.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Section {
    name: String,
    start: u64,
    size: u64,
}

/// Where an address is: its segment, and its section when one is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Place {
    pub segment: String,
    pub section: Option<String>,
}

impl Place {
    /// "__DATA,__common", else the segment name.
    pub fn name(&self) -> &str {
        self.section.as_deref().unwrap_or(&self.segment)
    }
}

/// The image's segments, from `inspect_artifact`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Segments {
    segments: Vec<Segment>,
    sections: Vec<Section>,
}

impl Segments {
    pub fn from_summary(summary: &Summary) -> Self {
        // An engine that reports no access bits at all leaves every
        // segment accessible rather than none.
        let reported = summary
            .segments
            .iter()
            .any(|segment| segment.readable || segment.writable || segment.executable);
        let segments = summary
            .segments
            .iter()
            .filter_map(|segment| {
                Some(Segment {
                    name: segment.name.clone(),
                    start: segment.address?,
                    span: segment.memory_size.max(segment.file_size),
                    file_offset: segment.file_offset,
                    file_size: segment.file_size,
                    accessible: !reported
                        || segment.readable
                        || segment.writable
                        || segment.executable,
                })
            })
            .filter(|segment| segment.span > 0)
            .collect();
        let sections = summary
            .sections
            .iter()
            .filter_map(|section| {
                let name = if section.segment.is_empty() {
                    section.name.clone()
                } else {
                    format!("{},{}", section.segment, section.name)
                };
                Some(Section {
                    name,
                    start: section.address?,
                    size: section.size,
                })
            })
            .collect();
        Self { segments, sections }
    }

    /// Whether the image described its segments at all; with none, Go to
    /// cannot check an address and lets it through.
    pub fn is_empty(&self) -> bool {
        self.segments.is_empty()
    }

    /// Where `address` is, or why there is nothing there.
    pub fn place(&self, address: u64) -> Result<Place, String> {
        let Some(segment) = self.segments.iter().find(|segment| {
            address
                .checked_sub(segment.start)
                .is_some_and(|delta| delta < segment.span)
        }) else {
            return Err(format!(
                "{} is not in a mapped segment.",
                text::addr(address)
            ));
        };
        if !segment.accessible {
            return Err(format!(
                "{} is in {}, which maps no accessible memory.",
                text::addr(address),
                segment.name
            ));
        }
        let section = self
            .sections
            .iter()
            .find(|section| {
                address
                    .checked_sub(section.start)
                    .is_some_and(|delta| delta < section.size)
            })
            .map(|section| section.name.clone());
        Ok(Place {
            segment: segment.name.clone(),
            section,
        })
    }

    /// The address file offset `offset` is loaded at.
    pub fn address_of_offset(&self, offset: u64) -> Result<u64, String> {
        self.segments
            .iter()
            .find_map(|segment| {
                let start = segment.file_offset?;
                let delta = offset.checked_sub(start)?;
                // A malformed segment table must not wrap past the top.
                (delta < segment.file_size)
                    .then(|| segment.start.checked_add(delta))
                    .flatten()
            })
            .ok_or_else(|| format!("No segment loads file offset 0x{offset:x}."))
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::overview::{Section as SummarySection, Segment as SummarySegment};

    #[test]
    fn expressions_read_as_ida_reads_them() {
        assert_eq!(parse("0x1000"), Ok(Expr::Address(0x1000)));
        assert_eq!(parse(" 0X1f "), Ok(Expr::Address(0x1f)));
        assert!(parse("0xzz").is_err());
        assert_eq!(parse("off 0x4f0"), Ok(Expr::Offset(0x4f0)));
        assert_eq!(parse("offset 4f0"), Ok(Expr::Offset(0x4f0)));
        assert_eq!(parse("off0x10"), Ok(Expr::Offset(0x10)));
        assert!(parse("off xyz").is_err());
        // A name that starts with "off" stays a name.
        assert!(matches!(
            parse("offset_table"),
            Ok(Expr::Name { delta: 0, .. })
        ));
        assert_eq!(
            parse("sub_1000007f4+0x10"),
            Ok(Expr::Name {
                name: "sub_1000007f4".into(),
                delta: 0x10,
                hex: None,
            })
        );
        assert_eq!(
            parse("main - 8"),
            Ok(Expr::Name {
                name: "main".into(),
                delta: -8,
                hex: None,
            })
        );
        // Bare hex is a name first, else a number.
        assert_eq!(
            parse("1000007f4"),
            Ok(Expr::Name {
                name: "1000007f4".into(),
                delta: 0,
                hex: Some(0x1000007f4),
            })
        );
        // Operators and dashes without a number stay part of the name.
        assert_eq!(
            parse("operator+"),
            Ok(Expr::Name {
                name: "operator+".into(),
                delta: 0,
                hex: None,
            })
        );
        assert!(matches!(parse("foo-bar"), Ok(Expr::Name { delta: 0, .. })));
        // IDA reads what follows a sign as hex: a-b is a minus 0xb.
        assert!(matches!(parse("a-b"), Ok(Expr::Name { delta: -0xb, .. })));
        assert_eq!(parse("   "), Err(EMPTY.into()));
        assert_eq!(displace(0x10, -0x20), None);
        assert_eq!(displace(0x10, 0x20), Some(0x30));
    }

    /// ls's segments as inspect_artifact reports them.
    pub(crate) fn ls_segments() -> Segments {
        let segment = |name: &str, address, size, offset, file_size, r, w, x| SummarySegment {
            name: name.into(),
            address: Some(address),
            file_offset: Some(offset),
            file_size,
            memory_size: size,
            readable: r,
            writable: w,
            executable: x,
        };
        let summary = Summary {
            format: Some("macho".into()),
            architecture: Some("arm64".into()),
            entry: None,
            image_base: None,
            segments: vec![
                segment("__PAGEZERO", 0, 0x1_0000_0000, 0, 0, false, false, false),
                segment(
                    "__TEXT",
                    0x1_0000_0000,
                    0x8000,
                    0,
                    0x8000,
                    true,
                    false,
                    true,
                ),
                segment(
                    "__DATA",
                    0x1_0000_c000,
                    0x4000,
                    0xc000,
                    0x1000,
                    true,
                    true,
                    false,
                ),
            ],
            segments_total: Some(3),
            next_offset: None,
            sections: vec![SummarySection {
                segment: "__DATA".into(),
                name: "__common".into(),
                address: Some(0x1_0000_c020),
                size: 0x40,
                file_offset: None,
                kind: Some("zerofill".into()),
                flags: None,
                instructions: false,
            }],
            sections_total: Some(1),
            pe_magic: None,
            status: crate::mcp::tools::Status::Complete,
        };
        Segments::from_summary(&summary)
    }

    #[test]
    fn segments_reject_page_zero_and_gaps_and_name_sections() {
        let segments = ls_segments();
        assert_eq!(
            segments.place(0x1).unwrap_err(),
            "0x1 is in __PAGEZERO, which maps no accessible memory."
        );
        assert_eq!(
            segments.place(0x1_0000_9000).unwrap_err(),
            "0x100009000 is not in a mapped segment."
        );
        assert_eq!(segments.place(0x1_0000_07f4).unwrap().name(), "__TEXT");
        // Zero fill past the file's bytes is still mapped.
        assert_eq!(
            segments.place(0x1_0000_c02c).unwrap().name(),
            "__DATA,__common"
        );
        assert_eq!(segments.address_of_offset(0x7f4), Ok(0x1_0000_07f4));
        assert_eq!(segments.address_of_offset(0xc010), Ok(0x1_0000_c010));
        assert!(segments.address_of_offset(0xd000).is_err());
        assert!(Segments::default().is_empty());
    }
}
