// theme-lint: 0
//! Typed requests and replies for classes, metadata and globals.
//!
//! - `list_classes` and `read_class`: C++ classes from RTTI (MSVC or
//!   Itanium) and vtables found from code that stores their address.
//!   Names, bases, table addresses and slot values are observed; where a
//!   table ends, `vtable_store` tables, constructors without symbols and
//!   `Class::slot_N` names are inferred.
//! - `metadata`: Objective-C classes and Swift types of a Mach-O image.
//!   Tables and names are observed; that a method IMP or an access
//!   function starts a function is inferred.
//! - `resolve_data`: one global: section, size, declared type and what its
//!   bytes hold. The bytes are observed; the kind and a pointer's target
//!   kind are inferred.
//! - `read_function_data_references`: the globals one function reads,
//!   writes or takes the address of, from its saved graph (inferred).
//! - `read_symbols`: data symbols of an ELF or Mach-O symbol table.

use serde_json::{Value, json};

use super::tools::{Status, hex, parse_address, reply_message};

/// Classes a `list_classes` page (the engine allows 500).
pub const CLASS_PAGE: usize = 200;
/// Rows a `metadata` list page (the engine allows 256).
pub const META_PAGE: usize = 256;
/// Slots of each vtable a `read_class` page (the engine allows 1024).
pub const SLOT_PAGE: usize = 256;
/// Methods an Objective-C `class` page.
pub const METHOD_PAGE: usize = 256;
/// Blocks a `read_function_data_references` page (the engine takes 1-16).
pub const DATA_REF_BLOCKS: usize = 16;
/// Symbols a `read_symbols` page.
pub const SYMBOL_PAGE: usize = 256;

// ---- Class lists ------------------------------------------------------------

/// Where classes come from: C++ RTTI and vtables, Objective-C metadata or
/// Swift type descriptors.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ClassSource {
    #[default]
    Cpp,
    Objc,
    Swift,
}

impl ClassSource {
    pub const ALL: [ClassSource; 3] = [ClassSource::Cpp, ClassSource::Objc, ClassSource::Swift];

    pub fn label(self) -> &'static str {
        match self {
            ClassSource::Cpp => "C++",
            ClassSource::Objc => "Objective-C",
            ClassSource::Swift => "Swift",
        }
    }

    /// What the list's provenance line says.
    pub fn provenance(self) -> &'static str {
        match self {
            ClassSource::Cpp => {
                "Names, bases, table addresses and slot values are read from RTTI and symbols. \
                 Where a table ends, tables found from code that stores their address, \
                 constructors without symbols and slot names are inferred."
            }
            ClassSource::Objc | ClassSource::Swift => {
                "Names, selectors, type encodings, fields and tables are read from the image's \
                 metadata. That a method IMP or an access function starts a function is inferred."
            }
        }
    }

    /// The arguments of one list page.
    pub fn list_arguments(self, binary_id: &str, filter: &str, offset: usize) -> Value {
        let filter = filter.trim();
        let mut arguments = match self {
            ClassSource::Cpp => json!({
                "binary_id": binary_id,
                "offset": offset,
                "limit": CLASS_PAGE,
                "detail": "full",
            }),
            ClassSource::Objc => json!({
                "binary_id": binary_id,
                "kind": "classes",
                "offset": offset,
                "limit": META_PAGE,
                "methods": 0,
            }),
            ClassSource::Swift => json!({
                "binary_id": binary_id,
                "kind": "swift_types",
                "offset": offset,
                "limit": META_PAGE,
            }),
        };
        if !filter.is_empty() {
            let key = if self == ClassSource::Cpp {
                "query"
            } else {
                "filter"
            };
            arguments[key] = json!(filter);
        }
        arguments
    }

    /// The tool of a list page.
    pub fn list_tool(self) -> &'static str {
        match self {
            ClassSource::Cpp => "list_classes",
            ClassSource::Objc | ClassSource::Swift => "metadata",
        }
    }
}

/// A direct base (C++) or the superclass (Objective-C, Swift).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseRef {
    pub name: String,
    /// The exact lookup key when the displayed name was escaped.
    key: Option<String>,
    /// Offset of the base subobject (C++); negative for a virtual base's
    /// offset slot.
    pub offset: Option<i64>,
    pub is_virtual: bool,
}

/// One class of a list, from any source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassRow {
    pub source: ClassSource,
    /// Exact name for the class detail request and Copy Name.
    pub name: String,
    display_name: Option<String>,
    /// The engine's kind: `class`, `si_class`, `vmi_class` (C++), `struct`,
    /// `enum`, `class` (Swift).
    pub kind: Option<String>,
    /// Where the row comes from (`itanium_rtti`, `msvc_rtti`,
    /// `vtable_store`, …).
    pub origin: Option<String>,
    /// The row is inferred (a vtable found only from code).
    pub inferred: bool,
    pub bases: Vec<BaseRef>,
    pub vtables: usize,
    pub slots: usize,
    pub derived: usize,
    /// Objective-C methods (instance and class) or Swift vtable entries.
    pub methods: Option<usize>,
    /// Objective-C ivars or Swift fields.
    pub fields: Option<usize>,
    /// The class's address: the first vtable or the typeinfo (C++), the
    /// class object (Objective-C) or the type descriptor (Swift).
    pub address: Option<u64>,
    /// The engine read the record only in part.
    pub partial: bool,
}

impl ClassRow {
    pub fn display_name(&self) -> &str {
        self.display_name.as_deref().unwrap_or(&self.name)
    }

    fn names(name: &str) -> Option<(String, Option<String>)> {
        if name.len() > super::text::MAX_VALUE_BYTES {
            return None;
        }
        let label = super::text::label(name);
        Some((name.to_owned(), (name != label).then_some(label)))
    }

    fn parse_cpp(row: &Value) -> Option<Self> {
        let (name, display_name) = Self::names(row["name"].as_str()?)?;
        let origin = row["source"].as_str().map(super::text::label);
        let bases = row["bases"]
            .as_array()
            .map(|bases| bases.iter().filter_map(parse_base).collect())
            .unwrap_or_default();
        let vtable = row["vtable_list"]
            .as_array()
            .and_then(|tables| tables.first())
            .and_then(|table| parse_address(&table["address"]));
        Some(Self {
            source: ClassSource::Cpp,
            display_name,
            inferred: origin.as_deref() == Some("vtable_store"),
            name,
            kind: row["kind"].as_str().map(super::text::label),
            origin,
            bases,
            vtables: count(&row["vtables"]),
            slots: count(&row["slots"]),
            derived: count(&row["derived"]),
            methods: None,
            fields: None,
            address: vtable
                .or_else(|| parse_address(&row["type_info"]))
                .or_else(|| parse_address(&row["type_descriptor"])),
            partial: false,
        })
    }

    fn parse_objc(row: &Value) -> Option<Self> {
        let (name, display_name) = Self::names(row["name"].as_str()?)?;
        let methods = row["instance_methods"]
            .as_u64()
            .unwrap_or(0)
            .saturating_add(row["class_methods"].as_u64().unwrap_or(0));
        let superclass = match &row["superclass"] {
            Value::String(name) => Some(super::text::label(name)),
            other => other["name"].as_str().map(super::text::label),
        };
        Some(Self {
            source: ClassSource::Objc,
            display_name,
            name,
            kind: Some(if row["swift_class"].as_bool() == Some(true) {
                "swift class".to_owned()
            } else {
                "class".to_owned()
            }),
            origin: Some("objc".to_owned()),
            inferred: false,
            bases: superclass
                .map(|name| BaseRef {
                    name,
                    key: None,
                    offset: None,
                    is_virtual: false,
                })
                .into_iter()
                .collect(),
            vtables: 0,
            slots: 0,
            derived: 0,
            methods: Some(methods as usize),
            fields: row["ivars"].as_u64().map(|n| n as usize),
            address: parse_address(&row["address"]),
            partial: record_partial(row),
        })
    }

    fn parse_swift(row: &Value) -> Option<Self> {
        let (name, display_name) = Self::names(
            row["name"]
                .as_str()
                .or_else(|| row["qualified_name"].as_str())?,
        )?;
        Some(Self {
            source: ClassSource::Swift,
            display_name,
            name,
            kind: row["kind"].as_str().map(super::text::label),
            origin: Some("swift".to_owned()),
            inferred: false,
            bases: Vec::new(),
            vtables: 0,
            slots: 0,
            derived: 0,
            methods: row["vtable_entries"].as_u64().map(|n| n as usize),
            fields: row["fields"].as_u64().map(|n| n as usize),
            address: parse_address(&row["descriptor"]),
            partial: record_partial(row),
        })
    }

    /// The row's one-line summary: bases or the superclass, then counts.
    /// "Animal · 1 vtable, 8 slots", "NSObject · 7 methods, 3 ivars".
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if !self.bases.is_empty() {
            let bases: Vec<String> = self
                .bases
                .iter()
                .take(8)
                .map(|base| {
                    if base.is_virtual {
                        format!("virtual {}", base.name)
                    } else {
                        base.name.clone()
                    }
                })
                .collect();
            parts.push(bases.join(", "));
        }
        let counts = match self.source {
            ClassSource::Cpp => {
                let mut counts = Vec::new();
                if self.vtables > 0 {
                    counts.push(crate::theme::text::counted(
                        self.vtables,
                        "vtable",
                        "vtables",
                    ));
                    counts.push(crate::theme::text::counted(self.slots, "slot", "slots"));
                }
                if self.derived > 0 {
                    counts.push(format!("{} derived", self.derived));
                }
                counts
            }
            ClassSource::Objc => [
                self.methods
                    .map(|n| crate::theme::text::counted(n, "method", "methods")),
                self.fields
                    .map(|n| crate::theme::text::counted(n, "ivar", "ivars")),
            ]
            .into_iter()
            .flatten()
            .collect(),
            ClassSource::Swift => [
                self.kind.clone(),
                self.fields
                    .filter(|&n| n > 0)
                    .map(|n| crate::theme::text::counted(n, "field", "fields")),
                self.methods
                    .filter(|&n| n > 0)
                    .map(|n| crate::theme::text::counted(n, "vtable entry", "vtable entries")),
            ]
            .into_iter()
            .flatten()
            .collect(),
        };
        if !counts.is_empty() {
            parts.push(counts.join(", "));
        }
        super::text::label(&parts.join(" · "))
    }

    /// What the engine's kind means, for the row's tooltip.
    pub fn kind_text(&self) -> Option<String> {
        let kind = self.kind.as_deref()?;
        Some(
            match (self.source, kind) {
                (ClassSource::Cpp, "class") => "Class without bases (RTTI)",
                (ClassSource::Cpp, "si_class") => "Class with one public base (RTTI)",
                (ClassSource::Cpp, "vmi_class") => "Class with several or virtual bases (RTTI)",
                (ClassSource::Cpp, _) if self.inferred => {
                    "A vtable without RTTI, found from code that stores its address (inferred)"
                }
                (_, other) => return Some(crate::theme::text::sentence_case(other)),
            }
            .to_owned(),
        )
    }
}

fn record_partial(row: &Value) -> bool {
    row["status"]
        .as_str()
        .is_some_and(|status| status != "complete")
}

fn count(value: &Value) -> usize {
    match value {
        Value::Array(items) => items.len(),
        other => other.as_u64().unwrap_or(0) as usize,
    }
}

// A display escape must never become a lookup key for a different class.
fn class_link(name: &str) -> Option<String> {
    (name.len() <= super::text::MAX_VALUE_BYTES).then(|| name.to_owned())
}

fn parse_base(base: &Value) -> Option<BaseRef> {
    let raw = class_link(base["name"].as_str()?)?;
    let name = super::text::label(&raw);
    Some(BaseRef {
        key: (raw != name).then_some(raw),
        name,
        offset: base["offset"].as_i64(),
        is_virtual: base["virtual"].as_bool().unwrap_or(false),
    })
}

/// One page of a class list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClassPage {
    pub status: Status,
    pub rows: Vec<ClassRow>,
    pub skipped: usize,
    pub total: Option<usize>,
    pub next_offset: Option<usize>,
    /// The engine's word on an empty or partial answer ("no RTTI exists").
    pub note: Option<String>,
    /// Why there is no answer (unsupported, not found).
    pub message: Option<String>,
}

impl ClassPage {
    pub fn parse(source: ClassSource, reply: &Value) -> Result<Self, String> {
        let status = Status::parse(&reply["status"]);
        let key = match source {
            ClassSource::Cpp | ClassSource::Objc => "classes",
            ClassSource::Swift => "types",
        };
        let Some(rows) = reply[key].as_array() else {
            if matches!(status, Status::Unsupported | Status::NotFound) || status.has_answer() {
                return Ok(Self {
                    message: Some(reply_message(reply, "The engine returned no class list.")),
                    status,
                    ..Self::default()
                });
            }
            return Err(reply_message(reply, "The server sent no classes."));
        };
        let parse = match source {
            ClassSource::Cpp => ClassRow::parse_cpp,
            ClassSource::Objc => ClassRow::parse_objc,
            ClassSource::Swift => ClassRow::parse_swift,
        };
        let (rows, skipped) = super::tools::parse_rows(rows, parse);
        Ok(Self {
            status: status.with_skipped(skipped),
            rows,
            skipped,
            total: reply["total"].as_u64().map(|n| n as usize),
            next_offset: reply["next_offset"].as_u64().map(|n| n as usize),
            note: reply["note"]
                .as_str()
                .or_else(|| reply["partial_note"].as_str())
                .map(super::text::label),
            message: None,
        })
    }
}

/// What `metadata` kind `summary` says a Mach-O image holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MetadataSummary {
    pub objc_classes: usize,
    pub swift_types: usize,
    pub objc_status: Option<String>,
    pub swift_status: Option<String>,
    /// Not a Mach-O image, or no metadata reader for it.
    pub unsupported: Option<String>,
}

impl MetadataSummary {
    pub fn arguments(binary_id: &str) -> Value {
        json!({ "binary_id": binary_id, "kind": "summary" })
    }

    pub fn parse(reply: &Value) -> Result<Self, String> {
        let status = Status::parse(&reply["status"]);
        if matches!(status, Status::Unsupported | Status::NotFound) {
            return Ok(Self {
                unsupported: Some(reply_message(
                    reply,
                    "Objective-C and Swift metadata are read from Mach-O images only.",
                )),
                ..Self::default()
            });
        }
        if !status.has_answer() {
            return Err(reply_message(reply, "The server read no metadata."));
        }
        Ok(Self {
            objc_classes: count(&reply["objc"]["classes"]),
            swift_types: count(&reply["swift"]["types"]),
            objc_status: reply["objc_status"].as_str().map(super::text::label),
            swift_status: reply["swift_status"].as_str().map(super::text::label),
            unsupported: None,
        })
    }

    /// The image has classes of `source` to list.
    pub fn has(&self, source: ClassSource) -> bool {
        match source {
            ClassSource::Cpp => true,
            ClassSource::Objc => self.objc_classes > 0,
            ClassSource::Swift => self.swift_types > 0,
        }
    }
}

// ---- One class --------------------------------------------------------------

/// A function the class names: a constructor, destructor or method.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Routine {
    pub address: Option<u64>,
    pub name: Option<String>,
    /// Found from code that writes the class's vtable, not from a symbol.
    pub inferred: bool,
}

impl Routine {
    fn parse(value: &Value) -> Option<Self> {
        let address = parse_address(&value["address"]);
        let name = value["name"].as_str().map(super::text::label);
        if address.is_none() && name.is_none() {
            return None;
        }
        Some(Self {
            address,
            name,
            inferred: value["inferred"].as_bool().unwrap_or(false)
                || value["source"].as_str() == Some("vtable_store"),
        })
    }
}

/// One vtable slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slot {
    pub index: usize,
    /// Byte offset in the table.
    pub offset: Option<u64>,
    /// The function the slot holds (observed value).
    pub target: Option<u64>,
    /// `Dog::speak` from a symbol, or `Dog::slot_3` (inferred).
    pub name: Option<String>,
    pub name_inferred: bool,
    pub pure: bool,
    /// The slot holds an import.
    pub import: Option<String>,
}

/// One vtable of a C++ class.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VTable {
    pub address: Option<u64>,
    /// Offset of the subobject the table belongs to.
    pub offset: i64,
    pub origin: Option<String>,
    pub slot_count: usize,
    pub slots: Vec<Slot>,
    /// The engine has more slots from here.
    pub next_slot_offset: Option<usize>,
}

impl VTable {
    fn parse(value: &Value, slot_offset: usize) -> Self {
        let slots = value["slots"]
            .as_array()
            .map(|slots| {
                slots
                    .iter()
                    .enumerate()
                    .map(|(position, slot)| {
                        let import = match &slot["import"] {
                            Value::String(name) => Some(super::text::label(name)),
                            Value::Object(_) => {
                                slot["import"]["name"].as_str().map(super::text::label)
                            }
                            _ => None,
                        };
                        Slot {
                            index: slot["index"]
                                .as_u64()
                                .map_or(slot_offset + position, |n| n as usize),
                            offset: parse_address(&slot["offset"]),
                            target: parse_address(&slot["target"]),
                            name: slot["name"].as_str().map(super::text::label),
                            name_inferred: slot["name_source"].as_str() != Some("symbol"),
                            pure: slot["pure"].as_bool().unwrap_or(false),
                            import,
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        Self {
            address: parse_address(&value["address"]),
            offset: value["offset"].as_i64().unwrap_or(0),
            origin: value["source"].as_str().map(super::text::label),
            slot_count: value["slot_count"].as_u64().map_or(0, |n| n as usize),
            slots,
            next_slot_offset: value["next_slot_offset"].as_u64().map(|n| n as usize),
        }
    }

    pub fn inferred(&self) -> bool {
        self.origin.as_deref() == Some("vtable_store")
    }
}

/// One C++ class from `read_class`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CppClass {
    pub name: String,
    pub raw_name: Option<String>,
    pub kind: Option<String>,
    pub origin: Option<String>,
    pub bases: Vec<BaseRef>,
    pub derived: Vec<String>,
    pub vtables: Vec<VTable>,
    pub constructors: Vec<Routine>,
    pub destructors: Vec<Routine>,
    pub methods: Vec<Routine>,
    pub type_info: Option<u64>,
}

impl CppClass {
    pub fn arguments(binary_id: &str, class: &str, slot_offset: usize) -> Value {
        json!({
            "binary_id": binary_id,
            "class": class,
            "slot_offset": slot_offset,
            "slot_limit": SLOT_PAGE,
        })
    }

    pub fn parse(reply: &Value, slot_offset: usize) -> Result<Self, String> {
        let status = Status::parse(&reply["status"]);
        let class = &reply["class"];
        if !class.is_object() {
            let mut message = reply_message(reply, "The server did not read this class.");
            if let Some(similar) = reply["similar"].as_array().filter(|s| !s.is_empty()) {
                let names: Vec<String> = similar
                    .iter()
                    .filter_map(Value::as_str)
                    .take(10)
                    .map(super::text::label)
                    .collect();
                if !names.is_empty() {
                    message = format!("{message} Similar: {}.", names.join(", "));
                }
            }
            return Err(if status == Status::NotFound {
                message
            } else {
                format!("{message} ({})", status.label())
            });
        }
        let names = |value: &Value| -> Vec<String> {
            value
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|item| item.as_str().or_else(|| item["name"].as_str()))
                        .filter_map(class_link)
                        .collect()
                })
                .unwrap_or_default()
        };
        let routines = |value: &Value| -> Vec<Routine> {
            value
                .as_array()
                .map(|items| items.iter().filter_map(Routine::parse).collect())
                .unwrap_or_default()
        };
        Ok(Self {
            name: super::text::label(class["name"].as_str().unwrap_or_default()),
            raw_name: class["raw_name"].as_str().map(super::text::label),
            kind: class["kind"].as_str().map(super::text::label),
            origin: class["source"].as_str().map(super::text::label),
            bases: class["bases"]
                .as_array()
                .map(|bases| bases.iter().filter_map(parse_base).collect())
                .unwrap_or_default(),
            derived: names(&class["derived"]),
            vtables: class["vtables"]
                .as_array()
                .map(|tables| {
                    tables
                        .iter()
                        .map(|table| VTable::parse(table, slot_offset))
                        .collect()
                })
                .unwrap_or_default(),
            constructors: routines(&class["constructors"]),
            destructors: routines(&class["destructors"]),
            methods: routines(&class["methods"]),
            type_info: parse_address(&class["evidence"]["type_info"])
                .or_else(|| parse_address(&class["evidence"]["type_descriptor"])),
        })
    }

    /// The first slot offset some vtable still has to read.
    pub fn next_slot_offset(&self) -> Option<usize> {
        self.vtables
            .iter()
            .filter_map(|table| table.next_slot_offset)
            .min()
    }

    /// Slots not read yet, over every table.
    pub fn slots_left(&self) -> usize {
        self.vtables
            .iter()
            .filter(|table| table.next_slot_offset.is_some())
            .map(|table| table.slot_count.saturating_sub(table.slots.len()))
            .sum()
    }

    /// Take the slots of a later page (the same class read from
    /// `slot_offset`): each table gets its slots from where it stopped.
    pub fn merge_slots(&mut self, page: CppClass) {
        for table in page.vtables {
            let Some(known) = self
                .vtables
                .iter_mut()
                .find(|known| known.address == table.address && known.offset == table.offset)
            else {
                continue;
            };
            let have = known.slots.len();
            known
                .slots
                .extend(table.slots.into_iter().filter(|slot| slot.index >= have));
            known.next_slot_offset = table.next_slot_offset.filter(|&next| next > have);
        }
    }
}

/// An Objective-C instance variable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ivar {
    pub name: String,
    pub ty: Option<String>,
    pub offset: Option<u64>,
    pub size: Option<u64>,
}

/// An Objective-C method: `-[Class selector]` and its IMP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjcMethod {
    pub name: String,
    pub imp: Option<u64>,
    pub signature: Option<String>,
}

/// One Objective-C class from `metadata` kind `class`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjcClass {
    pub name: String,
    pub address: Option<u64>,
    pub superclass: Option<String>,
    pub superclass_imported: bool,
    pub ivars: Vec<Ivar>,
    pub properties: Vec<(String, Option<String>)>,
    pub protocols: Vec<String>,
    pub methods: Vec<ObjcMethod>,
    pub methods_total: Option<usize>,
    pub next_offset: Option<usize>,
    pub problems: Vec<String>,
}

impl ObjcClass {
    pub fn arguments(binary_id: &str, name: &str, offset: usize) -> Value {
        json!({
            "binary_id": binary_id,
            "kind": "class",
            "name": name,
            "offset": offset,
            "limit": METHOD_PAGE,
        })
    }

    pub fn parse(reply: &Value) -> Result<Self, String> {
        let class = &reply["class"];
        if !class.is_object() {
            return Err(reply_message(reply, "The server did not read this class."));
        }
        let text_list = |value: &Value| -> Vec<String> {
            value
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|item| item.as_str().or_else(|| item["name"].as_str()))
                        .map(super::text::label)
                        .collect()
                })
                .unwrap_or_default()
        };
        let superclass = &class["superclass"];
        Ok(Self {
            name: super::text::label(class["name"].as_str().unwrap_or_default()),
            address: parse_address(&class["address"]),
            superclass: superclass
                .as_str()
                .or_else(|| superclass["name"].as_str())
                .and_then(class_link),
            superclass_imported: superclass["kind"].as_str() == Some("imported"),
            ivars: class["ivars"]
                .as_array()
                .map(|ivars| {
                    ivars
                        .iter()
                        .filter_map(|ivar| {
                            Some(Ivar {
                                name: super::text::label(ivar["name"].as_str()?),
                                ty: ivar["type"]
                                    .as_str()
                                    .or_else(|| ivar["encoding"].as_str())
                                    .map(super::text::label),
                                offset: ivar["offset"].as_u64(),
                                size: ivar["size"].as_u64(),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default(),
            properties: class["properties"]
                .as_array()
                .map(|properties| {
                    properties
                        .iter()
                        .filter_map(|property| {
                            Some((
                                super::text::label(property["name"].as_str()?),
                                property["type"]
                                    .as_str()
                                    .or_else(|| property["attributes"].as_str())
                                    .map(super::text::label),
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default(),
            protocols: text_list(&class["protocols"]),
            methods: reply["methods"]
                .as_array()
                .map(|methods| {
                    methods
                        .iter()
                        .filter_map(|method| {
                            Some(ObjcMethod {
                                name: method["name"]
                                    .as_str()
                                    .or_else(|| method["selector"].as_str())
                                    .map(super::text::label)?,
                                imp: parse_address(&method["imp"]),
                                signature: method["signature"].as_str().map(super::text::label),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default(),
            methods_total: reply["methods_total"].as_u64().map(|n| n as usize),
            next_offset: reply["next_offset"].as_u64().map(|n| n as usize),
            problems: text_list(&class["problems"]),
        })
    }

    /// Take the methods of a later page.
    pub fn merge_methods(&mut self, page: ObjcClass, offset: usize) {
        if offset != self.methods.len() {
            return;
        }
        self.methods.extend(page.methods);
        self.next_offset = page.next_offset.filter(|&next| next > offset);
    }
}

/// A field of a Swift type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwiftField {
    pub name: String,
    pub ty: Option<String>,
    pub var: bool,
}

/// An entry of a Swift class's vtable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwiftSlot {
    pub kind: String,
    pub implementation: Option<u64>,
    pub instance: bool,
}

/// One Swift type from `metadata` kind `swift_type`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwiftType {
    pub name: String,
    pub kind: Option<String>,
    pub superclass: Option<String>,
    pub fields: Vec<SwiftField>,
    pub vtable: Vec<SwiftSlot>,
    pub conformances: Vec<String>,
    pub access_function: Option<u64>,
    pub descriptor: Option<u64>,
    pub partial: bool,
}

/// A Swift type name in a reply: plain text, or `{demangled, mangled}`.
fn swift_name(value: &Value) -> Option<String> {
    swift_name_text(value).map(super::text::label)
}

fn swift_name_text(value: &Value) -> Option<&str> {
    value
        .as_str()
        .or_else(|| value["demangled"].as_str())
        .or_else(|| value["name"].as_str())
        .or_else(|| value["mangled"].as_str())
}

impl SwiftType {
    pub fn arguments(binary_id: &str, name: &str) -> Value {
        json!({ "binary_id": binary_id, "kind": "swift_type", "name": name })
    }

    pub fn parse(reply: &Value) -> Result<Self, String> {
        let ty = &reply["type"];
        if !ty.is_object() {
            return Err(reply_message(reply, "The server did not read this type."));
        }
        Ok(Self {
            name: ty["qualified_name"]
                .as_str()
                .or_else(|| ty["name"].as_str())
                .map(super::text::label)
                .unwrap_or_default(),
            kind: ty["kind"].as_str().map(super::text::label),
            superclass: swift_name_text(&ty["superclass"]).and_then(class_link),
            fields: ty["fields"]
                .as_array()
                .map(|fields| {
                    fields
                        .iter()
                        .filter_map(|field| {
                            Some(SwiftField {
                                name: super::text::label(field["name"].as_str()?),
                                ty: swift_name(&field["type_name"]),
                                var: field["is_var"].as_bool().unwrap_or(false),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default(),
            vtable: ty["vtable"]
                .as_array()
                .map(|slots| {
                    slots
                        .iter()
                        .map(|slot| SwiftSlot {
                            kind: super::text::label(slot["kind"].as_str().unwrap_or("method")),
                            implementation: parse_address(&slot["implementation"]),
                            instance: slot["instance"].as_bool().unwrap_or(true),
                        })
                        .collect()
                })
                .unwrap_or_default(),
            conformances: ty["conformances"]
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|item| {
                            swift_name(item).or_else(|| swift_name(&item["protocol"]))
                        })
                        .collect()
                })
                .unwrap_or_default(),
            access_function: parse_address(&ty["access_function"]),
            descriptor: parse_address(&ty["descriptor"]),
            partial: record_partial(ty) || Status::parse(&reply["status"]) == Status::Partial,
        })
    }
}

/// One class read in full, from its source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClassDetail {
    Cpp(CppClass),
    Objc(ObjcClass),
    Swift(SwiftType),
}

/// What a member row of an open class is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberKind {
    /// A base class or the superclass (follow selects it in the list).
    Base,
    Derived,
    VTable,
    Slot,
    Constructor,
    Destructor,
    Method,
    Field,
    Property,
    Protocol,
    /// A table or descriptor address (data).
    Record,
    /// Swift: the type's metadata access function.
    AccessFunction,
}

/// One row under an open class.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub kind: MemberKind,
    /// What the Name column says (a function's shown name is put in by
    /// the view, from the tab's names, for `function` rows).
    pub label: String,
    /// A muted suffix: the slot name, a type, a signature.
    pub detail: Option<String>,
    pub address: Option<u64>,
    /// `address` is code: Follow opens it as a function.
    pub function: bool,
    pub inferred: bool,
    /// Rows under a vtable are one level deeper.
    pub depth: u8,
    /// A class this row names (bases, derived classes).
    pub class: Option<String>,
}

impl Member {
    fn new(kind: MemberKind, label: impl Into<String>) -> Self {
        Self {
            kind,
            label: super::text::label(&label.into()),
            detail: None,
            address: None,
            function: false,
            inferred: false,
            depth: 1,
            class: None,
        }
    }

    fn detail(mut self, detail: impl Into<String>) -> Self {
        let detail = detail.into();
        self.detail = (!detail.is_empty()).then_some(detail);
        self
    }

    fn at(mut self, address: Option<u64>, function: bool) -> Self {
        self.address = address;
        self.function = function && address.is_some();
        self
    }

    fn inferred(mut self, inferred: bool) -> Self {
        self.inferred = inferred;
        self
    }

    fn class(mut self, name: &str) -> Self {
        self.class = Some(name.to_owned());
        self
    }
}

fn signed_offset(offset: i64) -> String {
    if offset < 0 {
        format!("-0x{:x}", offset.unsigned_abs())
    } else {
        format!("+0x{offset:x}")
    }
}

fn origin_text(origin: Option<&str>) -> &'static str {
    match origin {
        Some("itanium_rtti") => "Itanium RTTI",
        Some("msvc_rtti") => "MSVC RTTI",
        Some("vtable_store") => "found from code",
        Some("symbol") => "symbol",
        _ => "",
    }
}

impl ClassDetail {
    /// The rows under the open class, in order: bases, derived classes,
    /// tables with their slots, then constructors, destructors and
    /// methods (C++); superclass, methods, ivars, properties and protocols
    /// (Objective-C); superclass, access function, fields, vtable and
    /// conformances (Swift).
    pub fn members(&self) -> Vec<Member> {
        match self {
            ClassDetail::Cpp(class) => cpp_members(class),
            ClassDetail::Objc(class) => objc_members(class),
            ClassDetail::Swift(ty) => swift_members(ty),
        }
    }

    /// More of the class to read (slots or methods): the offset and how
    /// many rows are left, when known.
    pub fn more(&self) -> Option<(usize, Option<usize>)> {
        match self {
            ClassDetail::Cpp(class) => class
                .next_slot_offset()
                .map(|next| (next, Some(class.slots_left()))),
            ClassDetail::Objc(class) => class.next_offset.map(|next| {
                (
                    next,
                    class
                        .methods_total
                        .map(|total| total.saturating_sub(class.methods.len())),
                )
            }),
            ClassDetail::Swift(_) => None,
        }
    }

    /// Take a later page of the same class.
    pub fn merge(&mut self, page: ClassDetail, offset: usize) {
        match (self, page) {
            (ClassDetail::Cpp(class), ClassDetail::Cpp(page)) => class.merge_slots(page),
            (ClassDetail::Objc(class), ClassDetail::Objc(page)) => {
                class.merge_methods(page, offset)
            }
            _ => {}
        }
    }
}

fn cpp_members(class: &CppClass) -> Vec<Member> {
    let mut rows = Vec::new();
    for base in &class.bases {
        let mut detail = base.offset.map(signed_offset).unwrap_or_default();
        if base.is_virtual {
            detail = format!("virtual {detail}").trim().to_owned();
        }
        rows.push(
            Member::new(MemberKind::Base, format!("Base {}", base.name))
                .detail(detail)
                .class(base.key.as_deref().unwrap_or(&base.name)),
        );
    }
    for derived in &class.derived {
        rows.push(Member::new(MemberKind::Derived, format!("Derived {derived}")).class(derived));
    }
    for table in &class.vtables {
        let mut detail = vec![crate::theme::text::counted(
            table.slot_count,
            "slot",
            "slots",
        )];
        if table.offset != 0 {
            detail.insert(0, format!("subobject {}", signed_offset(table.offset)));
        }
        let origin = origin_text(table.origin.as_deref());
        if !origin.is_empty() {
            detail.push(origin.to_owned());
        }
        rows.push(
            Member::new(MemberKind::VTable, "vtable")
                .detail(detail.join(" · "))
                .at(table.address, false)
                .inferred(table.inferred()),
        );
        for slot in &table.slots {
            let mut detail = Vec::new();
            if let Some(name) = &slot.name {
                detail.push(name.clone());
            }
            if slot.pure {
                detail.push("pure virtual".to_owned());
            }
            if let Some(import) = &slot.import {
                detail.push(format!("import {import}"));
            }
            let label = match slot.offset {
                Some(offset) => format!("[{}] +0x{offset:x}", slot.index),
                None => format!("[{}]", slot.index),
            };
            let mut member = Member::new(MemberKind::Slot, label)
                .detail(detail.join(" · "))
                .at(slot.target, slot.import.is_none() && !slot.pure)
                .inferred(slot.name_inferred);
            member.depth = 2;
            rows.push(member);
        }
    }
    for (kind, label, routines) in [
        (
            MemberKind::Constructor,
            "Constructor",
            &class.constructors[..],
        ),
        (MemberKind::Destructor, "Destructor", &class.destructors[..]),
        (MemberKind::Method, "Method", &class.methods[..]),
    ] {
        for routine in routines {
            let detail = match (&routine.name, routine.inferred) {
                (Some(name), _) => name.clone(),
                (None, true) => "writes the class's vtable".to_owned(),
                (None, false) => String::new(),
            };
            rows.push(
                Member::new(kind, label)
                    .detail(detail)
                    .at(routine.address, true)
                    .inferred(routine.inferred),
            );
        }
    }
    if let Some(type_info) = class.type_info {
        rows.push(
            Member::new(MemberKind::Record, "typeinfo")
                .detail(class.raw_name.clone().unwrap_or_default())
                .at(Some(type_info), false),
        );
    }
    rows
}

fn objc_members(class: &ObjcClass) -> Vec<Member> {
    let mut rows = Vec::new();
    if let Some(superclass) = &class.superclass {
        let member = Member::new(MemberKind::Base, format!("Superclass {superclass}"));
        rows.push(if class.superclass_imported {
            member.detail("imported")
        } else {
            member.class(superclass)
        });
    }
    for method in &class.methods {
        rows.push(
            Member::new(MemberKind::Method, method.name.clone())
                .detail(method.signature.clone().unwrap_or_default())
                // The IMP is observed; that it starts a function is inferred.
                .at(method.imp, true)
                .inferred(method.imp.is_some()),
        );
    }
    for ivar in &class.ivars {
        let mut detail = Vec::new();
        if let Some(ty) = &ivar.ty {
            detail.push(ty.clone());
        }
        if let Some(offset) = ivar.offset {
            detail.push(format!("+0x{offset:x}"));
        }
        rows.push(
            Member::new(MemberKind::Field, format!("ivar {}", ivar.name))
                .detail(detail.join(" · ")),
        );
    }
    for (name, ty) in &class.properties {
        rows.push(
            Member::new(MemberKind::Property, format!("property {name}"))
                .detail(ty.clone().unwrap_or_default()),
        );
    }
    for protocol in &class.protocols {
        rows.push(Member::new(
            MemberKind::Protocol,
            format!("protocol {protocol}"),
        ));
    }
    if let Some(address) = class.address {
        rows.push(Member::new(MemberKind::Record, "class object").at(Some(address), false));
    }
    rows
}

fn swift_members(ty: &SwiftType) -> Vec<Member> {
    let mut rows = Vec::new();
    if let Some(superclass) = &ty.superclass {
        rows.push(
            Member::new(MemberKind::Base, format!("Superclass {superclass}")).class(superclass),
        );
    }
    if let Some(access) = ty.access_function {
        rows.push(
            Member::new(MemberKind::AccessFunction, "Access function")
                .detail("metadata accessor")
                .at(Some(access), true)
                .inferred(true),
        );
    }
    for field in &ty.fields {
        let word = if field.var { "var" } else { "let" };
        rows.push(
            Member::new(MemberKind::Field, format!("{word} {}", field.name))
                .detail(field.ty.clone().unwrap_or_default()),
        );
    }
    for (index, slot) in ty.vtable.iter().enumerate() {
        let scope = if slot.instance { "" } else { "class " };
        rows.push(
            Member::new(MemberKind::Slot, format!("[{index}]"))
                .detail(format!("{scope}{}", slot.kind))
                .at(slot.implementation, true)
                .inferred(slot.implementation.is_some()),
        );
    }
    for conformance in &ty.conformances {
        rows.push(Member::new(
            MemberKind::Protocol,
            format!("conforms to {conformance}"),
        ));
    }
    if let Some(descriptor) = ty.descriptor {
        rows.push(Member::new(MemberKind::Record, "type descriptor").at(Some(descriptor), false));
    }
    rows
}

// ---- Globals ----------------------------------------------------------------

/// A symbol's facts in a `resolve_data` answer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SymbolFacts {
    pub name: String,
    pub size: Option<u64>,
    /// `symbol_table`, `declared_type`, or `next_name` (inferred).
    pub size_basis: Option<String>,
    pub binding: Option<String>,
    pub library: Option<String>,
    pub offset_in_symbol: u64,
}

/// A type saved for the global or read from debug information.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeclaredType {
    pub c: String,
    pub size: Option<u64>,
    pub source: Option<String>,
}

/// What the engine says of one global (`resolve_data`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GlobalFacts {
    pub address: u64,
    pub status: Status,
    pub mapped: Option<bool>,
    pub section: Option<String>,
    pub segment: Option<String>,
    pub writable: Option<bool>,
    /// The engine's kind (`data`, `unnamed`, `import`, …): inferred.
    pub kind: Option<String>,
    pub symbol: Option<SymbolFacts>,
    pub declared: Option<DeclaredType>,
    /// The stored bytes, hex, from the file.
    pub bytes: Option<String>,
    pub file_offset: Option<u64>,
    /// What the bytes hold: "Number 0x0", "Pointer to function main".
    pub value: Option<String>,
    /// Why the engine reads the value so (its `basis`).
    pub value_basis: Option<String>,
}

impl GlobalFacts {
    pub fn arguments(binary_id: &str, address: u64) -> Value {
        json!({ "binary_id": binary_id, "address": hex(address) })
    }

    pub fn parse(reply: &Value, address: u64) -> Result<Self, String> {
        let status = Status::parse(&reply["status"]);
        if !status.has_answer() && reply["mapped"].is_null() {
            return Err(reply_message(
                reply,
                "The server did not resolve this address.",
            ));
        }
        if let Some(answered) = parse_address(&reply["address"])
            && answered != address
        {
            return Err(format!(
                "The server answered for {} instead of {}.",
                hex(answered),
                hex(address)
            ));
        }
        let text = |value: &Value| value.as_str().map(super::text::label);
        let symbol = &reply["symbol"];
        let declared = &reply["declared_type"];
        Ok(Self {
            address,
            status,
            mapped: reply["mapped"].as_bool(),
            section: text(&reply["section"]),
            segment: text(&reply["segment"]),
            writable: reply["writable"].as_bool(),
            kind: text(&reply["kind"]),
            symbol: symbol["name"].as_str().map(|name| SymbolFacts {
                name: super::text::label(name),
                size: symbol["size"].as_u64(),
                size_basis: text(&symbol["size_basis"]),
                binding: text(&symbol["binding"]),
                library: text(&symbol["library"]),
                offset_in_symbol: symbol["offset_in_symbol"].as_u64().unwrap_or(0),
            }),
            declared: declared["c"]
                .as_str()
                .or_else(|| declared["type"].as_str())
                .map(|c| DeclaredType {
                    c: super::text::line(c),
                    size: declared["size"].as_u64(),
                    source: text(&declared["source"]),
                }),
            bytes: reply["bytes"]["hex"]
                .as_str()
                .filter(|s| {
                    s.len() <= super::text::MAX_VALUE_BYTES
                        && s.bytes().all(|b| b.is_ascii_hexdigit())
                })
                .map(str::to_owned),
            file_offset: reply["bytes"]["file_offset"].as_u64(),
            value: pointee_text(&reply["pointee"]),
            value_basis: text(&reply["pointee"]["basis"]),
        })
    }

    /// The global's size and where it comes from: the symbol table or a
    /// declared type (observed), the next name (inferred), or, with
    /// neither, how many bytes the engine read.
    pub fn size(&self) -> (String, &'static str) {
        if let Some(symbol) = &self.symbol
            && let Some(size) = symbol.size.filter(|&size| size > 0)
        {
            return match symbol.size_basis.as_deref() {
                Some("next_name") => (bytes_text(size), "Inferred: up to the next name"),
                Some("declared_type") => (bytes_text(size), self.declared_size_basis()),
                _ => (bytes_text(size), "Observed: symbol table"),
            };
        }
        if let Some(size) = self.declared.as_ref().and_then(|declared| declared.size) {
            return (bytes_text(size), self.declared_size_basis());
        }
        match self.bytes_read() {
            Some(read) => (
                format!("Not recorded ({} read)", bytes_text(read as u64)),
                "No symbol or declared type gives its size",
            ),
            None => (
                "Not recorded".to_owned(),
                "No symbol or declared type gives its size",
            ),
        }
    }

    /// Where a size from the declared type comes from: a debug file's type
    /// is observed; a type someone stored (Set Type…) is declared.
    fn declared_size_basis(&self) -> &'static str {
        let debug = self
            .declared
            .as_ref()
            .and_then(|declared| declared.source.as_deref())
            .is_some_and(|source| source.contains("debug"));
        if debug {
            "Observed: debug information type"
        } else {
            "Declared: stored type (Set Type…)"
        }
    }

    /// Bytes the engine read from the file.
    pub fn bytes_read(&self) -> Option<usize> {
        self.bytes.as_ref().map(|hex| hex.len() / 2)
    }

    /// "in __DATA,__bss": the section, else the segment.
    pub fn place(&self) -> Option<String> {
        self.section.clone().or_else(|| self.segment.clone())
    }

    /// The name a symbol gives the global, as `name+0x8` inside one.
    pub fn symbol_name(&self) -> Option<String> {
        let symbol = self.symbol.as_ref()?;
        Some(if symbol.offset_in_symbol > 0 {
            format!("{}+0x{:x}", symbol.name, symbol.offset_in_symbol)
        } else {
            symbol.name.clone()
        })
    }
}

fn bytes_text(size: u64) -> String {
    crate::theme::text::counted(size as usize, "byte", "bytes")
}

/// "500000002e" as "50 00 00 00 2e".
pub fn spaced_hex(hex: &str) -> String {
    hex.as_bytes()
        .chunks(2)
        .map(|pair| String::from_utf8_lossy(pair).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

/// What a `pointee` says the bytes hold.
fn pointee_text(pointee: &Value) -> Option<String> {
    let text = |value: &Value| value.as_str().map(super::text::label);
    match pointee["kind"].as_str()? {
        "pointer" => {
            let to = &pointee["to"];
            let target = text(&to["name"])
                .or_else(|| parse_address(&to["address"]).map(hex))
                .or_else(|| text(&to["text"]).map(|text| format!("\u{201c}{text}\u{201d}")));
            Some(match (target, text(&to["kind"])) {
                (Some(target), Some(kind)) => {
                    format!("Pointer to {} {target}", kind.replace('_', " "))
                }
                (Some(target), None) => format!("Pointer to {target}"),
                (None, _) => text(&pointee["raw"])
                    .map(|raw| format!("Pointer {raw}"))
                    .unwrap_or_else(|| "Pointer".into()),
            })
        }
        "number" => Some(match (text(&pointee["hex"]), pointee["value"].as_u64()) {
            (Some(hex), Some(value)) if value > 9 => format!("{hex} ({value})"),
            (Some(hex), _) => hex,
            (None, Some(value)) => value.to_string(),
            (None, None) => "Number".into(),
        }),
        "text" | "c_string" => text(&pointee["text"]).map(|text| format!("\u{201c}{text}\u{201d}")),
        "zero_fill" => Some("Zero fill (no bytes in the file)".into()),
        other => Some(crate::theme::text::sentence_case(&other.replace('_', " "))),
    }
}

/// How a function uses a global.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Access {
    Read,
    Write,
    /// Its address is taken.
    Address,
}

impl Access {
    fn parse(kind: &str) -> Option<Self> {
        match kind {
            "data_read" | "read" | "load" => Some(Self::Read),
            "data_write" | "write" | "store" => Some(Self::Write),
            "data_address" | "address" | "offset" => Some(Self::Address),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Access::Read => "read",
            Access::Write => "write",
            Access::Address => "address",
        }
    }
}

/// One global the function uses, with every site.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsedGlobal {
    pub address: u64,
    /// (site, access), in site order.
    pub sites: Vec<(u64, Access)>,
}

impl UsedGlobal {
    /// "2 reads, 1 write".
    pub fn accesses(&self) -> String {
        let mut parts = Vec::new();
        for (access, one, many) in [
            (Access::Read, "read", "reads"),
            (Access::Write, "write", "writes"),
            (Access::Address, "address taken", "addresses taken"),
        ] {
            let n = self.sites.iter().filter(|(_, a)| *a == access).count();
            if n > 0 {
                parts.push(crate::theme::text::counted(n, one, many));
            }
        }
        parts.join(", ")
    }
}

/// Pages of data references a function read takes at most.
pub const MAX_REFERENCE_PAGES: usize = 128;
/// Pages of the symbol table a globals read takes at most.
pub const MAX_SYMBOL_PAGES: usize = 64;

/// One data reference: site, target and how the site uses the target.
pub type DataRef = (u64, u64, Access);

/// A function's data references (site, target, access), as read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DataReferences {
    pub function: u64,
    pub refs: Vec<DataRef>,
    /// The function has more blocks than were read.
    pub cut: bool,
}

/// The data symbols of a binary, read up to [`MAX_SYMBOL_PAGES`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SymbolScan {
    pub symbols: Vec<DataSymbol>,
    /// The table has more pages than were read.
    pub cut: bool,
}

/// One page of `read_function_data_references`: its references (site,
/// target, access) and the next block offset.
pub fn parse_data_references(reply: &Value) -> Result<(Vec<DataRef>, Option<usize>), String> {
    let Some(blocks) = reply["blocks"].as_array() else {
        return Err(reply_message(reply, "The server sent no data references."));
    };
    let mut refs = Vec::new();
    for block in blocks {
        for reference in block["references"].as_array().into_iter().flatten() {
            let (Some(site), Some(target), Some(access)) = (
                parse_address(&reference["source"]),
                parse_address(&reference["target"]),
                reference["kind"].as_str().and_then(Access::parse),
            ) else {
                continue;
            };
            refs.push((site, target, access));
        }
    }
    Ok((refs, reply["next_offset"].as_u64().map(|n| n as usize)))
}

pub fn data_reference_arguments(
    binary_id: &str,
    graph_artifact_id: &str,
    function: u64,
    offset: usize,
) -> Value {
    json!({
        "binary_id": binary_id,
        "graph_artifact_id": graph_artifact_id,
        "address": hex(function),
        "offset": offset,
        "limit": DATA_REF_BLOCKS,
    })
}

/// Group references by target, skipping those `is_code` says are code
/// (a function's address taken is not a global). Returns the globals in
/// address order and how many code targets were left out.
pub fn group_globals(refs: &[DataRef], is_code: &dyn Fn(u64) -> bool) -> (Vec<UsedGlobal>, usize) {
    let mut globals: std::collections::BTreeMap<u64, Vec<(u64, Access)>> = Default::default();
    let mut code = std::collections::BTreeSet::new();
    for &(site, target, access) in refs {
        if is_code(target) {
            code.insert(target);
            continue;
        }
        let sites = globals.entry(target).or_default();
        if !sites.contains(&(site, access)) {
            sites.push((site, access));
        }
    }
    let globals = globals
        .into_iter()
        .map(|(address, mut sites)| {
            sites.sort();
            UsedGlobal { address, sites }
        })
        .collect();
    (globals, code.len())
}

/// A data symbol of the symbol table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataSymbol {
    pub address: u64,
    pub name: String,
    pub section: Option<String>,
    pub size: Option<u64>,
}

pub fn symbol_arguments(binary_id: &str, offset: usize) -> Value {
    json!({ "binary_id": binary_id, "offset": offset, "limit": SYMBOL_PAGE })
}

/// Sections that hold code, by name: their symbols are not globals.
fn code_section(section: &str) -> bool {
    let name = section.rsplit(',').next().unwrap_or(section);
    matches!(
        name,
        "__text"
            | "__stubs"
            | "__stub_helper"
            | "__auth_stubs"
            | "__init"
            | ".text"
            | ".init"
            | ".fini"
    ) || name.starts_with(".plt")
}

/// One page of `read_symbols`: its data symbols (a defined object, or a
/// Mach-O symbol in a section that holds no code) and the next offset.
pub fn parse_data_symbols(reply: &Value) -> Result<(Vec<DataSymbol>, Option<usize>), String> {
    let status = Status::parse(&reply["status"]);
    let Some(rows) = reply["symbols"].as_array() else {
        return Err(reply_message(
            reply,
            if status == Status::Unsupported {
                "This file has no symbol table the engine reads."
            } else {
                "The server sent no symbols."
            },
        ));
    };
    let mut symbols = Vec::new();
    for row in rows {
        let (Some(address), Some(name)) = (parse_address(&row["address"]), row["name"].as_str())
        else {
            continue;
        };
        let kind = row["kind"].as_str().unwrap_or_default();
        let role = row["role"].as_str().unwrap_or_default();
        let section = row["section"].as_str();
        let data = match kind {
            "object" | "tls" | "common" => true,
            "section_defined" => section.is_some_and(|section| !code_section(section)),
            _ => false,
        };
        if !data
            || name.is_empty()
            || matches!(role, "import" | "debug")
            || section.is_none_or(|section| section.starts_with("SHN_"))
        {
            continue;
        }
        symbols.push(DataSymbol {
            address,
            name: super::text::label(name),
            section: section.map(super::text::label),
            size: row["size"].as_u64().filter(|&size| size > 0),
        });
    }
    Ok((symbols, reply["next_offset"].as_u64().map(|n| n as usize)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cpp_list() -> Value {
        json!({
            "status": "complete", "total": 3, "next_offset": null,
            "classes": [
                {"name": "Animal", "kind": "class", "source": "itanium_rtti", "bases": [],
                 "vtables": 1, "slots": 8, "derived": 1, "type_info": "0x1400021b0",
                 "vtable_list": [{"address": "0x140002510", "offset": 0, "slots": 8}]},
                {"name": "Dog", "kind": "si_class", "source": "itanium_rtti",
                 "bases": [{"name": "Animal", "offset": 0, "virtual": false}],
                 "vtables": 1, "slots": 8, "derived": 0},
                {"name": "Left", "kind": "vmi_class", "source": "itanium_rtti",
                 "bases": [{"name": "Base", "offset": -24, "virtual": true}],
                 "vtables": 4, "slots": 4, "derived": 1, "type_info": "0x140002000",
                 "vtable_list": []},
                {"name": "vtable_140003000", "source": "vtable_store", "vtables": 1, "slots": 2},
            ],
        })
    }

    #[test]
    fn class_links_keep_exact_keys_separate_from_display_labels() {
        let raw = "Base\nname";
        let class = CppClass::parse(
            &json!({
                "status": "complete", "class": {"name":"C","bases":[{"name":raw}], "derived":[raw]}
            }),
            0,
        )
        .unwrap();
        let rows = cpp_members(&class);
        assert_eq!(rows.len(), 2);
        for row in rows {
            assert_eq!(row.class.as_deref(), Some(raw));
            assert!(row.label.contains(r"Base\u{a}name"));
        }
    }

    #[test]
    fn malformed_class_rows_are_counted_without_losing_the_page_or_notes() {
        for (source, key) in [
            (ClassSource::Cpp, "classes"),
            (ClassSource::Objc, "classes"),
            (ClassSource::Swift, "types"),
        ] {
            let mut reply = json!({
                "status":"complete", "note":"original", "total":4, "next_offset":3
            });
            reply[key] = json!([null, {"name": "Animal"}, {"name": 123}]);
            let page = ClassPage::parse(source, &reply).unwrap();
            assert_eq!(page.status, Status::Partial);
            assert_eq!(page.rows.len(), 1);
            assert_eq!(page.rows[0].name, "Animal");
            assert_eq!(page.skipped, 2);
            assert_eq!(page.note.as_deref(), Some("original"));
            assert_eq!(page.next_offset, Some(3));
        }
    }

    #[test]
    fn a_cpp_list_reads_names_bases_and_counts() {
        let page = ClassPage::parse(ClassSource::Cpp, &cpp_list()).unwrap();
        assert_eq!(page.rows.len(), 4);
        let animal = &page.rows[0];
        assert_eq!(animal.address, Some(0x1_4000_2510), "first vtable");
        assert_eq!(animal.summary(), "1 vtable, 8 slots, 1 derived");
        assert_eq!(page.rows[1].summary(), "Animal · 1 vtable, 8 slots");
        assert_eq!(page.rows[2].address, Some(0x1_4000_2000), "typeinfo");
        assert!(page.rows[2].summary().starts_with("virtual Base · "));
        assert!(page.rows[3].inferred, "a table found from code");
        assert!(!page.rows[0].inferred);
        assert_eq!(
            page.rows[1].kind_text().as_deref(),
            Some("Class with one public base (RTTI)")
        );
    }

    #[test]
    fn a_list_without_classes_keeps_the_engines_word() {
        let missing = ClassPage::parse(ClassSource::Cpp, &json!({"status": "partial"})).unwrap();
        assert_eq!(
            missing.message.as_deref(),
            Some("The engine returned no class list.")
        );
        let page = ClassPage::parse(
            ClassSource::Cpp,
            &json!({"status": "complete", "total": 0, "classes": [], "note": "No RTTI in this image."}),
        )
        .unwrap();
        assert!(page.rows.is_empty());
        assert_eq!(page.note.as_deref(), Some("No RTTI in this image."));
        let unsupported = ClassPage::parse(
            ClassSource::Objc,
            &json!({"status": "unsupported", "message": "Mach-O only"}),
        )
        .unwrap();
        assert_eq!(unsupported.message.as_deref(), Some("Mach-O only"));
        assert!(ClassPage::parse(ClassSource::Cpp, &json!({"status": "failed"})).is_err());
    }

    #[test]
    fn list_arguments_name_the_filter_as_each_tool_wants() {
        let cpp = ClassSource::Cpp.list_arguments("b", " dog ", 200);
        assert_eq!(cpp["query"], "dog");
        assert_eq!(cpp["offset"], 200);
        assert_eq!(cpp["detail"], "full");
        let objc = ClassSource::Objc.list_arguments("b", "Header", 0);
        assert_eq!(objc["kind"], "classes");
        assert_eq!(objc["filter"], "Header");
        assert_eq!(objc["methods"], 0);
        let swift = ClassSource::Swift.list_arguments("b", "", 0);
        assert_eq!(swift["kind"], "swift_types");
        assert!(swift.get("filter").is_none());
    }

    #[test]
    fn objc_and_swift_lists_read_their_rows() {
        let objc = ClassPage::parse(
            ClassSource::Objc,
            &json!({"status": "complete", "total": 1, "classes": [
                {"name": "HeaderOpenState", "address": "0x10001c500", "superclass": "NSObject",
                 "instance_methods": 7, "class_methods": 1, "ivars": 3, "status": "complete"}]}),
        )
        .unwrap();
        let row = &objc.rows[0];
        assert_eq!(row.summary(), "NSObject · 8 methods, 3 ivars");
        assert_eq!(row.address, Some(0x1_0001_c500));
        let swift = ClassPage::parse(
            ClassSource::Swift,
            &json!({"status": "partial", "total": 16, "next_offset": 3, "types": [
                {"name": "Shortcuts.Runner", "kind": "class", "descriptor": "0x100012c54",
                 "fields": 8, "vtable_entries": 15, "status": "complete"}]}),
        )
        .unwrap();
        assert_eq!(swift.next_offset, Some(3));
        assert_eq!(
            swift.rows[0].summary(),
            "class, 8 fields, 15 vtable entries"
        );
    }

    #[test]
    fn the_metadata_summary_says_which_lists_exist() {
        let summary = MetadataSummary::parse(&json!({
            "status": "complete", "objc": {"classes": 1}, "swift": {"types": 0},
            "objc_status": "complete", "swift_status": "absent"}))
        .unwrap();
        assert!(summary.has(ClassSource::Cpp));
        assert!(summary.has(ClassSource::Objc));
        assert!(!summary.has(ClassSource::Swift));
        let pe = MetadataSummary::parse(&json!({"status": "unsupported",
            "message": "Objective-C and Swift metadata are read from Mach-O images only"}))
        .unwrap();
        assert!(pe.unsupported.is_some());
        assert!(!pe.has(ClassSource::Objc));
    }

    fn dog(slots: Value, next: Value, slot_offset: usize) -> CppClass {
        CppClass::parse(
            &json!({"status": "complete", "class": {
                "name": "Dog", "raw_name": "3Dog", "kind": "si_class", "source": "itanium_rtti",
                "bases": [{"name": "Animal", "offset": 0, "virtual": false, "direct": true}],
                "derived": [],
                "constructors": [{"address": "0x140001120", "inferred": true, "source": "vtable_store"}],
                "destructors": [], "methods": [],
                "evidence": {"type_info": "0x140002100"},
                "vtables": [{"address": "0x140002440", "offset": 0, "slot_count": 3,
                    "source": "itanium_rtti", "next_slot_offset": next, "slots": slots}]}}),
            slot_offset,
        )
        .unwrap()
    }

    #[test]
    fn a_class_reads_its_tables_and_slots_page_by_page() {
        // The 0.2.1 engine sends no slot index: it counts from slot_offset.
        let mut class = dog(
            json!([
                {"name": "Dog::slot_0", "name_source": "inferred", "offset": "0x0", "target": "0x1400014f0"},
                {"name": "Dog::speak", "name_source": "symbol", "offset": "0x8", "target": "0x140001540"},
            ]),
            json!(2),
            0,
        );
        assert_eq!(class.next_slot_offset(), Some(2));
        assert_eq!(class.slots_left(), 1);
        let detail = ClassDetail::Cpp(class.clone());
        assert_eq!(detail.more(), Some((2, Some(1))));
        let page = dog(
            json!([{"index": 2, "name": "Dog::slot_2", "name_source": "inferred",
                    "offset": "0x10", "target": "0x140001570"}]),
            Value::Null,
            2,
        );
        class.merge_slots(page.clone());
        let slots = &class.vtables[0].slots;
        assert_eq!(slots.iter().map(|s| s.index).collect::<Vec<_>>(), [0, 1, 2]);
        assert_eq!(class.next_slot_offset(), None);
        assert!(slots[0].name_inferred);
        assert!(!slots[1].name_inferred, "a symbol names it");
        // The same page twice adds nothing.
        class.merge_slots(page);
        assert_eq!(class.vtables[0].slots.len(), 3);
    }

    #[test]
    fn a_classes_members_are_labelled_and_link_to_functions() {
        let class = dog(
            json!([{"index": 0, "name": "Dog::slot_0", "name_source": "inferred",
                    "offset": "0x0", "target": "0x1400014f0"},
                   {"index": 1, "pure": true, "offset": "0x8", "target": "0x140009000"}]),
            Value::Null,
            0,
        );
        let members = ClassDetail::Cpp(class).members();
        let kinds: Vec<MemberKind> = members.iter().map(|m| m.kind).collect();
        assert_eq!(
            kinds,
            [
                MemberKind::Base,
                MemberKind::VTable,
                MemberKind::Slot,
                MemberKind::Slot,
                MemberKind::Constructor,
                MemberKind::Record
            ]
        );
        assert_eq!(members[0].class.as_deref(), Some("Animal"));
        assert_eq!(members[1].address, Some(0x1_4000_2440));
        assert!(!members[1].function, "a table is data");
        let slot = &members[2];
        assert_eq!(slot.label, "[0] +0x0");
        assert_eq!(slot.address, Some(0x1_4000_14f0));
        assert!(slot.function && slot.inferred && slot.depth == 2);
        assert_eq!(slot.detail.as_deref(), Some("Dog::slot_0"));
        assert!(!members[3].function, "a pure virtual slot opens nothing");
        assert!(members[4].inferred && members[4].function);
        assert_eq!(
            members[4].detail.as_deref(),
            Some("writes the class's vtable")
        );
    }

    #[test]
    fn a_class_that_is_not_found_says_so() {
        let error = CppClass::parse(
            &json!({"status": "not_found", "message": "No class Dgo.", "similar": ["Dog"]}),
            0,
        )
        .unwrap_err();
        assert_eq!(error, "No class Dgo. Similar: Dog.");
    }

    #[test]
    fn objc_classes_page_their_methods() {
        let reply = |methods: Value, next: Value| {
            json!({"status": "complete", "methods_total": 3, "next_offset": next,
                "class": {"name": "HeaderOpenState", "address": "0x10001c500",
                    "superclass": {"kind": "imported", "name": "NSObject"},
                    "ivars": [{"name": "finished", "type": "BOOL", "offset": 24, "size": 1}],
                    "properties": [], "protocols": []},
                "methods": methods})
        };
        let mut class = ObjcClass::parse(&reply(
            json!([{"name": "-[HeaderOpenState dealloc]", "imp": "0x100001004",
                    "signature": "- (void)dealloc"},
                   {"name": "-[HeaderOpenState finished]", "imp": "0x10000105c"}]),
            json!(2),
        ))
        .unwrap();
        assert!(class.superclass_imported);
        let mut detail = ClassDetail::Objc(class.clone());
        assert_eq!(detail.more(), Some((2, Some(1))));
        let page = ObjcClass::parse(&reply(
            json!([{"name": "-[HeaderOpenState visitPath:]", "imp": "0x100001058"}]),
            Value::Null,
        ))
        .unwrap();
        detail.merge(ClassDetail::Objc(page.clone()), 2);
        assert_eq!(detail.more(), None);
        class.merge_methods(page, 5);
        assert_eq!(
            class.methods.len(),
            2,
            "a page for another offset is dropped"
        );
        let members = detail.members();
        assert_eq!(members[0].label, "Superclass NSObject");
        assert_eq!(
            members[0].class, None,
            "an imported superclass is not listed"
        );
        assert!(members[1].function && members[1].inferred);
        assert_eq!(members[1].detail.as_deref(), Some("- (void)dealloc"));
        assert!(
            members
                .iter()
                .any(|m| m.label == "ivar finished" && m.detail.as_deref() == Some("BOOL · +0x18"))
        );
    }

    #[test]
    fn swift_types_list_fields_and_vtable_entries() {
        let ty = SwiftType::parse(&json!({"status": "partial", "type": {
            "qualified_name": "Shortcuts.Runner", "kind": "class",
            "superclass": {"demangled": "__C.NSObject", "mangled": "So8NSObjectC"},
            "access_function": "0x100003450", "descriptor": "0x100012c54",
            "fields": [{"name": "state", "is_var": true,
                        "type_name": {"demangled": "Runner.State"}}],
            "vtable": [{"kind": "getter", "implementation": null, "instance": true},
                       {"kind": "method", "implementation": "0x100004000", "instance": false}],
            "conformances": []}}))
        .unwrap();
        assert!(ty.partial);
        let members = ClassDetail::Swift(ty).members();
        assert_eq!(members[0].label, "Superclass __C.NSObject");
        assert_eq!(members[1].kind, MemberKind::AccessFunction);
        assert_eq!(members[2].label, "var state");
        assert_eq!(members[2].detail.as_deref(), Some("Runner.State"));
        assert!(!members[3].function, "no implementation");
        assert_eq!(members[4].detail.as_deref(), Some("class method"));
        assert!(members[4].function);
    }

    #[test]
    fn a_global_reads_section_size_type_and_value() {
        let ls = GlobalFacts::parse(
            &json!({"status": "partial", "address": "0x10000c0d8", "mapped": true,
                "section": "__DATA,__bss", "segment": "__DATA", "writable": true,
                "kind": "unnamed", "symbol": null,
                "bytes": {"file_offset": 114904, "hex": "0000000000000000"},
                "pointee": {"kind": "number", "hex": "0x0", "value": 0, "width": 8,
                            "basis": "the value is not a mapped address"}}),
            0x1_0000_c0d8,
        )
        .unwrap();
        assert_eq!(ls.place().as_deref(), Some("__DATA,__bss"));
        assert_eq!(ls.value.as_deref(), Some("0x0"));
        assert_eq!(ls.size().0, "Not recorded (8 bytes read)");
        assert_eq!(ls.symbol_name(), None);
        let named = GlobalFacts::parse(
            &json!({"status": "partial", "address": "0x6000", "mapped": true, "section": ".bss",
                "symbol": {"name": "_ZL7zw_used", "size": 8, "size_basis": "symbol_table"},
                "declared_type": {"c": "uint64_t zw_used", "size": 8, "source": "user"},
                "pointee": {"kind": "zero_fill"}}),
            0x6000,
        )
        .unwrap();
        assert_eq!(
            named.size(),
            ("8 bytes".to_owned(), "Observed: symbol table")
        );
        assert_eq!(named.declared.as_ref().unwrap().c, "uint64_t zw_used");
        assert_eq!(
            named.value.as_deref(),
            Some("Zero fill (no bytes in the file)")
        );
        let inferred = GlobalFacts::parse(
            &json!({"status": "complete", "address": "0x10", "mapped": true,
                "symbol": {"name": "table", "size": 24, "size_basis": "next_name", "offset_in_symbol": 8}}),
            0x10,
        )
        .unwrap();
        assert_eq!(inferred.size().1, "Inferred: up to the next name");
        assert_eq!(inferred.symbol_name().as_deref(), Some("table+0x8"));
        // An answer for another address is not taken.
        assert!(
            GlobalFacts::parse(
                &json!({"status": "complete", "address": "0x20", "mapped": true}),
                0x10
            )
            .is_err()
        );
        assert!(GlobalFacts::parse(&json!({"status": "failed", "message": "no"}), 0x10).is_err());
    }

    #[test]
    fn pointers_numbers_and_text_read_as_values() {
        assert_eq!(
            pointee_text(&json!({"kind": "pointer", "to": {"kind": "function", "name": "main"}})),
            Some("Pointer to function main".into())
        );
        assert_eq!(
            pointee_text(
                &json!({"kind": "pointer", "to": {"kind": "c_string", "address": "0x40"}})
            ),
            Some("Pointer to c string 0x40".into())
        );
        assert_eq!(
            pointee_text(&json!({"kind": "number", "hex": "0x2a", "value": 42})),
            Some("0x2a (42)".into())
        );
        assert_eq!(
            pointee_text(&json!({"kind": "c_string", "text": "usage"})),
            Some("\u{201c}usage\u{201d}".into())
        );
        assert_eq!(pointee_text(&Value::Null), None);
        assert_eq!(spaced_hex("50000a"), "50 00 0a");
    }

    #[test]
    fn a_functions_globals_are_grouped_by_target_without_code() {
        let (refs, next) = parse_data_references(&json!({"next_offset": 4, "blocks": [
            {"address": "0x1000016e0", "references": [
                {"kind": "data_read", "source": "0x100001710", "target": "0x10000c0d8"},
                {"kind": "data_address", "source": "0x10000171c", "target": "0x100001a04"}]},
            {"address": "0x100001754", "references": [
                {"kind": "data_write", "source": "0x100001758", "target": "0x10000c0d8"},
                {"kind": "data_read", "source": "0x100001760", "target": "0x10000c0f8"},
                {"kind": "unknown", "source": "0x100001764", "target": "0x10000c0f8"}]},
        ]}))
        .unwrap();
        assert_eq!(next, Some(4));
        assert_eq!(refs.len(), 4);
        let (globals, code) = group_globals(&refs, &|address| address == 0x1_0000_1a04);
        assert_eq!(code, 1);
        assert_eq!(globals.len(), 2);
        assert_eq!(globals[0].address, 0x1_0000_c0d8);
        assert_eq!(globals[0].accesses(), "1 read, 1 write");
        assert!(parse_data_references(&json!({"status": "failed"})).is_err());
    }

    #[test]
    fn only_data_symbols_are_globals() {
        let (symbols, next) = parse_data_symbols(&json!({"status": "complete", "next_offset": 5, "symbols": [
            {"address": "0x6000", "kind": "object", "name": "_ZL7zw_used", "role": "local", "section": ".bss", "size": 8},
            {"address": "0x4000", "kind": "section", "name": "", "role": "local", "section": ".rodata"},
            {"address": "0x1000", "kind": "function", "name": "main", "role": "export", "section": ".text"},
            {"address": "0x0", "kind": "object", "name": "ZW_FIXTURE", "role": "defined", "section": "SHN_ABS"},
            {"address": "0x8000", "kind": "section_defined", "name": "__ZL7zw_heap", "role": "local", "section": "__DATA,__bss"},
            {"address": "0x3000", "kind": "section_defined", "name": "_helper", "role": "export", "section": "__TEXT,__text"},
            {"address": null, "kind": "undefined", "name": "_malloc", "role": "import"},
        ]}))
        .unwrap();
        assert_eq!(next, Some(5));
        let names: Vec<&str> = symbols.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["_ZL7zw_used", "__ZL7zw_heap"]);
        assert_eq!(symbols[0].size, Some(8));
        assert!(parse_data_symbols(&json!({"status": "unsupported"})).is_err());
    }
}
