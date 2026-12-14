// theme-lint: 0
//! Class, metadata and global reads. Each runs on a pane's
//! [`crate::remote::Remote`] (its `current` check stops retries once a
//! newer request or another binary made the answer stale).

use super::{Worker, check_next_offset};
use crate::mcp::classes::{
    ClassDetail, ClassPage, ClassSource, CppClass, DataReferences, GlobalFacts,
    MAX_REFERENCE_PAGES, MAX_SYMBOL_PAGES, MetadataSummary, ObjcClass, SwiftType, SymbolScan,
    data_reference_arguments, parse_data_references, parse_data_symbols, symbol_arguments,
};

impl Worker {
    /// One page of a class list.
    pub fn read_class_page(
        &self,
        binary_id: &str,
        source: ClassSource,
        filter: &str,
        offset: usize,
        current: &dyn Fn() -> bool,
    ) -> Result<ClassPage, String> {
        let reply = self.call(
            source.list_tool(),
            source.list_arguments(binary_id, filter, offset),
            current,
        )?;
        let page = ClassPage::parse(source, &reply)?;
        check_next_offset(offset, page.next_offset)?;
        Ok(page)
    }

    /// Whether the image has Objective-C classes or Swift types.
    pub fn read_metadata_summary(
        &self,
        binary_id: &str,
        current: &dyn Fn() -> bool,
    ) -> Result<MetadataSummary, String> {
        let reply = self.call("metadata", MetadataSummary::arguments(binary_id), current)?;
        MetadataSummary::parse(&reply)
    }

    /// One class in full, from `offset` (slots of each vtable, or
    /// Objective-C methods; Swift types come whole).
    pub fn read_class_detail(
        &self,
        binary_id: &str,
        source: ClassSource,
        name: &str,
        offset: usize,
        current: &dyn Fn() -> bool,
    ) -> Result<ClassDetail, String> {
        match source {
            ClassSource::Cpp => {
                let reply = self.call(
                    "read_class",
                    CppClass::arguments(binary_id, name, offset),
                    current,
                )?;
                CppClass::parse(&reply, offset).map(ClassDetail::Cpp)
            }
            ClassSource::Objc => {
                let reply = self.call(
                    "metadata",
                    ObjcClass::arguments(binary_id, name, offset),
                    current,
                )?;
                let class = ObjcClass::parse(&reply)?;
                check_next_offset(offset, class.next_offset)?;
                Ok(ClassDetail::Objc(class))
            }
            ClassSource::Swift => {
                let reply =
                    self.call("metadata", SwiftType::arguments(binary_id, name), current)?;
                SwiftType::parse(&reply).map(ClassDetail::Swift)
            }
        }
    }

    /// What the engine says of the global at `address`.
    pub fn read_global(
        &self,
        binary_id: &str,
        address: u64,
        current: &dyn Fn() -> bool,
    ) -> Result<GlobalFacts, String> {
        let reply = self.call(
            "resolve_data",
            GlobalFacts::arguments(binary_id, address),
            current,
        )?;
        GlobalFacts::parse(&reply, address)
    }

    /// The data references of `function`, from its saved graph, page by
    /// page up to [`MAX_REFERENCE_PAGES`] (the view groups them by target).
    pub fn read_function_globals(
        &self,
        binary_id: &str,
        graph_artifact_id: &str,
        function: u64,
        current: &dyn Fn() -> bool,
    ) -> Result<DataReferences, String> {
        let mut read = DataReferences {
            function,
            ..DataReferences::default()
        };
        let mut offset = 0;
        for page in 0.. {
            if page == MAX_REFERENCE_PAGES {
                read.cut = true;
                break;
            }
            let reply = self.call(
                "read_function_data_references",
                data_reference_arguments(binary_id, graph_artifact_id, function, offset),
                current,
            )?;
            let (rows, next) = parse_data_references(&reply)?;
            check_next_offset(offset, next)?;
            read.refs.extend(rows);
            match next {
                Some(next) => offset = next,
                None => break,
            }
        }
        Ok(read)
    }

    /// The data symbols of the symbol table, up to [`MAX_SYMBOL_PAGES`].
    pub fn read_data_symbols(
        &self,
        binary_id: &str,
        current: &dyn Fn() -> bool,
    ) -> Result<SymbolScan, String> {
        let mut scan = SymbolScan::default();
        let mut offset = 0;
        for page in 0.. {
            if page == MAX_SYMBOL_PAGES {
                scan.cut = true;
                break;
            }
            let reply = self.call("read_symbols", symbol_arguments(binary_id, offset), current)?;
            let (symbols, next) = parse_data_symbols(&reply)?;
            check_next_offset(offset, next)?;
            scan.symbols.extend(symbols);
            match next {
                Some(next) => offset = next,
                None => break,
            }
        }
        scan.symbols.sort_by_key(|symbol| symbol.address);
        scan.symbols
            .dedup_by(|a, b| a.address == b.address && a.name == b.name);
        Ok(scan)
    }
}
