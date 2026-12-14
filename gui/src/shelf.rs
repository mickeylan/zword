// theme-lint: 0
//! Saved places for several binaries, keyed by each file's SHA-256.
//!
//! The desktop keeps the last workspace for startup restore. The shelf
//! keeps one workspace per file content as well, so opening any binary
//! that was open before, from any path, returns to where it was left. A
//! file whose bytes changed has a different digest and starts fresh.

use serde::{Deserialize, Serialize};

/// Binaries remembered; the least recently used is dropped first.
pub const LIMIT: usize = 24;

pub trait Keyed {
    fn digest(&self) -> [u8; 32];
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(transparent)]
pub struct Shelf<T> {
    entries: Vec<T>,
}

impl<T> Default for Shelf<T> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
        }
    }
}

impl<T: Keyed> Shelf<T> {
    /// Keep `item` as the most recent entry for its digest.
    pub fn put(&mut self, item: T) {
        let digest = item.digest();
        self.entries.retain(|entry| entry.digest() != digest);
        self.entries.insert(0, item);
        self.entries.truncate(LIMIT);
    }

    pub fn get(&self, digest: &[u8; 32]) -> Option<&T> {
        self.entries.iter().find(|entry| &entry.digest() == digest)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
    struct Place(u8, &'static str);

    impl Keyed for Place {
        fn digest(&self) -> [u8; 32] {
            [self.0; 32]
        }
    }

    #[test]
    fn newest_place_per_digest_wins_and_old_ones_drop() {
        let mut shelf = Shelf::default();
        shelf.put(Place(1, "a"));
        shelf.put(Place(2, "b"));
        shelf.put(Place(1, "c"));
        assert_eq!(shelf.len(), 2);
        assert_eq!(shelf.get(&[1; 32]), Some(&Place(1, "c")));
        assert_eq!(shelf.get(&[3; 32]), None);
        for n in 10..10 + LIMIT as u8 {
            shelf.put(Place(n, "x"));
        }
        assert_eq!(shelf.len(), LIMIT);
        assert!(shelf.get(&[1; 32]).is_none());
        assert!(shelf.get(&[10; 32]).is_some());
    }

    #[test]
    fn shelf_saves_as_a_plain_list() {
        let mut shelf = Shelf::default();
        shelf.put(Place(1, "a"));
        let text = serde_json::to_string(&shelf).unwrap();
        assert_eq!(text, r#"[[1,"a"]]"#);
    }
}
