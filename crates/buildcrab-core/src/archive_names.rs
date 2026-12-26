//! Duplicate/conflict index over archive entry names.
//!
//! Judging an archive listing must refuse a repeated name, a
//! file where earlier entries need a directory (or the
//! reverse order), and an entry under an earlier file, while
//! an explicit directory over an implied ancestor stands.
//! Recording every ancestor as a full path string makes that
//! judgement quadratic in name depth: each entry re-joins,
//! re-hashes or re-compares, and stores every ancestor, so a
//! small archive of deep names costs minutes and gigabytes
//! against its stated size bound. This index is a component
//! trie instead: one node per distinct component path, each
//! component stored once under its parent, so recording an
//! entry costs its own name bytes and total state is linear
//! in the archive's name bytes however deep the names run.
//! Linear is not bounded, though: a node carries its own
//! child map and boxed component key, a few hundred bytes
//! of state per distinct component path, so a small archive
//! of deep distinct names could still force state far past
//! its stated size bound. Recording therefore refuses past
//! [`MAX_ARCHIVE_NAME_COMPONENTS`] distinct component
//! paths, which keeps the index state in the tens of
//! megabytes worst case while admitting orders of magnitude
//! more components than a real overlay or cache archive
//! carries (hundreds of entries with short names).

use std::collections::HashMap;

/// Distinct component paths one archive listing may carry
/// before judging refuses naming the bound: the state bound
/// for [`ArchiveNameIndex`], shared by every judge over an
/// archive listing so no caller can admit a listing whose
/// judging state outgrows it. Shared ancestors count once,
/// so a deep shared chain or many entries under common
/// directories cost their distinct components, never the
/// sum over entries.
pub const MAX_ARCHIVE_NAME_COMPONENTS: usize = 262_144;

/// How an archive entry name conflicts with the names
/// recorded before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveNameConflict {
    /// The name was already recorded as an explicit entry,
    /// file or directory.
    Duplicate,
    /// The name is a regular file where earlier entries
    /// need a directory: it was recorded as an implied
    /// ancestor of an earlier entry.
    FileWhereDirectoryNeeded,
    /// An ancestor of the name was recorded as an explicit
    /// regular file; `depth` is that ancestor's component
    /// count, so the caller can name it from its own
    /// components.
    UnderFile { depth: usize },
    /// Recording the name would carry the listing past
    /// [`MAX_ARCHIVE_NAME_COMPONENTS`] distinct component
    /// paths.
    ComponentBoundExceeded,
}

#[derive(Debug)]
struct Node {
    /// `None` is an implied ancestor directory,
    /// `Some(true)` an explicit directory, `Some(false)`
    /// an explicit regular file.
    state: Option<bool>,
    children: HashMap<Box<[u8]>, usize>,
}

impl Node {
    fn implied() -> Self {
        Self {
            state: None,
            children: HashMap::new(),
        }
    }
}

/// Trie of recorded archive entry names, judged one entry
/// at a time in archive order. Components are the caller's
/// normalised name components (no separators, no current-
/// or parent-dir components); identity is byte equality
/// per component, so `ab` and `a/b` never collide.
#[derive(Debug)]
pub struct ArchiveNameIndex {
    /// Node 0 is the root: the empty name, an implied
    /// directory until an entry records it explicitly.
    nodes: Vec<Node>,
}

impl Default for ArchiveNameIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl ArchiveNameIndex {
    pub fn new() -> Self {
        Self {
            nodes: vec![Node::implied()],
        }
    }

    /// Record one entry: `components` is its normalised
    /// name, `directory` whether it is a directory entry
    /// rather than a regular file. Ancestors become
    /// implied directories; an explicit directory over an
    /// implied ancestor stands. On conflict nothing is
    /// recorded for the entry itself (ancestors already
    /// walked stay implied), so callers refuse the archive
    /// rather than recording past the conflict.
    pub fn record(
        &mut self,
        components: &[&[u8]],
        directory: bool,
    ) -> Result<(), ArchiveNameConflict> {
        let Some((last, ancestors)) = components.split_last() else {
            return self.record_at(0, true, directory);
        };
        let mut current = 0;
        for (index, component) in ancestors.iter().enumerate() {
            current = self.descend(current, component)?.0;
            if self.nodes[current].state == Some(false) {
                return Err(ArchiveNameConflict::UnderFile { depth: index + 1 });
            }
        }
        let (node, existed) = self.descend(current, last)?;
        self.record_at(node, existed, directory)
    }

    fn record_at(
        &mut self,
        node: usize,
        existed: bool,
        directory: bool,
    ) -> Result<(), ArchiveNameConflict> {
        match self.nodes[node].state {
            Some(_) => Err(ArchiveNameConflict::Duplicate),
            None if existed && !directory => Err(ArchiveNameConflict::FileWhereDirectoryNeeded),
            None => {
                self.nodes[node].state = Some(directory);
                Ok(())
            }
        }
    }

    /// The child of `parent` for `component`, created as an
    /// implied directory when absent; the flag says whether
    /// it already existed. Creating a node past
    /// [`MAX_ARCHIVE_NAME_COMPONENTS`] distinct component
    /// paths (every node but the root) refuses instead, so
    /// the index state stays bounded however the listing is
    /// shaped; naming an already-recorded component never
    /// refuses on the bound.
    fn descend(
        &mut self,
        parent: usize,
        component: &[u8],
    ) -> Result<(usize, bool), ArchiveNameConflict> {
        if let Some(&child) = self.nodes[parent].children.get(component) {
            return Ok((child, true));
        }
        if self.nodes.len() > MAX_ARCHIVE_NAME_COMPONENTS {
            return Err(ArchiveNameConflict::ComponentBoundExceeded);
        }
        let child = self.nodes.len();
        self.nodes.push(Node::implied());
        self.nodes[parent]
            .children
            .insert(Box::from(component), child);
        Ok((child, false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(
        index: &mut ArchiveNameIndex,
        name: &str,
        directory: bool,
    ) -> Result<(), ArchiveNameConflict> {
        let components: Vec<&[u8]> = name.split('/').map(str::as_bytes).collect();
        index.record(&components, directory)
    }

    #[test]
    fn conflicts_and_implied_directories() {
        let mut index = ArchiveNameIndex::new();
        // Contents first, explicit directory over the
        // implied ancestors after: the stock archive shape.
        record(&mut index, "a/b/c", false).unwrap();
        record(&mut index, "a/b", true).unwrap();
        record(&mut index, "a", true).unwrap();
        // A component boundary is identity: `ab` is not
        // under `a`, and `a/bc` is not `a/b`.
        record(&mut index, "ab", false).unwrap();
        record(&mut index, "a/bc", false).unwrap();
        // Repeats refuse, file or directory alike.
        assert_eq!(
            record(&mut index, "a/b/c", false),
            Err(ArchiveNameConflict::Duplicate)
        );
        assert_eq!(
            record(&mut index, "a/b", true),
            Err(ArchiveNameConflict::Duplicate)
        );
        // A file where earlier entries need a directory,
        // and an entry under an earlier file naming the
        // ancestor depth, refuse in either order.
        let mut index = ArchiveNameIndex::new();
        record(&mut index, "x/y/z", false).unwrap();
        assert_eq!(
            record(&mut index, "x/y", false),
            Err(ArchiveNameConflict::FileWhereDirectoryNeeded)
        );
        let mut index = ArchiveNameIndex::new();
        record(&mut index, "x/y", false).unwrap();
        assert_eq!(
            record(&mut index, "x/y/z/w", false),
            Err(ArchiveNameConflict::UnderFile { depth: 2 })
        );
        // The empty name is the root: a directory records
        // it, a file needs it as a directory, a repeat
        // duplicates.
        let mut index = ArchiveNameIndex::new();
        assert_eq!(
            index.record(&[], false),
            Err(ArchiveNameConflict::FileWhereDirectoryNeeded)
        );
        index.record(&[], true).unwrap();
        assert_eq!(index.record(&[], true), Err(ArchiveNameConflict::Duplicate));
    }

    #[test]
    fn deep_names_store_one_node_per_component() {
        // Structural bound, not a timing assertion: state
        // is one node per distinct component path, so deep
        // names cost their name bytes however the ancestors
        // are shared or distinct — never the sum of every
        // ancestor's full length.
        // Distinct deep chains: 16 entries of 102
        // components each share nothing but the root.
        let mut index = ArchiveNameIndex::new();
        let firsts: Vec<String> = (0..16).map(|entry| format!("d{entry}")).collect();
        for first in &firsts {
            let mut components: Vec<&[u8]> = vec![first.as_bytes()];
            components.extend(std::iter::repeat_n(&b"a"[..], 100));
            components.push(b"control");
            index.record(&components, false).unwrap();
        }
        assert_eq!(index.nodes.len(), 1 + 16 * 102);
        // One shared deep chain under many leaves: the
        // chain is stored once, not once per entry.
        let mut index = ArchiveNameIndex::new();
        let leaves: Vec<String> = (0..256).map(|entry| format!("f{entry}")).collect();
        for leaf in &leaves {
            let mut components: Vec<&[u8]> = std::iter::repeat_n(&b"a"[..], 100).collect();
            components.push(leaf.as_bytes());
            index.record(&components, false).unwrap();
        }
        assert_eq!(index.nodes.len(), 1 + 100 + 256);
    }

    #[test]
    fn component_bound_refuses_past_the_distinct_limit() {
        // Exactly the bound in distinct component paths
        // stands; one more distinct component refuses, and
        // re-naming a recorded component still judges on its
        // own conflict rather than the bound.
        let mut index = ArchiveNameIndex::new();
        let chain: Vec<&[u8]> =
            std::iter::repeat_n(&b"a"[..], MAX_ARCHIVE_NAME_COMPONENTS).collect();
        index.record(&chain, true).unwrap();
        assert_eq!(index.nodes.len(), 1 + MAX_ARCHIVE_NAME_COMPONENTS);
        let mut deeper = chain.clone();
        deeper.push(b"b");
        assert_eq!(
            index.record(&deeper, false),
            Err(ArchiveNameConflict::ComponentBoundExceeded)
        );
        assert_eq!(
            index.record(&chain, true),
            Err(ArchiveNameConflict::Duplicate)
        );
    }
}
