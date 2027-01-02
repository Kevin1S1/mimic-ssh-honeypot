mod create;
mod lookup;
mod mutate;
pub mod nodes;
pub mod snapshot;

pub use nodes::{Metadata, Node, NodeId, NodeKind, S_IFDIR, S_IFLNK, S_IFREG};

use std::collections::BTreeMap;
use std::time::Instant;

pub const DEFAULT_FILE_MODE: u32 = 0o644;

// In total per lookup, as on Linux; nesting alone does not bound the work.
const MAX_SYMLINKS_FOLLOWED: usize = 40;

// PATH_MAX without its terminating NUL.
pub(crate) const MAX_SYMLINK_TARGET_BYTES: usize = 4095;

const MAX_VFS_NODES: usize = 2_000;

pub(crate) const MAX_VFS_BYTES: usize = 8 * 1024 * 1024;

const MAX_VFS_DEPTH: usize = 128;

const MAX_COPY_DEPTH: usize = 64;

#[derive(Debug, Clone)]
pub struct Vfs {
    nodes: Vec<Node>,
    root: NodeId,

    content_bytes: usize,

    work_deadline: Option<Instant>,
}

impl Default for Vfs {
    fn default() -> Self {
        Self::new()
    }
}

impl Vfs {
    pub fn new() -> Self {
        let root = Node {
            name: String::new(),
            parent: None,
            kind: NodeKind::Directory {
                children: BTreeMap::new(),
            },
            meta: Metadata::new(S_IFDIR, 0o755, 0, 0),
        };
        Self {
            nodes: vec![root],
            root: 0,
            content_bytes: 0,
            work_deadline: None,
        }
    }

    pub fn set_work_deadline(&mut self, deadline: Option<Instant>) {
        self.work_deadline = deadline;
    }

    /// Whether the line or Tab completion being run has used up its time.
    /// Checked where the work scales with attacker input: every dispatch, file
    /// read, directory walk and symlink followed.
    pub fn out_of_time(&self) -> bool {
        self.work_deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
    }

    pub fn root(&self) -> NodeId {
        self.root
    }

    pub fn node(&self, id: NodeId) -> &Node {
        &self.nodes[id]
    }

    pub fn is_full(&self, parent: NodeId) -> bool {
        self.nodes.len() >= MAX_VFS_NODES || self.depth_of(parent) >= MAX_VFS_DEPTH
    }

    fn depth_of(&self, id: NodeId) -> usize {
        let mut depth = 0;
        let mut current = id;

        while let Some(parent) = self.nodes[current].parent {
            depth += 1;
            if depth > self.nodes.len() {
                break;
            }
            current = parent;
        }
        depth
    }

    fn height_of(&self, id: NodeId) -> usize {
        let mut height = 0;
        let mut stack = vec![(id, 0)];
        while let Some((node, h)) = stack.pop() {
            height = height.max(h);
            if let NodeKind::Directory { children } = &self.nodes[node].kind {
                stack.extend(children.values().map(|&child| (child, h + 1)));
            }
        }
        height
    }
}

fn now_ts() -> i64 {
    crate::clock::now()
}

#[cfg(test)]
mod tests;
