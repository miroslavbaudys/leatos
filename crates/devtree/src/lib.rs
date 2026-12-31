//! Flattened device tree (DTB, devicetree specification v0.4 §5) reader
//! for the kernel's platform discovery (`kernel/src/platform/dtb.rs`).
//!
//! Written for firmware-edited trees: the Raspberry Pi's firmware, U-Boot
//! and QEMU edit the blob with libfdt, which leaves `FDT_NOP` tokens
//! anywhere between properties and nodes; every walk here skips them (the
//! `fdt` crate 0.1.5 panicked on them). Every read is bounds-checked: a
//! malformed blob gives `None` or ends an iteration, never a panic, and
//! every walk advances, so it ends (fuzz target `dtb`).
//!
//! No allocation: the kernel parses the tree before its heap exists. A
//! [`Node`] carries the start of each ancestor (up to [`MAX_DEPTH`]), so
//! [`Tree::cpu_addr`] can translate a bus address through the ancestors'
//! `ranges` to the address the CPU uses (the Pi's peripherals: bus
//! `0x7e..` is CPU `0xfe..`).

#![no_std]
#![forbid(unsafe_code)]

const MAGIC: u32 = 0xd00d_feed;
const BEGIN_NODE: u32 = 1;
const END_NODE: u32 = 2;
const PROP: u32 = 3;
const NOP: u32 = 4;
// FDT_END (9) and anything else end a walk.
const HEADER_LEN: usize = 40;

/// Ancestors a [`Node`] remembers; deeper nodes are not visited.
pub const MAX_DEPTH: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Shorter than its header or its `totalsize`.
    TooShort,
    BadMagic,
    /// Not compatible with version 17.
    BadVersion,
    /// A block outside the blob.
    BadLayout,
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn be64(b: &[u8], at: usize) -> Option<u64> {
    Some((be32(b, at)? as u64) << 32 | be32(b, at.checked_add(4)?)? as u64)
}

fn align4(x: usize) -> Option<usize> {
    Some(x.checked_add(3)? & !3)
}

/// The NUL-terminated string at `at` (UTF-8 only).
fn cstr(b: &[u8], at: usize) -> Option<&str> {
    let rest = b.get(at..)?;
    let len = rest.iter().position(|&c| c == 0)?;
    core::str::from_utf8(&rest[..len]).ok()
}

/// A blob's `totalsize`, from its first 8 bytes (to bound a slice over a
/// blob in memory before parsing it).
pub fn total_size(header: &[u8]) -> Option<usize> {
    (be32(header, 0)? == MAGIC).then_some(be32(header, 4)? as usize)
}

/// A parsed device tree: the blob's blocks.
#[derive(Clone, Copy, Debug)]
pub struct Tree<'a> {
    structs: &'a [u8],
    strings: &'a [u8],
    rsvmap: &'a [u8],
    size: usize,
}

impl<'a> Tree<'a> {
    pub fn parse(blob: &'a [u8]) -> Result<Self, Error> {
        if blob.len() < HEADER_LEN {
            return Err(Error::TooShort);
        }
        let h = |i: usize| be32(blob, i * 4).map(|v| v as usize).ok_or(Error::TooShort);
        if h(0)? != MAGIC as usize {
            return Err(Error::BadMagic);
        }
        let size = h(1)?;
        if size > blob.len() || size < HEADER_LEN {
            return Err(Error::TooShort);
        }
        let blob = &blob[..size];
        let (off_struct, off_strings, off_rsv) = (h(2)?, h(3)?, h(4)?);
        let (version, last_compatible) = (h(5)?, h(6)?);
        if version < 17 || last_compatible > 17 {
            return Err(Error::BadVersion);
        }
        let (size_strings, size_struct) = (h(8)?, h(9)?);
        let block = |off: usize, len: usize| {
            let end = off.checked_add(len).ok_or(Error::BadLayout)?;
            blob.get(off..end).ok_or(Error::BadLayout)
        };
        Ok(Tree {
            structs: block(off_struct, size_struct)?,
            strings: block(off_strings, size_strings)?,
            rsvmap: blob.get(off_rsv..).ok_or(Error::BadLayout)?,
            size,
        })
    }

    /// The blob's `totalsize`.
    pub fn total_size(&self) -> usize {
        self.size
    }

    /// The memory reservation block (`/memreserve/`): (address, size),
    /// up to the terminating (0, 0) entry.
    pub fn memreserve(&self) -> impl Iterator<Item = (u64, u64)> + use<'a> {
        let rsv = self.rsvmap;
        let mut at = 0usize;
        core::iter::from_fn(move || {
            let entry = (be64(rsv, at)?, be64(rsv, at.checked_add(8)?)?);
            at = at.checked_add(16)?;
            (entry != (0, 0)).then_some(entry)
        })
    }

    fn token(&self, at: usize) -> Option<u32> {
        be32(self.structs, at)
    }

    fn skip_nops(&self, mut at: usize) -> usize {
        while self.token(at) == Some(NOP) {
            at += 4;
        }
        at
    }

    /// The property at `at`: (name, value, where the next token starts).
    fn prop_at(&self, at: usize) -> Option<(&'a str, &'a [u8], usize)> {
        if self.token(at)? != PROP {
            return None;
        }
        let len = be32(self.structs, at + 4)? as usize;
        let name_off = be32(self.structs, at + 8)? as usize;
        let start = at.checked_add(12)?;
        let value = self.structs.get(start..start.checked_add(len)?)?;
        let name = cstr(self.strings, name_off)?;
        Some((name, value, align4(start + len)?))
    }

    /// The node whose `FDT_BEGIN_NODE` token is at `start`.
    fn node(&self, start: usize, path: [u32; MAX_DEPTH], depth: usize) -> Option<Node<'a>> {
        if self.token(start)? != BEGIN_NODE {
            return None;
        }
        let name = cstr(self.structs, start + 4)?;
        let body = align4(start + 4 + name.len() + 1)?;
        Some(Node {
            tree: *self,
            start: u32::try_from(start).ok()?,
            body,
            name,
            path,
            depth,
        })
    }

    /// Where the token after the node starting at `start` begins.
    fn skip_node(&self, start: usize) -> Option<usize> {
        let mut at = start;
        let mut depth = 0usize;
        loop {
            match self.token(at)? {
                BEGIN_NODE => {
                    let name = cstr(self.structs, at + 4)?;
                    at = align4(at + 4 + name.len() + 1)?;
                    depth += 1;
                }
                END_NODE => {
                    at += 4;
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        return Some(at);
                    }
                }
                PROP => at = self.prop_at(at)?.2,
                NOP => at += 4,
                _ => return None,
            }
        }
    }

    pub fn root(&self) -> Option<Node<'a>> {
        self.node(self.skip_nops(0), [0; MAX_DEPTH], 0)
    }

    /// Every node, depth first in document order (the root first).
    pub fn nodes(&self) -> Nodes<'a> {
        Nodes {
            tree: *self,
            at: 0,
            path: [0; MAX_DEPTH],
            depth: 0,
            done: false,
        }
    }

    /// The node at `path` ("/soc/serial@7e201000"); a component without a
    /// unit address also matches a node that has one ("/memory").
    pub fn find_path(&self, path: &str) -> Option<Node<'a>> {
        let mut node = self.root()?;
        for part in path.split('/').filter(|p| !p.is_empty()) {
            node = node.children().find(|c| {
                c.name == part || (!part.contains('@') && c.name.split('@').next() == Some(part))
            })?;
        }
        Some(node)
    }

    /// A path or an alias from `/aliases` ("serial0").
    pub fn resolve(&self, path_or_alias: &str) -> Option<Node<'a>> {
        if path_or_alias.starts_with('/') {
            return self.find_path(path_or_alias);
        }
        let path = self.find_path("/aliases")?.prop_str(path_or_alias)?;
        path.starts_with('/').then(|| self.find_path(path))?
    }

    /// The node `/chosen/stdout-path` names (options after `:` dropped:
    /// "serial0:115200n8").
    pub fn stdout(&self) -> Option<Node<'a>> {
        let path = self.find_path("/chosen")?.prop_str("stdout-path")?;
        self.resolve(path.split(':').next()?)
    }

    /// The first node in use ([`Node::in_use`]) with one of the `compatible`
    /// strings `with`.
    pub fn find_compatible(&self, with: &[&str]) -> Option<Node<'a>> {
        self.nodes().find(|n| n.compatible(with) && n.in_use())
    }

    /// `addr` in `node`'s `reg` space as the CPU sees it: through the
    /// `ranges` of every ancestor bus below the root. `None` if a bus on the
    /// way has no `ranges` (not memory-mapped), the address is outside them,
    /// or uses more than 2 cells (PCI).
    pub fn cpu_addr(&self, node: &Node<'a>, addr: u64) -> Option<u64> {
        let mut addr = addr;
        for i in (1..node.depth).rev() {
            let bus = self.node(node.path[i] as usize, node.path, i)?;
            let up = self.node(node.path[i - 1] as usize, node.path, i - 1)?;
            addr = bus.translate(addr, up.address_cells())?;
        }
        Some(addr)
    }
}

/// Depth-first iterator over a tree's nodes ([`Tree::nodes`]).
pub struct Nodes<'a> {
    tree: Tree<'a>,
    at: usize,
    path: [u32; MAX_DEPTH],
    depth: usize,
    done: bool,
}

impl<'a> Iterator for Nodes<'a> {
    type Item = Node<'a>;

    fn next(&mut self) -> Option<Node<'a>> {
        while !self.done {
            let Some(token) = self.tree.token(self.at) else { break };
            match token {
                BEGIN_NODE if self.depth < MAX_DEPTH => {
                    let Some(node) = self.tree.node(self.at, self.path, self.depth) else { break };
                    self.path[self.depth] = node.start;
                    self.depth += 1;
                    self.at = node.body;
                    return Some(node);
                }
                END_NODE if self.depth > 0 => {
                    self.depth -= 1;
                    self.at += 4;
                }
                PROP => match self.tree.prop_at(self.at) {
                    Some((_, _, next)) => self.at = next,
                    None => break,
                },
                NOP => self.at += 4,
                // END, a node too deep, an unbalanced end, anything else.
                _ => break,
            }
        }
        self.done = true;
        None
    }
}

/// A node, with the starts of its ancestors (for [`Tree::cpu_addr`]).
#[derive(Clone, Copy, Debug)]
pub struct Node<'a> {
    tree: Tree<'a>,
    start: u32,
    /// Where its properties start (after the name).
    body: usize,
    /// Unit name, "serial@7e201000" ("" for the root).
    pub name: &'a str,
    path: [u32; MAX_DEPTH],
    /// Ancestors: 0 for the root.
    pub depth: usize,
}

impl<'a> Node<'a> {
    /// The properties up to the first child, NOPs skipped.
    pub fn props(&self) -> impl Iterator<Item = (&'a str, &'a [u8])> + use<'a> {
        let tree = self.tree;
        let mut at = self.body;
        core::iter::from_fn(move || {
            at = tree.skip_nops(at);
            let (name, value, next) = tree.prop_at(at)?;
            at = next;
            Some((name, value))
        })
    }

    pub fn prop(&self, name: &str) -> Option<&'a [u8]> {
        self.props().find(|&(n, _)| n == name).map(|(_, v)| v)
    }

    /// The property's first string.
    pub fn prop_str(&self, name: &str) -> Option<&'a str> {
        self.strings(name)?.next()
    }

    /// The property's NUL-separated strings (a string list).
    pub fn strings(&self, name: &str) -> Option<impl Iterator<Item = &'a str> + use<'a>> {
        let value = self.prop(name)?;
        let value = value.strip_suffix(&[0]).unwrap_or(value);
        Some(value.split(|&b| b == 0).filter_map(|s| core::str::from_utf8(s).ok()))
    }

    /// The property as big-endian 32-bit cells (a trailing partial cell is
    /// dropped).
    pub fn cells(&self, name: &str) -> Option<impl Iterator<Item = u32> + use<'a>> {
        let value = self.prop(name)?;
        Some(value.as_chunks::<4>().0.iter().map(|c| u32::from_be_bytes(*c)))
    }

    pub fn prop_u32(&self, name: &str) -> Option<u32> {
        self.cells(name)?.next()
    }

    /// Whether its `compatible` list holds one of `with`.
    pub fn compatible(&self, with: &[&str]) -> bool {
        self.strings("compatible").is_some_and(|mut c| c.any(|s| with.contains(&s)))
    }

    /// No `status`, or `okay` (`ok` in old trees).
    pub fn enabled(&self) -> bool {
        self.prop_str("status").is_none_or(|s| s == "okay" || s == "ok")
    }

    /// Enabled, and so is every bus above it: a device on a bus that is off
    /// may have neither clock nor power.
    pub fn in_use(&self) -> bool {
        let mut node = Some(*self);
        while let Some(n) = node {
            if !n.enabled() {
                return false;
            }
            node = n.parent();
        }
        true
    }

    /// `#address-cells` for its children (default 2).
    pub fn address_cells(&self) -> usize {
        self.prop_u32("#address-cells").map_or(2, |c| c as usize)
    }

    /// `#size-cells` for its children (default 1).
    pub fn size_cells(&self) -> usize {
        self.prop_u32("#size-cells").map_or(1, |c| c as usize)
    }

    pub fn parent(&self) -> Option<Node<'a>> {
        let depth = self.depth.checked_sub(1)?;
        self.tree.node(self.path[depth] as usize, self.path, depth)
    }

    /// The child nodes, NOPs skipped.
    pub fn children(&self) -> impl Iterator<Item = Node<'a>> + use<'a> {
        let tree = self.tree;
        let mut path = self.path;
        let depth = self.depth + 1;
        let deep_enough = depth <= MAX_DEPTH;
        if deep_enough {
            path[self.depth] = self.start;
        }
        let mut at = self.body;
        let mut done = !deep_enough;
        core::iter::from_fn(move || {
            if done {
                return None;
            }
            loop {
                at = tree.skip_nops(at);
                match tree.token(at) {
                    Some(PROP) => match tree.prop_at(at) {
                        Some((_, _, next)) => at = next,
                        None => break,
                    },
                    Some(BEGIN_NODE) => {
                        let child = tree.node(at, path, depth);
                        match (child, tree.skip_node(at)) {
                            (Some(child), Some(next)) => {
                                at = next;
                                return Some(child);
                            }
                            _ => break,
                        }
                    }
                    _ => break,
                }
            }
            done = true;
            None
        })
    }

    /// Its `reg` entries (address, size) in its parent's address space,
    /// with the parent's cell sizes (at most 2 each). `None` without `reg`,
    /// or if an entry has no cells (it would never end).
    pub fn reg(&self) -> Option<impl Iterator<Item = (u64, u64)> + use<'a>> {
        let (ac, sc) = match self.parent() {
            Some(p) => (p.address_cells(), p.size_cells()),
            None => (2, 1),
        };
        if ac > 2 || sc > 2 || ac + sc == 0 {
            return None;
        }
        let mut cells = self.cells("reg")?;
        Some(core::iter::from_fn(move || {
            let addr = (0..ac).try_fold(0u64, |a, _| Some(a << 32 | cells.next()? as u64))?;
            let size = (0..sc).try_fold(0u64, |a, _| Some(a << 32 | cells.next()? as u64))?;
            Some((addr, size))
        }))
    }

    /// Every `reg` entry at its CPU address, `None` for one without: see
    /// [`Tree::cpu_addr`].
    pub fn regs_cpu(&self) -> impl Iterator<Item = Option<(u64, u64)>> + use<'a> {
        let node = *self;
        let regs = self.reg().into_iter().flatten();
        regs.map(move |(addr, size)| Some((node.tree.cpu_addr(&node, addr)?, size)))
    }

    /// `reg` entry `i` at its CPU address: (address, size).
    pub fn reg_cpu(&self, i: usize) -> Option<(u64, u64)> {
        let (addr, size) = self.reg()?.nth(i)?;
        Some((self.tree.cpu_addr(self, addr)?, size))
    }

    /// Map `addr` from this bus's child space to its parent's through its
    /// `ranges` (`parent_cells` = the parent's `#address-cells`).
    fn translate(&self, addr: u64, parent_cells: usize) -> Option<u64> {
        let value = self.prop("ranges")?;
        if value.is_empty() {
            return Some(addr); // identity
        }
        let (child, size) = (self.address_cells(), self.size_cells());
        if child > 2 || parent_cells > 2 || size > 2 || child + parent_cells + size == 0 {
            return None;
        }
        let mut cells = self.cells("ranges")?;
        let mut take = |n: usize| (0..n).try_fold(0u64, |a, _| Some(a << 32 | cells.next()? as u64));
        while let (Some(c), Some(p), Some(len)) = (take(child), take(parent_cells), take(size)) {
            if addr >= c && addr - c < len {
                return p.checked_add(addr - c);
            }
        }
        None
    }
}
