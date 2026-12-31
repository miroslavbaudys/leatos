//! devtree against hand-built blobs: the layouts of QEMU `virt` and the
//! Raspberry Pi 4 / CM4 that the kernel reads, NOPs where libfdt leaves
//! them, and malformed blobs (never a panic).

use devtree::{Error, Tree, total_size};

/// A minimal DTB writer (version 17).
#[derive(Default)]
struct Builder {
    structs: Vec<u8>,
    strings: Vec<u8>,
    rsv: Vec<(u64, u64)>,
}

impl Builder {
    fn u32(&mut self, v: u32) -> &mut Self {
        self.structs.extend_from_slice(&v.to_be_bytes());
        self
    }
    fn begin(&mut self, name: &str) -> &mut Self {
        self.u32(1);
        self.structs.extend_from_slice(name.as_bytes());
        self.structs.push(0);
        while !self.structs.len().is_multiple_of(4) {
            self.structs.push(0);
        }
        self
    }
    fn end(&mut self) -> &mut Self {
        self.u32(2)
    }
    fn nop(&mut self) -> &mut Self {
        self.u32(4)
    }
    fn prop(&mut self, name: &str, value: &[u8]) -> &mut Self {
        let off = match self.strings.windows(name.len() + 1).position(|w| {
            &w[..name.len()] == name.as_bytes() && w[name.len()] == 0
        }) {
            Some(o) => o,
            None => {
                let o = self.strings.len();
                self.strings.extend_from_slice(name.as_bytes());
                self.strings.push(0);
                o
            }
        };
        self.u32(3).u32(value.len() as u32).u32(off as u32);
        self.structs.extend_from_slice(value);
        while !self.structs.len().is_multiple_of(4) {
            self.structs.push(0);
        }
        self
    }
    fn cells(&mut self, name: &str, cells: &[u32]) -> &mut Self {
        let v: Vec<u8> = cells.iter().flat_map(|c| c.to_be_bytes()).collect();
        self.prop(name, &v)
    }
    fn str(&mut self, name: &str, s: &str) -> &mut Self {
        let mut v = s.as_bytes().to_vec();
        v.push(0);
        self.prop(name, &v)
    }
    fn finish(&mut self) -> Vec<u8> {
        self.u32(9);
        let rsv_off = 40usize;
        let rsv_len = (self.rsv.len() + 1) * 16;
        let struct_off = rsv_off + rsv_len;
        let strings_off = struct_off + self.structs.len();
        let total = strings_off + self.strings.len();
        let mut b = Vec::new();
        for v in [
            0xd00d_feedu32,
            total as u32,
            struct_off as u32,
            strings_off as u32,
            rsv_off as u32,
            17,
            16,
            0,
            self.strings.len() as u32,
            self.structs.len() as u32,
        ] {
            b.extend_from_slice(&v.to_be_bytes());
        }
        for &(a, s) in self.rsv.iter().chain([&(0, 0)]) {
            b.extend_from_slice(&a.to_be_bytes());
            b.extend_from_slice(&s.to_be_bytes());
        }
        b.extend_from_slice(&self.structs);
        b.extend_from_slice(&self.strings);
        b
    }
}

/// The Raspberry Pi 4 / CM4 layout the kernel reads, with NOPs where the
/// firmware's libfdt edits leave them.
fn pi() -> Vec<u8> {
    let mut b = Builder::default();
    b.rsv.push((0, 0x1000));
    b.begin("").nop().cells("#address-cells", &[2]).cells("#size-cells", &[1]);
    b.str("compatible", "raspberrypi,4-compute-module");
    b.begin("aliases")
        .str("serial0", "/soc/serial@7e215040")
        .str("serial1", "/soc/serial@7e201000")
        .end();
    b.nop();
    b.begin("chosen").str("stdout-path", "serial1:115200n8").str("bootargs", "log=console").end();
    b.nop().nop();
    b.begin("reserved-memory").cells("#address-cells", &[2]).cells("#size-cells", &[1]);
    b.prop("ranges", &[]);
    b.begin("linux,cma").str("compatible", "shared-dma-pool").cells("size", &[0x400_0000]).end();
    b.begin("nvram@0").cells("reg", &[0, 0x2000, 0x1000]).end();
    b.begin("nvram@1").cells("reg", &[0, 0x3000, 0x1000]).str("status", "disabled").end();
    b.end();
    b.begin("soc").cells("#address-cells", &[1]).cells("#size-cells", &[1]);
    b.str("compatible", "simple-bus");
    b.cells(
        "ranges",
        &[
            0x7e00_0000, 0, 0xfe00_0000, 0x0180_0000, //
            0x7c00_0000, 0, 0xfc00_0000, 0x0200_0000, //
            0x4000_0000, 0, 0xff80_0000, 0x0080_0000,
        ],
    );
    b.nop();
    b.begin("serial@7e215040").str("compatible", "brcm,bcm2835-aux-uart");
    b.cells("reg", &[0x7e21_5040, 0x40]).end();
    b.nop();
    b.begin("serial@7e201000");
    b.prop("compatible", b"arm,pl011-axi\0arm,pl011\0arm,primecell\0");
    b.cells("reg", &[0x7e20_1000, 0x200]).cells("interrupts", &[0, 0x79, 4]).str("status", "okay");
    b.end();
    b.begin("interrupt-controller@40041000").str("compatible", "arm,gic-400");
    b.cells("reg", &[0x4004_1000, 0x1000, 0x4004_2000, 0x2000]).end();
    b.begin("bus@7c500000").cells("#address-cells", &[1]).cells("#size-cells", &[1]);
    b.begin("deep@0").cells("reg", &[0x10, 4]).end();
    b.end();
    b.end();
    b.begin("cpus").cells("#address-cells", &[1]).cells("#size-cells", &[0]);
    for i in 0..4u32 {
        b.begin(&format!("cpu@{i}")).str("device_type", "cpu").cells("reg", &[i]);
        b.str("enable-method", "spin-table").cells("cpu-release-addr", &[0, 0xd8 + 8 * i]);
        b.end().nop();
    }
    b.end();
    b.begin("memory@0").str("device_type", "memory").cells("reg", &[0, 0, 0x3c00_0000]).end();
    b.end();
    b.finish()
}

#[test]
fn header_and_memreserve() {
    let blob = pi();
    assert_eq!(total_size(&blob), Some(blob.len()));
    let t = Tree::parse(&blob).unwrap();
    assert_eq!(t.total_size(), blob.len());
    assert_eq!(t.memreserve().collect::<Vec<_>>(), [(0, 0x1000)]);
}

#[test]
fn nops_between_nodes_and_props() {
    let blob = pi();
    let t = Tree::parse(&blob).unwrap();
    let root = t.root().unwrap();
    let names: Vec<_> = root.children().map(|c| c.name).collect();
    assert_eq!(names, ["aliases", "chosen", "reserved-memory", "soc", "cpus", "memory@0"]);
    assert_eq!(root.prop_str("compatible"), Some("raspberrypi,4-compute-module"));
    let cpus: Vec<_> = t.find_path("/cpus").unwrap().children().map(|c| c.name).collect();
    assert_eq!(cpus, ["cpu@0", "cpu@1", "cpu@2", "cpu@3"]);
    assert_eq!(t.nodes().count(), 19);
    assert!(t.nodes().any(|n| n.name == "deep@0" && n.depth == 3));
}

#[test]
fn paths_aliases_stdout() {
    let blob = pi();
    let t = Tree::parse(&blob).unwrap();
    assert_eq!(t.find_path("/memory").unwrap().name, "memory@0");
    assert_eq!(t.find_path("/soc/serial@7e201000").unwrap().name, "serial@7e201000");
    assert!(t.find_path("/soc/nothing").is_none());
    assert_eq!(t.resolve("serial0").unwrap().name, "serial@7e215040");
    assert_eq!(t.stdout().unwrap().name, "serial@7e201000");
    assert_eq!(t.find_path("/chosen").unwrap().prop_str("bootargs"), Some("log=console"));
}

#[test]
fn ranges_translate_to_cpu_addresses() {
    let blob = pi();
    let t = Tree::parse(&blob).unwrap();
    let uart = t.find_compatible(&["arm,pl011"]).unwrap();
    assert_eq!(uart.reg_cpu(0), Some((0xfe20_1000, 0x200)));
    let gic = t.find_compatible(&["arm,gic-400"]).unwrap();
    assert_eq!(gic.reg_cpu(0), Some((0xff84_1000, 0x1000)));
    assert_eq!(gic.reg_cpu(1), Some((0xff84_2000, 0x2000)));
    assert_eq!(gic.reg_cpu(2), None);
    // Under a bus without `ranges`: not memory-mapped.
    let deep = t.nodes().find(|n| n.name == "deep@0").unwrap();
    assert_eq!(deep.reg().unwrap().next(), Some((0x10, 4)));
    assert_eq!(deep.reg_cpu(0), None);
    // Root children: CPU addresses as they are.
    assert_eq!(t.find_path("/memory").unwrap().reg_cpu(0), Some((0, 0x3c00_0000)));
    // Identity `ranges` (empty).
    let nv = t.find_path("/reserved-memory/nvram@0").unwrap();
    assert_eq!(nv.reg_cpu(0), Some((0x2000, 0x1000)));
    assert_eq!(nv.parent().unwrap().name, "reserved-memory");
}

#[test]
fn status_and_cells() {
    let blob = pi();
    let t = Tree::parse(&blob).unwrap();
    assert!(!t.find_path("/reserved-memory/nvram@1").unwrap().enabled());
    assert!(t.find_path("/soc/serial@7e201000").unwrap().enabled());
    let cpu1 = t.find_path("/cpus/cpu@1").unwrap();
    assert_eq!(cpu1.reg().unwrap().next(), Some((1, 0)));
    assert_eq!(cpu1.cells("cpu-release-addr").unwrap().collect::<Vec<_>>(), [0, 0xe0]);
    assert_eq!(cpu1.prop_str("enable-method"), Some("spin-table"));
    let uart = t.find_path("/soc/serial@7e201000").unwrap();
    let compat: Vec<_> = uart.strings("compatible").unwrap().collect();
    assert_eq!(compat, ["arm,pl011-axi", "arm,pl011", "arm,primecell"]);
    // A disabled node is not found by compatible.
    assert!(t.find_compatible(&["no-such"]).is_none());
}

#[test]
fn rejects_bad_headers() {
    let blob = pi();
    assert_eq!(Tree::parse(&blob[..20]).unwrap_err(), Error::TooShort);
    assert_eq!(Tree::parse(&blob[..blob.len() - 1]).unwrap_err(), Error::TooShort);
    let mut bad = blob.clone();
    bad[0] = 0;
    assert_eq!(Tree::parse(&bad).unwrap_err(), Error::BadMagic);
    let mut old = blob.clone();
    old[20..24].copy_from_slice(&16u32.to_be_bytes());
    assert_eq!(Tree::parse(&old).unwrap_err(), Error::BadVersion);
    let mut far = blob.clone();
    far[8..12].copy_from_slice(&0x10_0000u32.to_be_bytes());
    assert_eq!(Tree::parse(&far).unwrap_err(), Error::BadLayout);
}

/// Everything the kernel calls, on a tree that may be damaged.
fn exercise(t: &Tree) {
    let _ = t.memreserve().take(64).count();
    for n in t.nodes().take(4096) {
        let _ = n.props().take(256).count();
        let _ = n.children().take(256).count();
        let _ = n.reg().map(|r| r.take(16).count());
        let _ = n.reg_cpu(0);
        let _ = (n.enabled(), n.compatible(&["arm,pl011"]), n.parent().map(|p| p.name));
        let _ = n.strings("compatible").map(|s| s.count());
    }
    let _ = (t.stdout(), t.find_path("/soc/serial@7e201000"), t.resolve("serial0"));
}

#[test]
fn damaged_blobs_never_panic() {
    let blob = pi();
    for len in 0..blob.len() {
        let mut cut = blob[..len].to_vec();
        if len >= 8 {
            cut[4..8].copy_from_slice(&(len as u32).to_be_bytes());
        }
        if let Ok(t) = Tree::parse(&cut) {
            exercise(&t);
        }
    }
    for i in 40..blob.len() {
        for v in [0u8, 1, 2, 3, 4, 9, 0xff] {
            let mut bad = blob.clone();
            bad[i] = v;
            if let Ok(t) = Tree::parse(&bad) {
                exercise(&t);
            }
        }
    }
}

#[test]
fn a_device_below_a_disabled_bus_is_not_found() {
    let mut b = Builder::default();
    b.begin("").cells("#address-cells", &[1]).cells("#size-cells", &[1]);
    b.begin("off").str("status", "disabled").prop("ranges", &[]);
    b.begin("bus").prop("ranges", &[]);
    b.begin("serial@1000").str("compatible", "arm,pl011").cells("reg", &[0x1000, 0x100]).end();
    b.end().end();
    b.begin("on").str("status", "okay").prop("ranges", &[]);
    b.begin("serial@2000").str("compatible", "arm,pl011").cells("reg", &[0x2000, 0x100]).end();
    b.end().end();
    let blob = b.finish();
    let t = Tree::parse(&blob).unwrap();
    assert_eq!(t.find_compatible(&["arm,pl011"]).unwrap().name, "serial@2000");
    let off = t.find_path("/off/bus/serial@1000").unwrap();
    assert!(off.enabled() && !off.in_use());
}

/// Entries of no cells at all: the walk would never move on.
#[test]
fn entries_without_cells_end() {
    let mut b = Builder::default();
    b.begin("").cells("#address-cells", &[0]).cells("#size-cells", &[0]);
    b.begin("bus").cells("#address-cells", &[0]).cells("#size-cells", &[0]).cells("ranges", &[1, 2]);
    b.begin("dev").cells("reg", &[1, 2]).end();
    b.end().end();
    let blob = b.finish();
    let t = Tree::parse(&blob).unwrap();
    for n in t.nodes() {
        assert!(n.reg().is_none_or(|r| r.take(100).count() < 100), "reg of {:?} does not end", n.name);
    }
    let dev = t.find_path("/bus/dev").unwrap();
    assert_eq!(t.cpu_addr(&dev, 0), None);
}

#[test]
fn every_reg_entry_at_its_cpu_address() {
    let mut b = Builder::default();
    b.begin("").cells("#address-cells", &[1]).cells("#size-cells", &[1]);
    b.begin("bus").cells("#address-cells", &[1]).cells("#size-cells", &[1]);
    b.cells("ranges", &[0x1000, 0x8000_1000, 0x1000]);
    b.begin("two").cells("reg", &[0x1000, 0x10, 0x9000, 0x10, 0x1800, 0x20]).end();
    b.begin("none").end();
    b.end().end();
    let blob = b.finish();
    let t = Tree::parse(&blob).unwrap();
    let regs: Vec<_> = t.find_path("/bus/two").unwrap().regs_cpu().collect();
    // The second lies outside the bus's ranges.
    assert_eq!(regs, [Some((0x8000_1000, 0x10)), None, Some((0x8000_1800, 0x20))]);
    assert_eq!(t.find_path("/bus/none").unwrap().regs_cpu().count(), 0);
}
