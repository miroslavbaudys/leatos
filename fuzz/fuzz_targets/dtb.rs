//! The device tree reader (`crates/devtree`): any blob as firmware might
//! hand it over (the kernel parses it before anything else runs). Checks:
//! no panic, and every walk ends on its own: a node takes at least 8 bytes
//! of the structure block (begin and end tokens), so no walk may yield more
//! nodes than the blob has room for; the same for properties (12 bytes).
//! Seeds: `qemu-system-aarch64 -M virt,dumpdtb=virt.dtb` (also with
//! `gic-version=2`), a Raspberry Pi firmware's DTB (fuzz/README.md).
#![no_main]

use devtree::Tree;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = devtree::total_size(data);
    let Ok(t) = Tree::parse(data) else { return };
    let max = data.len() / 8 + 1;
    let _ = t.memreserve().take(max).count();
    let mut nodes = 0;
    for n in t.nodes() {
        nodes += 1;
        assert!(nodes <= max, "nodes() does not end");
        assert!(n.props().count() <= data.len() / 12 + 1, "props() does not end");
        assert!(n.children().count() <= max, "children() does not end");
        if let Some(r) = n.reg() {
            assert!(r.count() <= data.len() / 4 + 1);
        }
        let _ = n.reg_cpu(0);
        assert!(n.regs_cpu().count() <= data.len() / 4 + 1);
        assert!(n.enabled() || !n.in_use());
        let _ = (n.enabled(), n.compatible(&["arm,pl011", "arm,gic-400"]));
        let _ = (n.address_cells(), n.size_cells(), n.prop_u32("reg"));
        if let Some(p) = n.parent() {
            assert_eq!(p.depth + 1, n.depth);
        }
        let _ = n.strings("compatible").map(|s| s.count());
    }
    let _ = (t.root(), t.stdout(), t.resolve("serial0"), t.find_path("/cpus/cpu@1"));
    let _ = t.find_compatible(&["arm,gic-v3"]);
});
