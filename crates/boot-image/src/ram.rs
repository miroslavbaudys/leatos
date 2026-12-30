//! What the kernel does with its RAM (`kernel/src/mm/heap.rs`): the free
//! gaps between the kernel, a boot module and firmware data, the staging
//! area of the in-RAM upgrade and the persistent log's place in them. All
//! ranges are `(start, end)`.

pub type Span = (usize, usize);

const PAGE: usize = 4096;
/// Gaps smaller than this are left out (not worth a heap span).
pub const MIN_GAP: usize = 64 << 10;

/// `bank` minus `holes` (any order, they may overlap; at most 8), whole
/// pages, ascending, into `out`: how many. Gaps under [`MIN_GAP`] and those
/// that do not fit are left out.
pub fn gaps(bank: Span, holes: &[Option<Span>], out: &mut [Span]) -> usize {
    let down = |x: usize| x & !(PAGE - 1);
    let up = |x: usize| down(x + PAGE - 1);
    let (start, end) = (up(bank.0), down(bank.1));
    if start >= end {
        return 0; // not one whole page
    }
    let mut sorted = [None; 8];
    let m = holes.len();
    for (s, h) in sorted[..m].iter_mut().zip(holes) {
        *s = h.map(|(lo, hi)| (down(lo), up(hi)));
    }
    sorted.sort_unstable_by_key(|h| h.map_or(usize::MAX, |(lo, _)| lo));
    let mut n = 0;
    let mut push = |lo: usize, hi: usize| {
        if hi > lo && hi - lo >= MIN_GAP && n < out.len() {
            out[n] = (lo, hi);
            n += 1;
        }
    };
    let mut from = start;
    for (lo, hi) in sorted.into_iter().flatten() {
        let (lo, hi) = (lo.clamp(start, end), hi.clamp(start, end));
        push(from, lo.max(from));
        from = from.max(hi);
    }
    push(from, end);
    n
}

/// `gaps` without `hole`, into `out`: how many.
pub fn carve(gaps: &[Span], hole: Span, out: &mut [Span]) -> usize {
    let mut m = 0;
    for &(lo, hi) in gaps {
        let parts = if lo <= hole.0 && hole.1 <= hi { [(lo, hole.0), (hole.1, hi)] } else { [(lo, hi), (0, 0)] };
        for (lo, hi) in parts {
            if hi > lo && hi - lo >= MIN_GAP && m < out.len() {
                out[m] = (lo, hi);
                m += 1;
            }
        }
    }
    m
}

/// The gap whose top becomes the staging area: the highest one in the
/// kernel's `bank` (a kexec hands that on), above the kernel (the next one is
/// copied downwards from it) and at least `need` long.
pub fn staging_gap(gaps: &[Span], bank: Span, kernel_end: usize, need: usize) -> Option<usize> {
    gaps.iter().rposition(|g| g.0 >= kernel_end && g.1 <= bank.1 && g.1 - g.0 >= need)
}

/// May the persistent log take `log`? It must lie in one gap, in a `bank`
/// that is not too small for both, and not cost the staging area.
pub fn log_fits(gaps: &[Span], log: Span, bank: Span, kernel_end: usize, need: usize) -> bool {
    let staging = |g: &[Span]| staging_gap(g, bank, kernel_end, need).is_some();
    let mut rest = [(0, 0); 16];
    let n = carve(gaps, log, &mut rest);
    gaps.iter().any(|&(lo, hi)| lo <= log.0 && log.1 <= hi)
        && log.1 + need <= bank.1
        && (staging(&rest[..n]) || !staging(gaps))
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::vec::Vec;

    const M: usize = 1 << 20;
    const NEED: usize = 128 * M;

    fn free(bank: Span, holes: &[Span]) -> Vec<Span> {
        let holes: Vec<_> = holes.iter().copied().map(Some).collect();
        let mut out = [(0, 0); 12];
        let n = gaps(bank, &holes, &mut out);
        out[..n].to_vec()
    }

    #[test]
    fn a_bank_without_a_whole_page_has_no_gaps() {
        // A device tree may list one; the kernel is always a hole.
        let kernel = (0x4020_0000, 0x4100_0000);
        assert_eq!(free((0x1001, 0x1fff), &[kernel]), []);
        assert_eq!(free((0x1800, 0x1801), &[kernel]), []);
        assert_eq!(free((0x1000, 0x1000), &[kernel]), []);
    }

    #[test]
    fn gaps_around_holes() {
        // The kernel, a module inside it (overlap), a sliver, one at the end.
        let g = free((0, 256 * M), &[(200 * M, 256 * M), (2 * M, 20 * M), (3 * M, 21 * M + 5), (21 * M + 0x9000, 30 * M)]);
        assert_eq!(g, [(0, 2 * M), (30 * M, 200 * M)]);
        assert_eq!(free((0x1001, 0x40000), &[]), [(0x2000, 0x40000)]);
        let mut out = [(0, 0); 12];
        let n = carve(&g, (64 * M, 65 * M), &mut out);
        assert_eq!(out[..n], [(0, 2 * M), (30 * M, 64 * M), (65 * M, 200 * M)]);
    }

    #[test]
    fn staging_is_in_the_highest_gap_that_can_hold_it() {
        let (bank, kernel) = ((0, 1024 * M), (2 * M, 20 * M));
        let at = |bank: Span, g: &[Span]| staging_gap(g, bank, kernel.1, NEED).map(|i| g[i]);
        // One big gap above the kernel.
        assert_eq!(at(bank, &free(bank, &[kernel])), Some((20 * M, 1024 * M)));
        // Firmware keeps 64 KiB a little below the top: a sliver above it.
        let g = free(bank, &[kernel, (1000 * M, 1000 * M + 65536)]);
        assert_eq!(at(bank, &g), Some((20 * M, 1000 * M)));
        // Another RAM bank below the kernel's, listed after it.
        let bank = (4096 * M, 5120 * M);
        let g = [(4120 * M, 5120 * M), (0, 1000 * M)];
        assert_eq!(staging_gap(&g, bank, 4120 * M, NEED), Some(0));
        // Never below the kernel, in another bank, or in too small a gap.
        assert_eq!(staging_gap(&[(0, 900 * M)], (0, 1000 * M), 950 * M, NEED), None);
        assert_eq!(staging_gap(&[(6000 * M, 9000 * M)], bank, 4120 * M, NEED), None);
        assert_eq!(staging_gap(&[(4120 * M, 4247 * M)], bank, 4120 * M, NEED), None);
    }

    #[test]
    fn the_log_does_not_cost_the_staging_area() {
        let kernel = (2 * M, 20 * M);
        let log = (64 * M, 64 * M + 131072);
        let fits = |mib: usize, holes: &[Span]| {
            let bank = (0, mib * M);
            log_fits(&free(bank, holes), log, bank, kernel.1, NEED)
        };
        assert!(fits(256, &[kernel]));
        // 64 MiB kept at the top: with the log no gap of 128 MiB is left.
        assert!(!fits(256, &[kernel, (192 * M, 256 * M)]));
        assert!(fits(512, &[kernel, (448 * M, 512 * M)]));
        // Inside something else, or too small a machine.
        assert!(!fits(512, &[(2 * M, 70 * M)]));
        assert!(!fits(128, &[kernel]));
        // No staging area with or without it (a kernel high in RAM): kept.
        let bank = (0, 256 * M);
        let high = (180 * M, 200 * M);
        assert!(log_fits(&free(bank, &[high]), log, bank, high.1, NEED));
    }
}
