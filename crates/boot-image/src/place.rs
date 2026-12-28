//! Where a kexec puts the next kernel ([`place`]).

use crate::LoadPlan;
use alloc::{format, string::String};

/// Kernels move in steps of this (keeps any alignment up to a 2 MiB page).
pub const STEP: u64 = 2 << 20;

/// `kexec_base=`: where the next kernel should go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Want {
    /// This physical address.
    At(u64),
    /// A random free place, from this random number; neither the link address
    /// nor where the running kernel is.
    Random(u64),
}

/// The addresses a kernel may take: `min..max`, and `here`, where the
/// running one is.
#[derive(Clone, Copy, Debug)]
pub struct Room {
    pub min: u64,
    pub max: u64,
    pub here: u64,
}

/// Where `plan` goes: always inside `room` and where `free(start, length)`
/// says the RAM is available. By default a position-independent kernel goes
/// where the running one is (the loader chose that place, with room for the
/// heap after it: under UEFI the free RAM at the link address can be a few
/// MiB), else to its link address, else to the lowest free [`STEP`] of all
/// RAM (the Raspberry Pi's lies below the link address). One that is not
/// position independent only goes to its link address, whatever `want` says.
/// `Err`: why there is no place.
pub fn place(plan: LoadPlan, room: Room, want: Option<Want>, free: impl Fn(u64, u64) -> bool) -> Result<LoadPlan, String> {
    let Room { min, max, here } = room;
    let free = |p: &LoadPlan| free(p.lo, p.hi - p.lo);
    if !plan.relocatable {
        return if free(&plan) {
            Ok(plan)
        } else {
            Err(format!("load address {:#x} is not free RAM (kernel not position independent)", plan.lo))
        };
    }
    // Every free step of `min..max`, lowest first, as far off a step as the link address.
    let steps = || {
        (0..=max / STEP)
            .map(|i| i * STEP + plan.lo % STEP)
            .filter_map(|lo| plan.rebase(lo, min, max).ok())
            .filter(free)
    };
    match want {
        None => [here, plan.lo]
            .into_iter()
            .filter_map(|lo| plan.rebase(lo, min, max).ok())
            .find(free)
            .or_else(|| steps().next())
            .ok_or_else(|| "no free RAM for the next kernel".into()),
        Some(Want::At(lo)) => {
            let moved = plan.rebase(lo, min, max).map_err(|e| format!("kexec_base: {e:?}"))?;
            if !free(&moved) {
                return Err(format!("kexec_base={lo:#x}: not available RAM"));
            }
            Ok(moved)
        }
        Some(Want::Random(r)) => {
            let elsewhere = || steps().filter(|p| p.lo != plan.lo && p.lo != here);
            match elsewhere().count() as u64 {
                0 => None,
                n => elsewhere().nth((r % n) as usize),
            }
            .ok_or_else(|| "kexec_base=random: no free place".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{collections::BTreeSet, vec::Vec};

    const MIB: u64 = 1 << 20;

    fn kernel(lo: u64, len: u64, relocatable: bool) -> LoadPlan {
        LoadPlan { lo, hi: lo + len, entry: lo, segments: Vec::new(), relocatable, align: 4096 }
    }

    /// Free RAM: inside `ram`, clear of `holes`.
    fn ram(ram: (u64, u64), holes: &[(u64, u64)]) -> impl Fn(u64, u64) -> bool {
        move |at, len| ram.0 <= at && at + len <= ram.1 && holes.iter().all(|h| at + len <= h.0 || h.1 <= at)
    }

    /// The Pi: linked at 1 GiB + 2 MiB, its RAM bank ends below that.
    const PI: Room = Room { min: MIB, max: 916 * MIB, here: 2 * MIB };
    const LINK: u64 = 1026 * MIB;

    #[test]
    fn ram_below_the_link_address() {
        let k = kernel(LINK, 10 * MIB, true);
        assert_eq!(place(k.clone(), PI, None, ram((0, 948 * MIB), &[])).unwrap().lo, 2 * MIB, "where this one runs");
        // Something right after the running kernel: the lowest free step.
        let p = place(k.clone(), PI, None, ram((0, 948 * MIB), &[(9 * MIB, 11 * MIB)])).unwrap();
        assert_eq!(p.lo, 12 * MIB);
        let seen: BTreeSet<u64> = (0..2000)
            .map(|r| place(k.clone(), PI, Some(Want::Random(r)), ram((0, 948 * MIB), &[(64 * MIB, 66 * MIB)])).unwrap())
            .map(|p| {
                assert!(p.hi <= PI.max && p.lo % STEP == 0 && p.lo != PI.here && (p.hi <= 64 * MIB || p.lo >= 66 * MIB));
                p.lo
            })
            .collect();
        assert!(seen.len() > 400, "{}", seen.len());
        assert!(place(k, PI, None, |_, _| false).is_err());
    }

    #[test]
    fn a_fixed_kernel_only_into_free_ram() {
        let room = Room { min: MIB, max: 200 * MIB, here: 2 * MIB };
        let k = kernel(2 * MIB, 10 * MIB, false);
        for want in [None, Some(Want::At(16 * MIB)), Some(Want::Random(7))] {
            assert_eq!(place(k.clone(), room, want, ram((MIB, 256 * MIB), &[])).unwrap().lo, 2 * MIB, "{want:?}");
            assert!(place(k.clone(), room, want, ram((MIB, 256 * MIB), &[(8 * MIB, 9 * MIB)])).is_err(), "{want:?}");
        }
    }

    #[test]
    fn a_wanted_place() {
        let room = Room { min: MIB, max: 200 * MIB, here: 2 * MIB };
        let k = kernel(2 * MIB, 10 * MIB, true);
        let free = || ram((MIB, 256 * MIB), &[(64 * MIB, 66 * MIB)]);
        assert_eq!(place(k.clone(), room, Some(Want::At(16 * MIB)), free()).unwrap().lo, 16 * MIB);
        for bad in [0, 16 * MIB + 1, 60 * MIB, 195 * MIB] {
            assert!(place(k.clone(), room, Some(Want::At(bad)), free()).is_err(), "{bad:#x}");
        }
        for r in 0..200 {
            assert_ne!(place(k.clone(), room, Some(Want::Random(r)), free()).unwrap().lo, 2 * MIB, "elsewhere");
        }
    }
}
