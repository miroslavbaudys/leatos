//! CPU state: interrupt flag, idle, halt, CPUID, MSRs, control registers.

use core::arch::asm;
use core::arch::x86_64::{__cpuid, __cpuid_count, CpuidResult};

/// Always ring 0 for this kernel.
pub fn privilege_level() -> u8 {
    0
}

#[inline]
pub fn irq_enable() {
    // SAFETY: only sets RFLAGS.IF. Not `nomem`: it ends a critical
    // section, so it must also be a compiler barrier (no load or store of
    // the section moves past it; Linux's "memory" clobber).
    unsafe { asm!("sti", options(nostack)) };
}

#[inline]
pub fn irq_disable() {
    // SAFETY: only clears RFLAGS.IF. Not `nomem`, as in `irq_enable`.
    unsafe { asm!("cli", options(nostack)) };
}

#[inline]
pub fn irqs_enabled() -> bool {
    let flags: u64;
    // SAFETY: reads RFLAGS via the stack; no other side effects.
    unsafe { asm!("pushfq", "pop {}", out(reg) flags, options(nomem, preserves_flags)) };
    flags & (1 << 9) != 0
}

/// This core's index (`smp`): the first word of the per-core block that
/// GS points at (`exceptions::per_core` sets it up first thing).
#[inline]
pub fn core_id() -> usize {
    let v: u64;
    // SAFETY: reads 8 bytes at GS base, the core's own `PERCPU` slot.
    unsafe { asm!("mov {}, gs:[0]", out(reg) v, options(nostack, preserves_flags, readonly)) };
    v as usize
}

/// Point GS at this core's per-core block (IA32_GS_BASE).
pub fn set_gs_base(addr: u64) {
    // SAFETY: writes IA32_GS_BASE; only GS-relative loads use it.
    unsafe {
        asm!("wrmsr", in("ecx") 0xc000_0101u32, in("eax") addr as u32, in("edx") (addr >> 32) as u32, options(nostack, preserves_flags))
    };
}

/// This core's initial local APIC ID (CPUID.1:EBX[31:24]).
pub fn apic_id() -> u64 {
    (cpuid(1).ebx >> 24) as u64
}

/// Order memory accesses against a DMA-capable device. x86 is TSO and
/// orders write-back stores before uncached MMIO stores (and loads with
/// loads), so only the compiler must not reorder.
#[inline]
pub fn dma_barrier() {
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// DMA is cache-coherent on x86: nothing to do (see aarch64's).
pub fn dma_to_device(_ptr: *const u8, _len: usize) {}

/// DMA is cache-coherent on x86: nothing to do (see aarch64's).
pub fn dma_from_device(_ptr: *const u8, _len: usize) {}

/// As [`dma_from_device`]: nothing to do.
pub fn dma_from_device_start(_ptr: *const u8, _len: usize) {}

/// The cache line every x86_64 CPU leatos runs on has (only checked
/// against the packet buffers' alignment; DMA is coherent here).
pub fn dcache_line() -> usize {
    64
}

/// Called with interrupts disabled (the executor's idle path). `sti; hlt`
/// is atomic: the interrupt shadow of `sti` covers `hlt`, so an IRQ that
/// arrives in between still wakes the CPU. Interrupts stay enabled after.
#[cfg_attr(feature = "idle-poll", allow(dead_code))]
pub fn wait_for_interrupt() {
    // SAFETY: `sti; hlt` enables interrupts and halts until one arrives.
    // Not `nomem`: interrupt handlers run in between and change memory.
    unsafe { asm!("sti", "hlt", options(nostack)) };
}

/// Stop this core forever (as [`halt`]; the aarch64 one differs).
pub fn park() -> ! {
    halt()
}

pub fn halt() -> ! {
    loop {
        // SAFETY: stops the CPU; interrupts stay masked.
        unsafe { asm!("cli", "hlt", options(nomem, nostack)) };
    }
}

pub fn cpuid(leaf: u32) -> CpuidResult {
    // `__cpuid` is safe on every x86_64 CPU (CPUID always exists in long mode).
    __cpuid(leaf)
}

/// The CPU's vendor and signature (CPUID.0 and CPUID.1:EAX), printed
/// next to the microcode revisions (`smp::start`).
#[derive(Clone, Copy)]
pub struct CpuSignature {
    vendor: Vendor,
    eax: u32,
}

#[derive(Clone, Copy, PartialEq)]
enum Vendor {
    Amd,
    Hygon,
    Intel,
    Other,
}

impl CpuSignature {
    /// Family and model with the extended fields folded in, as Linux's
    /// `x86_family` / `x86_model` (and the microcode file names) use them.
    fn family(self) -> u32 {
        let base = (self.eax >> 8) & 0xf;
        if base == 0xf { base + ((self.eax >> 20) & 0xff) } else { base }
    }

    fn model(self) -> u32 {
        let base = (self.eax >> 4) & 0xf;
        let family = (self.eax >> 8) & 0xf;
        if family == 0x6 || family == 0xf {
            base | ((self.eax >> 12) & 0xf0)
        } else {
            base
        }
    }
}

impl core::fmt::Display for CpuSignature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let vendor = match self.vendor {
            Vendor::Amd => "AMD",
            Vendor::Hygon => "Hygon",
            Vendor::Intel => "Intel",
            Vendor::Other => "x86",
        };
        write!(
            f,
            "{vendor} family {:#x} model {:#x} stepping {} (cpuid {:08x})",
            self.family(),
            self.model(),
            self.eax & 0xf,
            self.eax
        )
    }
}

pub fn cpu_signature() -> Option<CpuSignature> {
    let v = cpuid(0);
    let vendor = match (v.ebx, v.edx, v.ecx) {
        (0x6874_7541, 0x6974_6e65, 0x444d_4163) => Vendor::Amd, // AuthenticAMD
        (0x6f67_7948, 0x6e65_476e, 0x656e_6975) => Vendor::Hygon, // HygonGenuine
        (0x756e_6547, 0x4965_6e69, 0x6c65_746e) => Vendor::Intel, // GenuineIntel
        _ => Vendor::Other,
    };
    Some(CpuSignature { vendor, eax: cpuid(1).eax })
}

/// This core's microcode revision (MSR 0x8B), as Linux reads it at boot:
/// AMD family 10h and later keep the patch level there (PATCH_LEVEL);
/// Intel needs a 0 written and a CPUID before the revision appears in the
/// high half (IA32_BIOS_SIGN_ID). `None` on CPUs without the MSR. Under a
/// hypervisor this is whatever it reports, not the host CPU's level.
pub fn microcode_revision() -> Option<u32> {
    let sig = cpu_signature()?;
    match sig.vendor {
        Vendor::Amd | Vendor::Hygon if sig.family() >= 0x10 => Some(rdmsr(0x8b) as u32),
        Vendor::Intel => {
            // SAFETY: IA32_BIOS_SIGN_ID exists on every x86_64 Intel CPU;
            // writing 0 only clears the revision field CPUID then refills.
            unsafe {
                asm!("wrmsr", in("ecx") 0x8bu32, in("eax") 0u32, in("edx") 0u32, options(nostack, preserves_flags))
            };
            let _ = cpuid(1);
            Some((rdmsr(0x8b) >> 32) as u32)
        }
        _ => None,
    }
}

/// The CPU counts the time it was awake ([`awake_ticks`]).
pub const AWAKE_COUNTER: bool = true;

/// Whether the CPU has APERF / MPERF (CPUID.6:ECX[0]); they always count.
pub fn cycle_counter_init() -> bool {
    cpuid(0).eax >= 6 && cpuid(6).ecx & 1 != 0
}

/// CPU cycles so far, halted ones left out (APERF). Only where
/// [`cycle_counter_init`] returned true, as [`awake_ticks`].
pub fn cycles() -> u64 {
    rdmsr(0xe8)
}

/// TSC ticks so far, halted ones left out (MPERF).
pub fn awake_ticks() -> u64 {
    rdmsr(0xe7)
}

const APIC_BASE: u32 = 0x1b;
const APIC_ENABLE: u64 = 1 << 11;
const APIC_X2: u64 = 1 << 10;

/// Leave this core's local APIC in xAPIC mode, the one `irqchip` drives (its
/// registers in memory), if the firmware switched it to x2APIC mode, where
/// that memory is dead. By way of "off", the only way back (SDM vol. 3
/// §12.12.5). `Err`: the firmware locked the mode.
pub fn leave_x2apic() -> Result<bool, &'static str> {
    let base = rdmsr(APIC_BASE);
    if base & APIC_X2 == 0 {
        return Ok(false);
    }
    // IA32_ARCH_CAPABILITIES (CPUID.7.0:EDX[29]) bit 21: the status MSR
    // exists; its bit 0: a write that leaves x2APIC mode faults.
    let caps = cpuid(0).eax >= 7 && __cpuid_count(7, 0).edx & (1 << 29) != 0;
    if caps && rdmsr(0x10a) & (1 << 21) != 0 && rdmsr(0xbd) & 1 != 0 {
        return Err("the firmware locked the local APIC in x2APIC mode: switch x2APIC off in its setup");
    }
    let off = base & !(APIC_ENABLE | APIC_X2);
    for v in [off, off | APIC_ENABLE] {
        // SAFETY: IA32_APIC_BASE exists on every x86_64 CPU; the two writes
        // are the transitions the architecture allows (x2APIC -> off ->
        // xAPIC) and keep the address. Interrupts are masked here.
        unsafe {
            asm!("wrmsr", in("ecx") APIC_BASE, in("eax") v as u32, in("edx") (v >> 32) as u32, options(nostack, preserves_flags))
        };
    }
    Ok(true)
}

/// Read an MSR (callers check that the CPU has it).
fn rdmsr(msr: u32) -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: callers pass only an MSR this CPU implements; reading it
    // has no side effects.
    unsafe {
        asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags))
    };
    (u64::from(hi) << 32) | u64::from(lo)
}

/// The CPU's random-number instruction, if it has one we trust: RDSEED
/// (CPUID.7.0:EBX[18], conditioned entropy) or else RDRAND (CPUID.1:ECX[30]).
/// Never on AMD family 15h/16h (the apu4's Jaguar): their RNGs have
/// returned constants after suspend or with old microcode, which is why
/// Linux turns RDRAND off there. `crate::entropy` health-checks the values
/// anyway and uses them as one input among several.
pub fn hw_random_source() -> Option<&'static str> {
    let sig = cpu_signature()?;
    if matches!(sig.vendor, Vendor::Amd | Vendor::Hygon) && matches!(sig.family(), 0x15 | 0x16) {
        return None;
    }
    if cpuid(0).eax >= 7 && __cpuid_count(7, 0).ebx & (1 << 18) != 0 {
        Some("RDSEED")
    } else if cpuid(1).ecx & (1 << 30) != 0 {
        Some("RDRAND")
    } else {
        None
    }
}

/// One value from the instruction [`hw_random_source`] named, retried up
/// to 10 times (Intel's advice: a failure means it is momentarily empty);
/// `None` if it kept failing. Callers check `hw_random_source` first.
pub fn hw_random(source: &'static str) -> Option<u64> {
    for _ in 0..10 {
        let (v, ok): (u64, u8);
        if source == "RDSEED" {
            // SAFETY: only called when CPUID reports RDSEED; writes a
            // register and CF, no memory access.
            unsafe { asm!("rdseed {}", "setc {}", out(reg) v, out(reg_byte) ok, options(nomem, nostack)) };
        } else {
            // SAFETY: only called when CPUID reports RDRAND; writes a
            // register and CF, no memory access.
            unsafe { asm!("rdrand {}", "setc {}", out(reg) v, out(reg_byte) ok, options(nomem, nostack)) };
        }
        if ok != 0 {
            return Some(v);
        }
        core::hint::spin_loop();
    }
    None
}

/// CPUID.1:ECX[31]: running under a hypervisor.
pub fn hypervisor() -> bool {
    cpuid(1).ecx & (1 << 31) != 0
}

/// Running under KVM: the hypervisor leaf's signature is "KVMKVMKVM\0\0\0",
/// at 0x4000_0000 or, when KVM also presents Hyper-V (Windows guest types),
/// at 0x4000_0100. QEMU's TCG reports "TCGTCGTCGTCG", macOS's
/// Hypervisor.framework its own: not KVM.
pub fn kvm() -> bool {
    const KVM: (u32, u32, u32) = (0x4b4d_564b, 0x564b_4d56, 0x0000_004d); // "KVMK" "VMKV" "M\0\0\0"
    hypervisor()
        && [0x4000_0000, 0x4000_0100].into_iter().any(|leaf| {
            let r = cpuid(leaf);
            (r.ebx, r.ecx, r.edx) == KVM
        })
}

pub fn cr2() -> u64 {
    let v: u64;
    // SAFETY: reading CR2 (last page-fault address) has no side effects.
    unsafe { asm!("mov {}, cr2", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}
