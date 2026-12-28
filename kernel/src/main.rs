//! leatos — bare-metal unikernel for SOHO routing: aarch64 (QEMU `virt`) and
//! x86_64 (QEMU q35 / `pc`, Proxmox, the PC Engines apu4).
//!
//! Single address space; everything runs in kernel mode, on every core
//! (`smp`). Boot order is arch-neutral (this file); the arch backend supplies
//! entry, CPU, irqchip, timer and MMU hardware (`arch/`). See
//! docs/architecture.md and docs/safety-and-portability.md.
//!
//! `unsafe` is denied crate-wide. Only modules declared with
//! `#[allow(unsafe_code)]` may use it: `grep -rn "allow(unsafe_code)"`
//! lists the whole audit surface.

#![no_std]
#![no_main]
#![deny(unsafe_code)]
// Neutral code keeps a few items only the aarch64 backend uses (GICv3 and
// PSCI boot info, 64-bit MMIO accesses), unused on x86_64.
#![cfg_attr(target_arch = "x86_64", allow(dead_code))]

extern crate alloc;

mod arch;
mod cli;
mod config;
mod console;
mod cpuclock;
mod cpuload;
#[allow(unsafe_code)] // `unsafe impl` of critical-section's lock (IRQs masked + a spin lock)
mod critical;
mod datapart;
mod disk_health;
mod drivers;
mod entropy;
mod executor;
mod fan;
mod fatal;
mod i2c;
mod install;
mod irq;
mod mm;
#[allow(unsafe_code)] // the one constructor that turns an address into a device region
mod mmio;
mod net;
#[allow(unsafe_code)] // ECAM handle creation (2 operations)
mod pci;
mod platform;
mod rtc;
#[allow(unsafe_code)] // one Region over the persistent log's reserved RAM
mod pstore;
#[allow(unsafe_code)] // feature-gated deliberate faults
mod selftest;
mod smp;
mod store;
mod timer;
mod upgrade;
mod wallclock;
mod watchdog;

use executor::Priority;

/// Arch-neutral kernel main, called by the arch entry point with the MMU on
/// and a valid stack. `boot_arg` is the firmware hand-off (DTB address in x0).
pub fn kmain(boot_arg: usize) -> ! {
    timer::init_clock();
    // The console first (the device tree names it on aarch64 boards), so
    // nothing is written to a guessed address; discovery prints nothing.
    let info = arch::discover(boot_arg).unwrap_or_else(|e| {
        arch::console::init(None);
        panic!("platform discovery: {e}")
    });
    arch::console::init(info.console_base);
    println!();
    println!(
        "LeatOS {} — bare metal (build {})",
        env!("CARGO_PKG_VERSION"),
        env!("LEATOS_BUILD")
    );
    println!("  privilege level : {}", arch::cpu::privilege_level());
    drivers::screen::early(&info);
    arch::power::init(info.power, info.pm_block);
    info.print();

    config::init(info.bootargs);
    if config::bootlog_off() {
        console::boot_log_off();
    }
    mm::heap::init(&info);
    mm::mmu::init(&info);
    arch::irqchip::init(&info);
    timer::init_irq(info.timer_intid);
    timer::set_spin_window(config::idle_spin_window(
        info.virtual_machine,
        info.kvm,
        info.bootargs,
    ));
    irq::enable();
    console::init_rx(&info);
    console::init_kbd(&info);
    net::qga::prepare(&info);
    println!(
        "  timer           : {} Hz ({}), tickless, hybrid-idle spin window {} us",
        timer::frequency(),
        timer_source(),
        timer::spin_window().as_micros()
    );
    drivers::rpi_firmware::init(info.pi_firmware);
    cpuclock::init(info.virtual_machine);
    // Cores that cannot be stopped again (the Pi's spin table: no PSCI)
    // start only after `upgrade::boot`: while they still wait in the
    // firmware, this kernel can enter one stored on the disk.
    let early_smp = arch::smp::cores_stoppable();
    if early_smp {
        smp::start(&info);
    }

    net::packet::init_pool(net_pool_size());
    // After the heap and the packet pool are in use: a module the heap
    // overlapped fails its hash here (docs/install.md §3.2).
    install::check_module();
    if info.pcie.is_some_and(|p| p.ports()) && config::pci_ports_off() {
        println!("  pci             : off (no ECAM, pci_ports=0)");
    }
    let mut pci = info
        .pcie
        .filter(|p| !(p.ports() && config::pci_ports_off()))
        .and_then(|p| pci::init(&p, info.ram_end()));
    if let Some(pci) = &pci {
        pci::print(pci);
    }
    drivers::screen::init(pci.as_ref());
    if let Some(pci) = pci.as_mut() {
        drivers::cputemp::probe(pci);
    }
    if let Some(t) = info.avs_temp {
        drivers::cputemp::probe_avs(t);
    }
    // install=1 (docs/install.md): the installer runs instead of the
    // router, before any store is opened or stored kernel entered.
    if config::install() {
        install::run(pci.as_mut());
    }
    // The config may live on a disk, so it is loaded once PCI is up. Code
    // above this line reads only boot arguments, never `config::get`.
    let mut store = store::open(pci.as_mut(), info.emmc);
    // Armed early (and again by `watchdog::start`): a hang in the rest of
    // the boot, or in a kernel entered from the store, resets.
    let mut hw_watchdog = drivers::watchdog::probe(pci.as_mut());
    watchdog::arm_early(&mut hw_watchdog);
    // Persistent upgrades (docs/upgrades.md): the boot partition's kernel
    // enters the kernel stored on the disk, if there is one, and returns
    // only if it boots itself. Before `config::load`: the stored kernel
    // must be the one to mark a config trial booted.
    upgrade::boot(store.as_mut(), pci.as_mut(), &mut hw_watchdog);
    if !early_smp {
        smp::start(&info);
    }
    // This kernel boots itself: the persistent log starts (only now: the
    // boot partition's kernel, entering a stored one, leaves it alone).
    let (boot_log, mid_line) = console::boot_snapshot();
    pstore::init(&info, &boot_log, mid_line);
    drop(boot_log);
    config::load(store.as_mut(), info.virtual_machine);
    drivers::rpi_firmware::follow_config();
    entropy::mix(config::bootargs().as_bytes());
    if let Some(pci) = pci.as_mut() {
        if let Some(t) = drivers::ccp::probe(pci) {
            entropy::add_ccp(t);
        }
        if let Some(r) = drivers::virtio_rng::probe(pci) {
            entropy::add_virtio(r);
        }
    }
    if let Some(r) = info.rng200.and_then(drivers::rng200::probe) {
        entropy::add_rng200(r);
    }
    entropy::add_cpu();
    println!("  entropy         : {}", entropy::status());
    i2c::init(&info);
    rtc::init();
    fan::init();
    wallclock::init_rtc();
    let qos = config::qos();
    let net = net::stack::bring_up(pci.as_mut(), info.genet, &qos);
    let has_net = net.is_some();
    // The guest agent's virtio-serial port (docs/proxmox.md step 4), its
    // interrupt on the services core.
    if let (Some(p), Some((ports, ..))) = (pci.as_mut(), net.as_ref()) {
        net::qga::probe(p, net::stack::layout(ports.len(), smp::online()).svc);
    }

    selftest::fault_tests();
    selftest::spawn(has_net, net.as_ref().map_or(0, |n| n.0.len()));
    cpuload::spawn();
    smp::spawn_recheck();
    if let Some((ports, hosts, shared)) = net {
        // Here, where the stack is nearly empty: the services make their
        // first TLS connection deep in it.
        proto_dot::provider::precompute();
        spawn_net(ports, hosts, shared, store);
    } else {
        // No NIC, so no `svc`: the console's CLI on its own.
        executor::spawn_on(smp::online() - 1, Priority::Service, "console", cli::console_only());
        fan::spawn(smp::online() - 1);
    }
    upgrade::spawn_deadline(has_net);
    // Kept for `pci::stop_bus_masters` before an in-RAM upgrade.
    pci::keep(pci);
    watchdog::start(hw_watchdog);
    executor::run()
}

/// Place the network tasks (docs/smp.md, `net::stack::layout`): with two
/// or more ports, one datapath task per direction (download = WAN RX →
/// every LAN port's TX, upload = every LAN port's RX → WAN TX); with 3
/// cores each on its own core and the services on a third, with 2 cores
/// both directions on core 0 and the services on core 1. The control task
/// `dp_ctl` is on core 0: alone with 4+ cores (the others one core up),
/// else next to `dp_down`.
fn spawn_net(
    ports: &'static [net::stack::Port],
    hosts: alloc::vec::Vec<net::svc::HostIf>,
    shared: &'static net::shared::Shared,
    store: Option<store::Store>,
) {
    use net::stack::{Dir, PortSet, run_ctl, run_dir};
    let lay = net::stack::layout(ports.len(), smp::online());
    let dp = net::stack::new_datapath(shared);
    executor::spawn_on(lay.ctl, Priority::Datapath, "dp_ctl", run_ctl(ports, shared, dp));
    if ports.len() >= 2 {
        let lan = PortSet::range(1, ports.len());
        let down = Dir { rx: PortSet::one(0), tx: lan };
        let up = Dir { rx: lan, tx: PortSet::one(0) };
        executor::spawn_on(lay.down, Priority::Datapath, "dp_down", run_dir(down, ports, shared, dp));
        executor::spawn_on(lay.up, Priority::Datapath, "dp_up", run_dir(up, ports, shared, dp));
        println!(
            "  datapath        : control on core {}, download on core {}, upload on core {}, services on core {}",
            lay.ctl, lay.down, lay.up, lay.svc
        );
    } else {
        let one = Dir { rx: PortSet::one(0), tx: PortSet::one(0) };
        executor::spawn_on(lay.down, Priority::Datapath, "dp", run_dir(one, ports, shared, dp));
        println!(
            "  datapath        : control on core {}, forwarding on core {}, services on core {}",
            lay.ctl, lay.down, lay.svc
        );
    }
    executor::spawn_on(lay.svc, Priority::Service, "svc", net::svc::run(hosts, shared, store));
    fan::spawn(lay.svc);
}

/// Packet buffers to preallocate: the NICs' RX and TX rings plus room for
/// the queues (`config::QUEUE_PACKETS` each: wan0, the LAN ports, the WAN
/// ingress stage), so a swarm filling the download queue still leaves
/// buffers for the other direction. 8192 × 2.125 KiB ≈ 17 MiB.
/// The boot line's `(source; PIT … MHz, ±x %)`: where the counter frequency
/// came from, and the independent measurement next to it when the arch has
/// one (x86_64: the PIT), flagged beyond 2 %.
fn timer_source() -> alloc::string::String {
    let (source, check) = arch::timer::frequency_source();
    let hz = timer::frequency();
    match check {
        Some(pit) if !source.starts_with("PIT") => {
            let diff = (pit as f64 - hz as f64) * 100.0 / hz as f64;
            let flag = if diff.abs() > 2.0 { " DIFFERS" } else { "" };
            alloc::format!("{source}; PIT {:.2} MHz, {diff:+.2} %{flag}", pit as f64 / 1e6)
        }
        _ => source.into(),
    }
}

fn net_pool_size() -> usize {
    8192
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    fatal::enter();
    fatal_println!("\n!!! KERNEL PANIC (core {}): {info}", smp::current());
    fatal::die()
}
