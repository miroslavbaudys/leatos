//! The installer (docs/install.md): leatos booted from a USB stick or an
//! ISO writes the install image Limine, the UEFI loader (`\boot\module`)
//! or QEMU `-initrd` loaded as a boot module to a disk it has a driver for.
//!
//! - The module is kept out of the heap (`mm::heap::regions`) and checked as
//!   an install image (`crates/install-image`: header, extents, SHA-256).
//! - `install=1` runs [`run`] instead of the router: no datapath, no
//!   services, no store of its own. It lists the disks, the user types the
//!   target's PCI address (or `install_target=` names it), the target's
//!   config is read (`install_keep=0`: not), the image is written with
//!   every sector it covers (the gaps as zeros) and read back, the config
//!   is stored in the new store, and the machine reboots.
//! - **The one place the kernel formats a disk** (docs/config-and-storage.md,
//!   Safety): only with `install=1`, a module whose hash checks, and the
//!   confirmation. The install medium itself is never seen: the firmware
//!   (SeaBIOS, UEFI) read it, leatos has no USB, CD or ISO driver.

use crate::drivers::{DISK_MAX_SECTORS, Disk};
use crate::executor::block_on;
use crate::pci::Pci;
use crate::{config, console, print, println, store, timer};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::time::Duration;
use install_image::{Image, Piece, SECTOR};

/// Check the boot module, if there is one, and log the result. Runs after
/// the heap and the packet pool are in use: a module the heap overlapped
/// fails its hash here.
pub fn check_module() {
    let Some(bytes) = crate::mm::heap::module() else {
        return;
    };
    match install_image::parse(bytes) {
        Ok(img) => println!("  install image   : ok, {}", summary(&img)),
        Err(e) => println!("  install image   : invalid ({e})"),
    }
}

fn summary(img: &Image) -> String {
    let h = img.sha256();
    format!(
        "{} MiB disk image, {} extents, {} KiB of data, sha256 {:02x}{:02x}{:02x}{:02x}…",
        img.sectors() >> 11,
        img.extents().count(),
        img.data_len() >> 10,
        h[0],
        h[1],
        h[2],
        h[3]
    )
}

/// Why the installer stopped.
enum Stop {
    /// Before the first write: the disks are as they were.
    Abort(String),
    /// While or after writing: the target is not a working install.
    Failed(String),
}

/// The installer (`install=1`); never returns: reboots once installed,
/// else waits for the user to power off.
pub fn run(pci: Option<&mut Pci>) -> ! {
    println!();
    println!("install: LeatOS installer (docs/install.md)");
    match install(pci) {
        Ok(()) => {
            println!("install: done. Remove the install medium (USB stick / ISO); rebooting in 5 s");
            block_on(timer::sleep(Duration::from_secs(5)));
            crate::arch::power::reset()
        }
        Err(Stop::Abort(why)) => println!("install: {why}: nothing written"),
        Err(Stop::Failed(why)) => println!(
            "install: FAILED: {why}. The target does not hold a working install: run the \
             installer again"
        ),
    }
    println!("install: stopped; power off or reset the machine");
    loop {
        block_on(timer::sleep(Duration::from_secs(1)));
    }
}

fn install(pci: Option<&mut Pci>) -> Result<(), Stop> {
    let abort = |s: String| Stop::Abort(s);
    let bytes = crate::mm::heap::module()
        .ok_or_else(|| abort("no install image (the boot loader loaded no module)".into()))?;
    let img = install_image::parse(bytes)
        .map_err(|e| abort(format!("install image invalid ({e})")))?;
    println!("install: image {}", summary(&img));
    let pci = pci.ok_or_else(|| abort("no PCI bus, so no disks".into()))?;

    // Every disk leatos drives, with what is on it.
    let mut disks: Vec<(String, Disk)> = Vec::new();
    println!("install: disks:");
    for dev in pci.devices.clone() {
        for (name, opened) in block_on(Disk::open(pci, &dev)) {
            match opened {
                Err(e) => println!("  {name}  {e}"),
                Ok(mut disk) => {
                    let parts = match block_on(disk.read(0, 1)) {
                        Ok(mbr) => store::partitions(&mbr),
                        Err(e) => format!("unreadable ({e})"),
                    };
                    let ro = if disk.readonly() { ", read-only" } else { "" };
                    if is_install_medium(&mut disk) {
                        println!("  {name}  {}, {parts}: the install medium, not offered", disk.describe());
                        continue;
                    }
                    println!("  {name}  {}, {parts}{ro}", disk.describe());
                    disks.push((name, disk));
                }
            }
        }
    }
    if disks.is_empty() {
        return Err(abort("no disk to install to".into()));
    }

    let choice = match config::install_target() {
        Some(t) => {
            println!("install: target {t} (install_target=)");
            String::from(t)
        }
        None => {
            println!("install: everything on the target disk is replaced.");
            read_line("install: type the PCI address of the target disk (anything else cancels): ")
        }
    };
    let Some(i) = disks.iter().position(|(df, _)| *df == choice.trim()) else {
        return Err(abort(format!("'{}' is not one of the disks listed", choice.trim())));
    };
    let (df, mut disk) = disks.swap_remove(i);
    // The image's store ID must not be on another disk here already: two
    // disks with the same ID in one machine cannot be told apart
    // (docs/install.md §3.5). Installing the same ISO twice does that.
    if let Some(id) = image_store_id(&img) {
        for (name, other) in disks.drain(..) {
            if let Ok((st, _)) = store::probe(other)
                && st.id() == id
            {
                return Err(abort(format!(
                    "{name} already holds a store with this image's ID {}: a machine with two \
                     such disks cannot tell them apart; build a new ISO \
                     (scripts/build-image.sh --iso) for {df}",
                    store::id_text(id)
                )));
            }
        }
    }
    drop(disks);
    if disk.readonly() {
        return Err(abort(format!("{df} is read-only")));
    }
    let target = disk.capacity();
    let plan_of = |img: &Image<'static>| img.plan(target, DISK_MAX_SECTORS as u64);
    if plan_of(&img).is_none() {
        return Err(abort(format!(
            "{df} has {} MiB, the image needs {} MiB",
            target >> 11,
            img.sectors() >> 11
        )));
    }

    // The target's settings, carried over to the new store.
    let mut kept = Kept::default();
    if config::install_keep() {
        disk = match store::probe(disk) {
            Ok((mut st, _)) => {
                kept.config = keep_config(&mut st)?;
                kept.unifi = keep_unifi(&mut st)?;
                kept.blocked = block_on(crate::net::unifi::load_blocked(&mut st));
                st.into_disk()
            }
            Err((why @ store::NoStore::Unread(_), _)) => return Err(not_kept(&format!("cannot be read ({why})"))),
            Err((why, d)) => {
                println!("install: config: none to keep ({why})");
                d
            }
        };
    } else {
        println!("install: config: not kept (install_keep=0)");
    }

    // From the first write on they are only in memory: a failure starts over
    // while they still are.
    let mut n = 1;
    loop {
        let why = match write_all(disk, &img, target, &df, &kept) {
            Ok(()) => return Ok(()),
            Err((why, _)) if n == TRIES => why,
            Err((why, d)) => {
                n += 1;
                println!("install: {why}: starting over ({n} of {TRIES})");
                disk = d;
                continue;
            }
        };
        let lost = if kept.config.is_some() || kept.unifi.is_some() {
            ". The target's old config is lost: it was in memory only"
        } else {
            ""
        };
        return Err(Stop::Failed(format!("{why}{lost}")));
    }
}

/// How often [`write_all`] runs before the installer gives up.
const TRIES: u32 = 3;

/// What the target's old store had that the new one gets.
#[derive(Default)]
struct Kept {
    /// The config record's version and payload.
    config: Option<(u32, Vec<u8>)>,
    unifi: Option<Vec<unifi_control::Saved>>,
    /// Clients kept away from an access point: it does not forget them
    /// by itself (`unifi_control::away`).
    blocked: Vec<(unifi_proto::Mac, unifi_proto::Mac)>,
}

/// Everything the installer writes: the image, verified, then what was kept,
/// then the data partition. An error gives the disk back.
fn write_all(mut disk: Disk, img: &Image<'static>, target: u64, df: &str, kept: &Kept) -> Result<(), (String, Disk)> {
    if let Err(why) = write_image(&mut disk, img, target, df) {
        return Err((why, disk));
    }
    let mut st = match store::probe(disk) {
        Ok((st, _)) => st,
        Err((why, d)) if kept.config.is_some() || kept.unifi.is_some() => {
            return Err((format!("the installed image has no store ({why})"), d));
        }
        Err((why, _)) => {
            println!("install: data partition: not made, the image has no store ({why})");
            return Ok(());
        }
    };
    match store_kept(&mut st, kept).and_then(|()| data_partition(&mut st, img)) {
        Ok(()) => Ok(()),
        Err(why) => Err((why, st.into_disk())),
    }
}

/// Write every sector the image covers, then read it all back.
fn write_image(disk: &mut Disk, img: &Image<'static>, target: u64, df: &str) -> Result<(), String> {
    let plan = || img.plan(target, DISK_MAX_SECTORS as u64).into_iter().flatten();
    let mib = |sectors: u64| sectors >> 11;
    let total: u64 = plan().map(|p| p.sectors()).sum();
    println!("install: writing {} MiB to {df}", mib(total));
    let zeros = vec![0u8; DISK_MAX_SECTORS * SECTOR];
    let mut done = 0u64;
    for p in plan() {
        let data = match p {
            Piece::Data { data, .. } => data.to_vec(),
            Piece::Zero { sectors, .. } => zeros[..sectors as usize * SECTOR].to_vec(),
        };
        block_on(disk.write(p.lba(), data)).map_err(|e| format!("writing sector {}: {e}", p.lba()))?;
        let before = done;
        done += p.sectors();
        if mib(done) / 16 != mib(before) / 16 {
            println!("install: written {} / {} MiB", mib(done), mib(total));
        }
    }
    block_on(disk.flush()).map_err(|e| format!("flush: {e}"))?;
    println!("install: reading back");
    for p in plan() {
        let back = block_on(disk.read(p.lba(), p.sectors() as usize))
            .map_err(|e| format!("reading sector {} back: {e}", p.lba()))?;
        let same = match p {
            Piece::Data { data, .. } => back == data,
            Piece::Zero { .. } => back.iter().all(|&b| b == 0),
        };
        if !same {
            return Err(format!("sector {} reads back different", p.lba()));
        }
    }
    println!("install: {} MiB written and verified", mib(total));
    Ok(())
}

/// The old store's records into the new one.
fn store_kept(st: &mut store::Store, kept: &Kept) -> Result<(), String> {
    if let Some((version, payload)) = &kept.config {
        let (version, payload) = with_password(st, *version, payload.clone());
        let r = block_on(st.write_record("config", version, config::schema::VERSION, &payload, 0));
        let (slot, h) = r.map_err(|e| format!("storing the kept config: {e}"))?;
        println!(
            "install: config carried over (slot {}, seq {}, {} bytes)",
            store::slot_name(slot),
            h.seq,
            payload.len()
        );
    }
    if let Some(devices) = &kept.unifi {
        block_on(crate::net::unifi::store_keys(st, devices))
            .map_err(|e| format!("storing the UniFi devices' keys: {e}"))?;
        println!("install: UniFi: the keys of {} devices carried over", devices.len());
    }
    if !kept.blocked.is_empty() {
        match block_on(crate::net::unifi::store_blocked(st, &kept.blocked)) {
            Ok(()) => println!("install: UniFi: {} clients kept away from an access point carried over", kept.blocked.len()),
            // Not worth an install: the device can be let in on its page.
            Err(e) => println!("install: UniFi: the clients kept away from an access point are not carried over ({e})"),
        }
    }
    Ok(())
}

/// The data partition in the rest of the disk (docs/data-partition.md
/// §5.1): planned like `storage data create`, written after the image (its
/// format, then the MBR, read back). The user chose the whole disk, so no
/// second confirmation. Expendable: when it cannot be made the install
/// still succeeds, the router runs without it, and the CLI can make it;
/// unless that broke the first sector, which the machine boots from.
fn data_partition(st: &mut store::Store, img: &Image) -> Result<(), String> {
    if !config::install_data() {
        println!("install: data partition: not made (install_data=0)");
        return Ok(());
    }
    let plan = match block_on(st.data_plan_create()) {
        Ok(Ok(p)) => p,
        Ok(Err(why)) => {
            println!("install: data partition: not made ({why})");
            return Ok(());
        }
        Err(e) => return Err(format!("reading the MBR: {e}")),
    };
    let (n, mib, first) = (plan.index + 1, plan.sectors >> 11, plan.first_lba);
    println!("install: data partition p{n}: {mib} MiB from LBA {first}, formatting");
    let Err(e) = block_on(st.data_create(&plan)) else {
        println!("install: data partition p{n} made and verified");
        return Ok(());
    };
    let old = img.sector(0).ok_or("the image has no MBR")?;
    block_on(st.keep_mbr(&plan.mbr, old)).map_err(|e| format!("the MBR, after making the data partition failed: {e}"))?;
    println!(
        "install: data partition: FAILED ({e}); the router runs without it \
         (storage data create makes it later)"
    );
    Ok(())
}

/// The target has settings that would be lost: stop before the first write.
fn not_kept(why: &str) -> Stop {
    Stop::Abort(format!("the target's config {why}; install_keep=0 installs without it"))
}

/// The target's current config record; `None` when there is none (the
/// image's config is used then). One that does not read (the other slot may
/// be older), or that this kernel does not understand (a newer one's), stops
/// the install, and so does an unconfirmed trial: which of the two the user
/// wants is not ours to guess.
fn keep_config(st: &mut store::Store) -> Result<Option<(u32, Vec<u8>)>, Stop> {
    // Any version: a newer one must be noticed, not written over.
    let rec = match block_on(st.read_current("config", u32::MAX)) {
        Ok((_, state)) if state.unreadable() => return Err(not_kept("cannot be read (a bad spot on the disk)")),
        Ok((rec, _)) => rec,
        Err(e) => return Err(not_kept(&format!("cannot be read ({e})"))),
    };
    let Some(rec) = rec else {
        println!("install: config: the target's store holds none");
        return Ok(None);
    };
    if rec.header.is_trial() {
        return Err(Stop::Abort(
            "the target's config is an unconfirmed trial: confirm or revert it first, or boot \
             with install_keep=0"
                .into(),
        ));
    }
    if rec.header.version > config::schema::VERSION {
        return Err(not_kept(&format!("is of a newer LeatOS (version {})", rec.header.version)));
    }
    let parsed = core::str::from_utf8(&rec.payload).map(config::schema::parse);
    if !matches!(parsed, Ok(Ok(_))) {
        return Err(not_kept("is not one this LeatOS understands (a newer one's?)"));
    }
    println!(
        "install: config: keeping the target's (seq {}, {} bytes)",
        rec.header.seq,
        rec.payload.len()
    );
    Ok(Some((rec.header.version, rec.payload)))
}

/// The target's UniFi devices (docs/unifi-devices.md): without their keys each
/// would have to be reset by hand, so one that does not read stops here.
fn keep_unifi(st: &mut store::Store) -> Result<Option<Vec<unifi_control::Saved>>, Stop> {
    match block_on(crate::net::unifi::load_keys(st)) {
        Ok(d) => Ok((!d.is_empty()).then_some(d)),
        Err(e) => Err(Stop::Abort(format!(
            "the target's UniFi devices cannot be kept ({e}); install_keep=0 installs without them and the config"
        ))),
    }
}

/// A kept config without a web password (its router had `mgmt_pass=` on the
/// old boot partition's command line, which is gone now) takes the one of
/// the image's config, if that has one: the router stays manageable.
fn with_password(st: &mut store::Store, version: u32, payload: Vec<u8>) -> (u32, Vec<u8>) {
    let parse = |p: &[u8]| core::str::from_utf8(p).ok().and_then(|t| config::schema::parse(t).ok());
    let Some(mut kept) = parse(&payload) else { return (version, payload) };
    if kept.mgmt.password_hash.is_some() {
        return (version, payload);
    }
    let image = match block_on(st.read_current("config", config::schema::VERSION)) {
        Ok((Some(rec), _)) => parse(&rec.payload),
        _ => None,
    };
    let Some(hash) = image.and_then(|c| c.mgmt.password_hash) else { return (version, payload) };
    kept.mgmt.password_hash = Some(hash);
    match kept.to_stored() {
        Ok(text) => {
            println!("install: config: it has no web password: taking the image's");
            (config::schema::VERSION, text.into_bytes())
        }
        Err(e) => {
            println!("install: config: it has no web password, and the image's cannot be added ({e})");
            (version, payload)
        }
    }
}

/// The store ID the image's store header carries (`None`: no store in
/// the image, or one without an ID).
fn image_store_id(img: &Image) -> Option<u64> {
    let part = config_store::mbr::find_store(img.sector(0)?)?;
    let header = img.sector(part.first_lba as u64)?;
    let layout = config_store::Layout::parse(header, part.sectors as u64).ok()?;
    Some(layout.id()).filter(|&id| id != 0)
}

/// Does `disk` hold the installer ISO itself (`build-image.sh --iso`: an
/// ISO 9660 primary volume descriptor at byte 32768, volume ID
/// `LEATOS_INSTALL`)? An ISO on a SATA disk or SD card is visible to
/// leatos (a USB stick or a CD is not) and must never be offered. The ISO's
/// own partition begins at that descriptor's sector; a disk partitioned since
/// keeps the descriptor, in the space before its first partition.
fn is_install_medium(disk: &mut Disk) -> bool {
    const PVD: u32 = 64;
    let iso = block_on(disk.read(PVD as u64, 1))
        .is_ok_and(|d| d[0] == 1 && &d[1..6] == b"CD001" && d[40..].starts_with(b"LEATOS_INSTALL"));
    let parts = block_on(disk.read(0, 1)).ok().and_then(|m| config_store::mbr::partitions(&m));
    let mut parts = parts.into_iter().flatten().flatten().peekable();
    // 0xee: a GPT, which the ISO does not have.
    let covers = |p: config_store::mbr::Partition| p.kind != 0xee && p.first_lba <= PVD && PVD - p.first_lba < p.sectors;
    iso && (parts.peek().is_none() || parts.any(covers))
}

/// A line typed on the console (echoed; Backspace edits).
fn read_line(prompt: &str) -> String {
    print!("{prompt}");
    let mut line = String::new();
    loop {
        console::poll_rx();
        while let Some(b) = console::read_byte() {
            match b {
                b'\r' | b'\n' => {
                    println!();
                    return line;
                }
                0x08 | 0x7f => {
                    if line.pop().is_some() {
                        print!("\x08 \x08");
                    }
                }
                0x20..=0x7e if line.len() < 64 => {
                    line.push(b as char);
                    print!("{}", b as char);
                }
                _ => {}
            }
        }
        block_on(timer::sleep(Duration::from_millis(20)));
    }
}
