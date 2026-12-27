fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let target = std::env::var("TARGET").unwrap_or_default();
    // Only apply the linker script for the bare-metal target.
    match target.as_str() {
        "aarch64-unknown-none" => println!("cargo:rustc-link-arg-bins=-T{dir}/linker.ld"),
        "x86_64-unknown-none" => println!("cargo:rustc-link-arg-bins=-T{dir}/linker-x86_64.ld"),
        _ => {}
    }
    // Which build runs (`/api/status` `build`, the boot banner): commit,
    // `-dirty` for uncommitted changes. Re-run on any source change, so a
    // rebuild never keeps a stale id.
    let id = std::process::Command::new("git")
        .args(["describe", "--always", "--dirty", "--abbrev=10"])
        .current_dir(&dir)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into());
    println!("cargo:rustc-env=LEATOS_BUILD={id}");
    // When the built commit was made (Unix seconds): DNS over TLS refuses
    // certificates that expired before it, even before SNTP has set the
    // clock (`net::dot`). `SOURCE_DATE_EPOCH` wins (reproducible builds).
    let time = std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .or_else(|| {
            std::process::Command::new("git")
                .args(["log", "-1", "--format=%ct"])
                .current_dir(&dir)
                .output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| String::from_utf8(o.stdout).ok())
        })
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .unwrap_or_else(|| "0".into());
    println!("cargo:rustc-env=LEATOS_BUILD_TIME={time}");
    gzip(&dir, "mgmt.html");
    gzip(&dir, "makers.txt");
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    println!("cargo:rerun-if-changed=src");
    println!("cargo:rerun-if-changed=../crates");
    println!("cargo:rerun-if-changed=../.git/HEAD");
    println!("cargo:rerun-if-changed=../.git/index");
    println!("cargo:rerun-if-changed=linker.ld");
    println!("cargo:rerun-if-changed=linker-x86_64.ld");
    println!("cargo:rerun-if-changed=src/arch/aarch64/boot.S");
    println!("cargo:rerun-if-changed=src/arch/x86_64/boot.S");
    println!("cargo:rerun-if-changed=src/arch/x86_64/isr.S");
    println!("cargo:rerun-if-changed=src/arch/x86_64/kexec.S");
    println!("cargo:rerun-if-changed=src/arch/aarch64/kexec.S");
}

/// The web page and the table of makers gzipped (`net::mgmt` serves them,
/// docs/web-ui.md §6 step 5): `OUT_DIR/mgmt.html.gz`. Deterministic: no name,
/// time 0, OS "unknown", the deflate of the pinned `miniz_oxide` at level 9.
fn gzip(dir: &str, name: &str) {
    let page = std::fs::read(format!("{dir}/src/net/{name}")).expect(name);
    let mut gz = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 2, 0xff];
    gz.extend(miniz_oxide::deflate::compress_to_vec(&page, 9));
    gz.extend(crc32(&page).to_le_bytes());
    gz.extend((page.len() as u32).to_le_bytes());
    let out = std::env::var("OUT_DIR").unwrap();
    std::fs::write(format!("{out}/{name}.gz"), gz).unwrap();
}

/// CRC-32 (IEEE, reflected), as gzip's trailer wants it.
fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xedb8_8320 } else { c >> 1 };
        }
    }
    !c
}
