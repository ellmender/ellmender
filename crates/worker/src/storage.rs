//! Storage policy: nothing the worker or its tools write may reach storage the funder can read.
//!
//! The funder owns the cloud account and can snapshot any disk of the running VM, read its
//! console output and (on AWS) its UEFI variables. Rather than trusting every tool and the agent
//! never to write a secret to disk, the worker refuses to run unless every place a write can land
//! is unreadable to the funder:
//!
//! 1. **memory**: tmpfs, ramfs and kernel pseudo file systems;
//! 2. **read-only public data**: a read-only mount of a dm-verity device (the root file system,
//!    whose root hash is in the measured kernel command line);
//! 3. **encrypted with a key generated at boot**: a plain dm-crypt device (`CRYPT-PLAIN-…`). Plain
//!    mode has no header and no key slots, so its key exists only in kernel memory; the image
//!    opens the scratch disk with `/dev/urandom` as key file (crypttab). LUKS is refused because
//!    it implies a stored, recoverable key.
//!
//! Anything else (an unencrypted disk, the EFI system partition, overlay, FUSE, network file
//! systems, automount points, writable UEFI variables) is refused, as are unencrypted swap, a
//! loaded crash kernel (kdump writes memory to disk) and a pstore backend (on AWS, efi_pstore
//! writes kernel logs into UEFI variables, which the funder can download).
//!
//! The point is that the agent and its tools may treat the work directory like any disk: secrets
//! written there are safe. This is not a defence against a malicious agent, which has network
//! access anyway and never holds the credentials (they stay outside its sandbox).
//!
//! The image is attested, so this check catches mistakes in the image. It runs once, before
//! attestation. Mounts are set up only by the image at boot: the agent runs unprivileged in its
//! sandbox, nothing in the image mounts hot-plugged disks, and automount points are refused.

use std::path::Path;

use anyhow::{bail, ensure, Context, Result};

/// File systems that keep their data in memory or are views of kernel state.
const MEMORY_FS: &[&str] = &[
    "tmpfs", "ramfs", "proc", "sysfs", "devtmpfs", "devpts", "mqueue", "cgroup", "cgroup2", "securityfs",
    "debugfs", "tracefs", "bpf", "hugetlbfs", "configfs", "fusectl", "binfmt_misc", "nsfs", "pstore",
];

/// UEFI variables persist in storage the funder can read (AWS `GetInstanceUefiData`).
const READ_ONLY_FS: &[&str] = &["efivarfs"];

#[derive(Debug, Clone, PartialEq)]
pub struct Mount {
    pub major: u32,
    pub minor: u32,
    pub mount_point: String,
    pub read_only: bool,
    pub fstype: String,
    pub source: String,
}

/// Parse `/proc/self/mountinfo` (proc(5)).
pub fn parse_mountinfo(text: &str) -> Result<Vec<Mount>> {
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|line| {
            let (left, right) = line.split_once(" - ").with_context(|| format!("bad mountinfo line: {line}"))?;
            let l: Vec<&str> = left.split(' ').collect();
            let r: Vec<&str> = right.split(' ').collect();
            ensure!(l.len() >= 6 && r.len() >= 3, "bad mountinfo line: {line}");
            let (major, minor) = l[2].split_once(':').context("bad device number")?;
            let opts = |s: &str| s.split(',').any(|o| o == "ro");
            Ok(Mount {
                major: major.parse()?,
                minor: minor.parse()?,
                mount_point: unescape(l[4]),
                read_only: opts(l[5]) || opts(r[2]),
                fstype: r[0].to_string(),
                source: unescape(r[1]),
            })
        })
        .collect()
}

fn unescape(s: &str) -> String {
    s.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\")
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Class {
    Memory,
    PublicReadOnly,
    Encrypted,
}

/// What the policy needs from the system, so that it can be tested with fakes.
pub trait System {
    /// The device-mapper UUID of block device `major:minor` (`/sys/dev/block/M:m/dm/uuid`).
    fn dm_uuid(&self, major: u32, minor: u32) -> Option<String>;
    /// The block device a swap entry lives on: the device itself, or the file system of a file.
    fn swap_device(&self, path: &str) -> Option<(u32, u32)>;
    fn read(&self, path: &str) -> Option<String>;
}

fn classify_device(sys: &dyn System, major: u32, minor: u32) -> Option<&'static str> {
    let uuid = sys.dm_uuid(major, minor)?;
    if uuid.starts_with("CRYPT-VERITY-") {
        Some("verity")
    } else if uuid.starts_with("CRYPT-PLAIN-") {
        Some("crypt")
    } else {
        None
    }
}

pub fn classify(sys: &dyn System, m: &Mount) -> Result<Class> {
    let what = || format!("{} ({} on {})", m.mount_point, m.fstype, m.source);
    if MEMORY_FS.contains(&m.fstype.as_str()) {
        return Ok(Class::Memory);
    }
    if READ_ONLY_FS.contains(&m.fstype.as_str()) {
        ensure!(m.read_only, "{} is writable: its contents persist outside the VM", what());
        return Ok(Class::PublicReadOnly);
    }
    if m.major == 0 {
        // Anonymous devices: overlay, FUSE, NFS, 9p, virtiofs, autofs, … Their writes go somewhere
        // this check cannot follow.
        bail!("{} is not allowed: only memory, dm-verity and plain dm-crypt storage", what());
    }
    match classify_device(sys, m.major, m.minor) {
        Some("verity") => {
            ensure!(m.read_only, "{} is on dm-verity but mounted writable", what());
            Ok(Class::PublicReadOnly)
        }
        Some("crypt") => Ok(Class::Encrypted),
        _ => bail!("{} is on an unencrypted block device {}:{}: the funder can snapshot it", what(), m.major, m.minor),
    }
}

/// The whole policy. `workdir` must be writable (memory or encrypted), `/` must be dm-verity.
pub fn check(sys: &dyn System, workdir: &Path) -> Result<()> {
    let mounts = parse_mountinfo(&sys.read("/proc/self/mountinfo").context("cannot read /proc/self/mountinfo")?)?;
    let mut root = None;
    let mut work: Option<(&Mount, Class)> = None;
    for m in &mounts {
        let class = classify(sys, m)?;
        if m.mount_point == "/" {
            root = Some(class);
        }
        if workdir.starts_with(&m.mount_point) && work.is_none_or(|(w, _)| m.mount_point.len() >= w.mount_point.len()) {
            work = Some((m, class));
        }
    }
    ensure!(root == Some(Class::PublicReadOnly), "the root file system must be a read-only dm-verity device");
    let (wm, wc) = work.context("no mount contains the work directory")?;
    ensure!(
        !wm.read_only && matches!(wc, Class::Memory | Class::Encrypted),
        "the work directory must be on tmpfs or on the encrypted scratch disk, not {}",
        wm.mount_point
    );

    let swaps = sys.read("/proc/swaps").unwrap_or_default();
    for line in swaps.lines().skip(1).filter(|l| !l.trim().is_empty()) {
        let path = unescape(line.split_whitespace().next().unwrap_or_default());
        let (major, minor) = sys.swap_device(&path).with_context(|| format!("cannot resolve swap {path}"))?;
        ensure!(classify_device(sys, major, minor) == Some("crypt"), "swap {path} is not on plain dm-crypt");
    }

    if sys.read("/sys/kernel/kexec_crash_loaded").is_some_and(|s| s.trim() == "1") {
        bail!("a crash kernel is loaded: kdump would write memory to disk");
    }
    if let Some(backend) = sys.read("/sys/module/pstore/parameters/backend") {
        let b = backend.trim();
        ensure!(b.is_empty() || b == "(null)", "pstore backend {b} is active: kernel logs would persist outside the VM");
    }
    Ok(())
}

/// The running system.
pub struct Live;

impl System for Live {
    fn dm_uuid(&self, major: u32, minor: u32) -> Option<String> {
        std::fs::read_to_string(format!("/sys/dev/block/{major}:{minor}/dm/uuid")).ok().map(|s| s.trim().to_string())
    }

    fn swap_device(&self, path: &str) -> Option<(u32, u32)> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let md = std::fs::metadata(path).ok()?;
        let dev = if md.file_type().is_block_device() { md.rdev() } else { md.dev() };
        Some(split_dev(dev))
    }

    fn read(&self, path: &str) -> Option<String> {
        std::fs::read_to_string(path).ok()
    }
}

/// glibc's `major()` / `minor()`.
fn split_dev(dev: u64) -> (u32, u32) {
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
    let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
    (major as u32, minor as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct Fake {
        files: HashMap<&'static str, String>,
        dm: HashMap<(u32, u32), &'static str>,
        swap_devs: HashMap<&'static str, (u32, u32)>,
    }

    impl System for Fake {
        fn dm_uuid(&self, major: u32, minor: u32) -> Option<String> {
            self.dm.get(&(major, minor)).map(|s| s.to_string())
        }
        fn swap_device(&self, path: &str) -> Option<(u32, u32)> {
            self.swap_devs.get(path).copied()
        }
        fn read(&self, path: &str) -> Option<String> {
            self.files.get(path).cloned()
        }
    }

    const GOOD: &str = "\
22 1 253:0 / / ro,relatime shared:1 - erofs /dev/mapper/root ro
23 22 0:21 / /proc rw,nosuid,nodev,noexec shared:2 - proc proc rw
24 22 0:22 / /sys rw,nosuid shared:3 - sysfs sysfs rw
25 24 0:23 / /sys/firmware/efi/efivars ro,nosuid shared:4 - efivarfs efivarfs ro
26 22 0:5 / /dev rw,nosuid shared:5 - devtmpfs devtmpfs rw,size=4096k
27 22 0:25 / /run rw,nosuid,nodev shared:6 - tmpfs tmpfs rw,mode=755
28 22 0:26 / /tmp rw,nosuid,nodev shared:7 - tmpfs tmpfs rw
29 22 253:1 / /var/lib/ellmender rw,nosuid,nodev shared:8 - ext4 /dev/mapper/scratch rw
";

    fn fake(mountinfo: &str) -> Fake {
        Fake {
            files: HashMap::from([
                ("/proc/self/mountinfo", mountinfo.to_string()),
                ("/proc/swaps", "Filename\tType\tSize\tUsed\tPriority\n".to_string()),
                ("/sys/kernel/kexec_crash_loaded", "0\n".to_string()),
            ]),
            dm: HashMap::from([
                ((253, 0), "CRYPT-VERITY-0123abcd-root"),
                ((253, 1), "CRYPT-PLAIN-scratch"),
                ((253, 2), "CRYPT-LUKS2-0123abcd-data"),
            ]),
            swap_devs: HashMap::new(),
        }
    }

    fn err(sys: &Fake, workdir: &str) -> String {
        format!("{:#}", check(sys, Path::new(workdir)).unwrap_err())
    }

    #[test]
    fn verity_root_memory_and_plain_crypt_pass() {
        assert!(check(&fake(GOOD), Path::new("/var/lib/ellmender/work")).is_ok());
        assert!(check(&fake(GOOD), Path::new("/tmp/work")).is_ok());
    }

    #[test]
    fn unencrypted_disks_are_refused() {
        let m = GOOD.to_string() + "30 22 8:1 / /boot/efi rw - vfat /dev/sda1 rw\n";
        assert!(err(&fake(&m), "/tmp/work").contains("unencrypted block device 8:1"));
        // A LUKS volume implies a stored key.
        let m = GOOD.to_string() + "30 22 253:2 / /data rw - ext4 /dev/mapper/data rw\n";
        assert!(err(&fake(&m), "/tmp/work").contains("unencrypted block device 253:2"));
        // Unencrypted root.
        let m = GOOD.replace("253:0 / / ro,relatime shared:1 - erofs /dev/mapper/root ro", "8:1 / / ro shared:1 - ext4 /dev/sda1 ro");
        assert!(err(&fake(&m), "/tmp/work").contains("unencrypted"));
    }

    #[test]
    fn writable_verity_and_efivars_are_refused() {
        let m = GOOD.replace("253:0 / / ro,relatime shared:1 - erofs /dev/mapper/root ro", "253:0 / / rw shared:1 - ext4 /dev/mapper/root rw");
        assert!(err(&fake(&m), "/tmp/work").contains("dm-verity but mounted writable"));
        let m = GOOD.replace("/sys/firmware/efi/efivars ro,nosuid shared:4 - efivarfs efivarfs ro", "/sys/firmware/efi/efivars rw shared:4 - efivarfs efivarfs rw");
        assert!(err(&fake(&m), "/tmp/work").contains("efivars"));
    }

    #[test]
    fn anonymous_file_systems_are_refused() {
        for line in [
            "30 22 0:40 / /mnt rw - overlay overlay rw,lowerdir=/a,upperdir=/b,workdir=/c\n",
            "30 22 0:41 / /mnt rw - fuse.sshfs host:/ rw\n",
            "30 22 0:42 / /mnt rw - nfs4 host:/export rw\n",
            "30 22 0:43 / /boot autofs rw - autofs systemd-1 rw\n",
        ] {
            let m = GOOD.to_string() + line;
            assert!(err(&fake(&m), "/tmp/work").contains("is not allowed"), "{line}");
        }
    }

    #[test]
    fn work_directory_must_be_writable() {
        assert!(err(&fake(GOOD), "/srv/work").contains("work directory must be on tmpfs"));
    }

    #[test]
    fn swap_kdump_and_pstore() {
        let mut f = fake(GOOD);
        f.files.insert("/proc/swaps", "Filename\tType\tSize\tUsed\tPriority\n/dev/sda2 partition 1048572 0 -2\n".into());
        f.swap_devs.insert("/dev/sda2", (8, 2));
        assert!(err(&f, "/tmp/work").contains("swap /dev/sda2"));
        f.swap_devs.insert("/dev/sda2", (253, 1));
        assert!(check(&f, Path::new("/tmp/work")).is_ok());

        let mut f = fake(GOOD);
        f.files.insert("/sys/kernel/kexec_crash_loaded", "1\n".into());
        assert!(err(&f, "/tmp/work").contains("crash kernel"));

        let mut f = fake(GOOD);
        f.files.insert("/sys/module/pstore/parameters/backend", "efi_pstore\n".into());
        assert!(err(&f, "/tmp/work").contains("pstore backend efi_pstore"));
        f.files.insert("/sys/module/pstore/parameters/backend", "(null)\n".into());
        assert!(check(&f, Path::new("/tmp/work")).is_ok());
    }

    #[test]
    fn mountinfo_escapes_and_dev_split() {
        let m = parse_mountinfo("30 22 0:26 / /tmp/a\\040b rw - tmpfs tmpfs rw\n").unwrap();
        assert_eq!(m[0].mount_point, "/tmp/a b");
        assert_eq!(split_dev(0xfd01), (253, 1));
        assert_eq!(split_dev((259u64 << 8) | 5), (259, 5));
    }
}
