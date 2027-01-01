#!/bin/bash
# Turns the guest's files into a disk image. The same files give the same image, byte for byte, except for the signature that Google
# Cloud needs: everything else that the tools would take from the clock, a random number generator or the machine is set here.
set -euo pipefail
umask 077
# UTF-8: a certificate in the guest has an accent in its name, and mkfs.ext4 refuses it otherwise.
export LC_ALL=C.UTF-8 TZ=UTC
: "${SOURCE_DATE_EPOCH:?}"
# Fixed, and not secret. They only have to differ from each other.
id() { printf 'e11e4d00-0000-4000-8000-%012d' "$1"; }

assembly=$(mktemp -d)
cd "$assembly"
# Docker mounts the builder's resolver over /etc/resolv.conf. Set the guest's
# link after exporting its filesystem so the mounted file is never changed.
ln -sf /run/systemd/resolve/stub-resolv.conf /guest/etc/resolv.conf
# What Docker and the packages' installation leave behind.
: > /guest/etc/hostname
: > /guest/etc/hosts
rm -rf /guest/.dockerenv /guest/dev/* /guest/run/* /guest/tmp/* /guest/root/.[!.]* /guest/etc/*- /guest/var/lib/dbus/machine-id
find /guest/var/log /guest/var/cache /guest/var/lib/apt/lists -type f -delete
# The modes of files from the checkout depend on the umask of whoever checked it out.
chmod -R go-w /guest/etc /guest/usr/lib/measured-boot-runner
[ ! -e /guest/usr/bin/nitro-tpm-attest ] || chmod go-w /guest/usr/bin/nitro-tpm-attest
# The kernel and the initrd go into the unified kernel image only. Sorted, with one timestamp at most.
tar -C /guest --exclude='./boot/*' --sort=name --numeric-owner --hard-dereference --format=posix \
    --pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime \
    --mtime="@$SOURCE_DATE_EPOCH" --clamp-mtime -cf root.tar .
truncate -s 2G root.img
mkfs.ext4 -q -F -L runner-root -O '^has_journal,sparse_super2' -U "$(id 1)" \
    -E "num_backup_sb=0,lazy_itable_init=0,hash_seed=$(id 2)" -d root.tar root.img
rm root.tar
# mkfs.ext4 notes whether `char` is signed on the machine it runs on, which amd64 and arm64 disagree about. 1: signed.
# Without backup superblocks, there is only one place to change; a disk that dm-verity checks cannot be repaired anyway.
debugfs -w -R 'set_super_value flags 1' root.img
truncate -s 64M verity.img
# A fixed salt: it only keeps others from preparing collisions, which SHA-256 rules out anyway.
veritysetup format --uuid="$(id 3)" --salt="$(printf measured-boot-runner | sha256sum | cut -d ' ' -f 1)" root.img verity.img > verity.txt
root_hash=$(awk '/^Root hash:/ {print $NF}' verity.txt)
case "$root_hash" in
    ''|*[!0-9a-f]*) exit 1 ;;
esac
test "${#root_hash}" -eq 64
veritysetup verify root.img verity.img "$root_hash"

kernel=$(find /guest/boot -maxdepth 1 -type f -name 'vmlinuz-*')
test -f "$kernel"
# Firmware has already verified the UKI. The guest does not need EFI variables
# or implicit disk mounts after that point. rd.shell and rd.emergency: whoever owns the cloud account
# has the serial console and can damage the root disk, which must not get them a shell in the initrd.
cmdline="root=/dev/mapper/root rootfstype=ext4 ro roothash=$root_hash systemd.verity_root_data=PARTLABEL=runner-root systemd.verity_root_hash=PARTLABEL=runner-verity systemd.volatile=state systemd.gpt_auto=0 rd.shell=0 rd.emergency=poweroff systemd.mask=proc-sys-fs-binfmt_misc.automount efi=noruntime console=ttyS0,115200 module_blacklist=efi_pstore"
ukify build --linux="$kernel" --initrd=/guest/boot/runner-initrd \
    --stub=/guest/usr/lib/systemd/boot/efi/linuxx64.efi.stub \
    --cmdline="$cmdline" --output=runner.efi
case "$PLATFORM" in
    # Google Cloud boots only what is signed. Each build makes its own key, and deletes it. So the signature differs, but the
    # measurements leave it out.
    gcp)
        openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 3650 \
            -subj '/CN=measured-boot-runner Secure Boot/' -keyout signing.key -out signing.pem
        sbsign --key signing.key --cert signing.pem --output=signed.efi runner.efi
        rm signing.key
        mv signed.efi runner.efi
        sbverify --cert signing.pem runner.efi
        openssl x509 -in signing.pem -outform DER -out /out/secure-boot.der
        measure-uki runner.efi --bank sha256 --secure-boot > /out/measurements.json ;;
    aws) measure-uki runner.efi --bank sha384 > /out/measurements.json ;;
    *) exit 1 ;;
esac

truncate -s 128M esp.img
touch -d "@$SOURCE_DATE_EPOCH" runner.efi
mkfs.vfat --invariant -F 32 esp.img
mmd -i esp.img ::/EFI ::/EFI/BOOT
mcopy -m -i esp.img runner.efi ::/EFI/BOOT/BOOTX64.EFI

# Partition offsets are in MiB. Keep a gap at the end for the backup GPT.
truncate -s 3G disk.raw
sgdisk --clear --disk-guid="$(id 4)" \
    --new=1:2048:+128M --typecode=1:ef00 --change-name=1:runner-esp --partition-guid=1:"$(id 5)" \
    --new=2:264192:+2048M --typecode=2:8300 --change-name=2:runner-root --partition-guid=2:"$(id 6)" \
    --new=3:4458496:+64M --typecode=3:8300 --change-name=3:runner-verity --partition-guid=3:"$(id 7)" disk.raw
dd if=esp.img of=disk.raw bs=1M seek=1 conv=sparse,notrunc status=none
dd if=root.img of=disk.raw bs=1M seek=129 conv=sparse,notrunc status=none
dd if=verity.img of=disk.raw bs=1M seek=2177 conv=sparse,notrunc status=none
sgdisk --verify disk.raw
case "$PLATFORM" in
    gcp)
        # Finds holes by reading, not by asking the file system.
        tar --format=oldgnu --sparse --hole-detection=raw --numeric-owner --owner=0 --group=0 --mode=644 \
            --mtime="@$SOURCE_DATE_EPOCH" -cf - disk.raw | gzip -n > /out/disk.tar.gz ;;
    aws)
        qemu-img convert -f raw -O vmdk -o subformat=streamOptimized disk.raw /out/disk.vmdk
        # qemu-img puts a random number into the description at the start of the file, without leading zeros. Zero
        # bytes follow the description, and make up for the difference.
        python3 - /out/disk.vmdk <<'PYTHON'
import re, sys
with open(sys.argv[1], "r+b") as f:
    head = f.read(65536)
    cid = re.search(rb"\nCID=([0-9a-f]{1,8})\n", head)
    end = head.index(b"\0", cid.end())
    missing = 8 - len(cid[1])
    if head[end:end + missing + 1].strip(b"\0"):
        sys.exit("no room in the description of the VMDK")
    f.seek(cid.start(1))
    f.write(b"e11e4d00" + head[cid.end(1):end])
PYTHON
        ;;
esac
chmod 644 /out/*
# The container runs as root; the files belong to whoever started it.
[ -z "${OWNER:-}" ] || chown "$OWNER" /out/*
