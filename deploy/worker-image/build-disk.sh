#!/bin/sh
set -eu
umask 077

assembly=$(mktemp -d)
cd "$assembly"
sign() {
    # The private signing key lives only in this assembly container. GCE needs the
    # public certificate when registering the image's UEFI signature database.
    openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 3650 \
        -subj '/CN=Ellmender worker Secure Boot/' -keyout signing.key -out signing.pem
    openssl x509 -in signing.pem -outform DER -out /out/secure-boot.der
    sbsign --key signing.key --cert signing.pem --output=worker.efi unsigned.efi
    sbverify --cert signing.pem worker.efi
}

# Docker mounts the builder's resolver over /etc/resolv.conf. Set the guest's
# link after exporting its filesystem so the mounted file is never changed.
ln -sf /run/systemd/resolve/stub-resolv.conf /guest/etc/resolv.conf
truncate -s 2G root.img
mkfs.ext4 -q -F -L ellmender-root -O '^has_journal' -E lazy_itable_init=0 -d /guest root.img
truncate -s 64M verity.img
veritysetup format root.img verity.img > verity.txt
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
cmdline="root=/dev/mapper/root rootfstype=ext4 ro roothash=$root_hash systemd.verity_root_data=PARTLABEL=ellmender-root systemd.verity_root_hash=PARTLABEL=ellmender-verity systemd.volatile=state systemd.gpt_auto=0 rd.shell=0 rd.emergency=poweroff systemd.mask=proc-sys-fs-binfmt_misc.automount efi=noruntime console=ttyS0,115200 module_blacklist=efi_pstore"
ukify build --linux="$kernel" --initrd=/guest/boot/ellmender-initrd \
    --stub=/guest/usr/lib/systemd/boot/efi/linuxx64.efi.stub \
    --cmdline="$cmdline" --output=unsigned.efi
case "$PLATFORM" in
    gcp) sign ;;
    # AWS boots without Secure Boot: PCR4 pins the kernel image, and PCR12 that nothing was added to it.
    aws)
        cp unsigned.efi worker.efi
        nitro-tpm-pcr-compute --image worker.efi > /out/measurements.json ;;
    *) exit 1 ;;
esac

truncate -s 128M esp.img
mkfs.vfat -F 32 esp.img
mmd -i esp.img ::/EFI ::/EFI/BOOT
mcopy -i esp.img worker.efi ::/EFI/BOOT/BOOTX64.EFI

# Partition offsets are in MiB. Keep a gap at the end for the backup GPT.
truncate -s 3G disk.raw
sgdisk --clear \
    --new=1:2048:+128M --typecode=1:ef00 --change-name=1:ellmender-esp \
    --new=2:264192:+2048M --typecode=2:8300 --change-name=2:ellmender-root \
    --new=3:4458496:+64M --typecode=3:8300 --change-name=3:ellmender-verity disk.raw
dd if=esp.img of=disk.raw bs=1M seek=1 conv=sparse,notrunc status=none
dd if=root.img of=disk.raw bs=1M seek=129 conv=sparse,notrunc status=none
dd if=verity.img of=disk.raw bs=1M seek=2177 conv=sparse,notrunc status=none
sgdisk --verify disk.raw
case "$PLATFORM" in
    gcp)
        tar --format=oldgnu --sparse -czf /out/worker-disk.tar.gz disk.raw
        chmod 644 /out/worker-disk.tar.gz /out/secure-boot.der ;;
    aws)
        qemu-img convert -f raw -O vmdk -o subformat=streamOptimized disk.raw /out/worker-disk.vmdk
        chmod 644 /out/worker-disk.vmdk /out/measurements.json ;;
esac
# The container runs as root; the files belong to whoever started it.
[ -z "${OWNER:-}" ] || chown "$OWNER" /out/*
