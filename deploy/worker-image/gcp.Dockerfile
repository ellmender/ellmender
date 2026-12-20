# Build on an amd64 host. The last stage contains the guest filesystem and the
# image assembly tools. Run the container with an output directory at /out.
FROM golang:1.26-trixie AS gcp-quote
WORKDIR /src
COPY deploy/worker-image/gcp-attest/ ./
RUN CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags="-s -w" -o /ellmender-gcp-quote .

FROM node:24-trixie AS codex
ARG CODEX_VERSION=0.179.0
RUN test "$(dpkg --print-architecture)" = amd64 \
    && npm pack --ignore-scripts "@openai/codex@${CODEX_VERSION}-linux-x64" --pack-destination /tmp \
    && mkdir /codex \
    && tar -xzf "/tmp/openai-codex-${CODEX_VERSION}-linux-x64.tgz" -C /codex \
        --strip-components=3 package/vendor/x86_64-unknown-linux-musl

FROM debian:trixie AS guest
RUN printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d \
    && chmod 755 /usr/sbin/policy-rc.d \
    && apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        bubblewrap ca-certificates cryptsetup-bin dracut-core e2fsprogs git kmod \
        linux-image-amd64 systemd-boot-efi systemd-cryptsetup systemd-resolved \
        systemd-sysv tpm2-tools curl \
    && apt-get clean \
    && find /var/lib/apt/lists -type f -delete
COPY --from=gcp-quote /ellmender-gcp-quote /usr/bin/ellmender-gcp-quote
COPY --from=codex /codex /opt/codex
COPY deploy/worker-image/fstab /etc/fstab
COPY deploy/worker-image/crypttab.gcp /etc/crypttab
COPY deploy/worker-image/ellmender-worker.service /etc/systemd/system/
COPY deploy/worker-image/start-worker /usr/lib/ellmender/start-worker
RUN mkdir -p /usr/lib/ellmender /etc/systemd/network /var/lib/ellmender \
    && printf 'ELLMENDER_PLATFORM=gcp-shielded-vm\n' > /usr/lib/ellmender/platform.env \
    && printf '[Match]\nType=ether\n\n[Network]\nDHCP=yes\n' > /etc/systemd/network/80-gce.network \
    && printf '%s\n' 'ACTION=="add|change", SUBSYSTEM=="block", KERNEL=="sd*", ENV{DEVTYPE}=="disk", ENV{ID_VENDOR}=="Google", ENV{ID_SERIAL_SHORT}=="ellmender-scratch", SYMLINK+="disk/by-id/google-ellmender-scratch"' \
        > /etc/udev/rules.d/65-ellmender-gce-scratch.rules \
    && ln -s /opt/codex/bin/codex /usr/bin/codex \
    && systemctl enable systemd-networkd systemd-resolved ellmender-worker.service \
    && systemctl mask getty@.service serial-getty@.service console-getty.service \
        emergency.service rescue.service sys-kernel-config.mount systemd-pstore.service \
        systemd-coredump.socket sys-fs-fuse-connections.mount \
    && truncate -s 0 /etc/machine-id \
    && kernel="$(find /lib/modules -mindepth 1 -maxdepth 1 -printf '%f\n')" \
    && dracut --force --no-hostonly --no-hostonly-cmdline --kver "$kernel" \
        --add "systemd-veritysetup" --add-drivers "dm_verity virtio_pci virtio_scsi sd_mod" \
        /boot/ellmender-initrd

FROM debian:trixie AS image-builder
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        cryptsetup-bin dosfstools e2fsprogs gdisk mtools openssl sbsigntool systemd-ukify \
    && apt-get clean \
    && find /var/lib/apt/lists -type f -delete
COPY --from=guest / /guest
COPY deploy/worker-image/build-gcp-disk.sh /usr/local/bin/build-gcp-disk
ENTRYPOINT ["/usr/local/bin/build-gcp-disk"]
