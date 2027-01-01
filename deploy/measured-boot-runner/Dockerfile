# The image for one cloud: --build-arg PLATFORM=aws or gcp (scripts/build-worker-image.sh). The last
# stage contains the guest filesystem and the image assembly tools. Run the container with an output
# directory at /out. Only the guest stages are amd64; everything else runs on the architecture of the builder,
# which BuildKit sets as BUILDPLATFORM, and which Docker's older builder needs as a --build-arg.
#
# Every build must give the same image, up to the signature for Google Cloud, on either architecture (README.md): base images are pinned by digest, Debian packages
# by the date in debian.sources, Go modules by lock file.
ARG PLATFORM=gcp
ARG BUILDPLATFORM
# The date in debian.sources. No file in the image is newer.
ARG SOURCE_DATE_EPOCH=1798804800

FROM --platform=$BUILDPLATFORM golang:1.26-trixie@sha256:b2c8c53becd3d01a624909c470eb30447fd04bbdd6785b24dfc6ec9842f73045 AS gcp-quote
WORKDIR /src
COPY deploy/measured-boot-runner/gcp-attest/ ./
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath -ldflags="-s -w" -o /gcp-tpm-quote .

# Not debian:trixie, which the older builder would take for the architecture it already has.
FROM --platform=linux/amd64 amd64/debian:trixie@sha256:d49218f74a1d260b8cf63b3b447797b425e4dbf44f401e617af31649e1d42532 AS guest-common
ARG SOURCE_DATE_EPOCH
ENV SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH
COPY deploy/measured-boot-runner/debian.sources /etc/apt/sources.list.d/debian.sources
RUN test "$(dpkg --print-architecture)" = amd64
RUN printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d \
    && chmod 755 /usr/sbin/policy-rc.d \
    && apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        bubblewrap ca-certificates cryptsetup-bin dracut-core e2fsprogs git kmod \
        linux-image-amd64 systemd-boot-efi systemd-cryptsetup systemd-resolved \
        systemd-sysv tpm2-tools curl \
    && apt-get clean \
    && find /var/lib/apt/lists -type f -delete
COPY deploy/measured-boot-runner/fstab /etc/fstab
COPY deploy/measured-boot-runner/measured-boot-runner.service /etc/systemd/system/
COPY deploy/measured-boot-runner/run-measured-script /usr/lib/measured-boot-runner/
RUN mkdir -p /etc/systemd/network \
    && printf '[Match]\nType=ether\n\n[Network]\nDHCP=yes\n' > /etc/systemd/network/80-ether.network \
    # Where workers up to 0.11.0 look for Codex CLI, which their boot script mounts. Remove with the next image.
    && ln -s /run/codex/bin/codex /usr/bin/codex \
    && systemctl enable systemd-networkd systemd-resolved measured-boot-runner.service \
    && systemctl mask getty@.service serial-getty@.service console-getty.service \
        emergency.service rescue.service proc-sys-fs-binfmt_misc.automount sys-kernel-config.mount systemd-pstore.service \
        systemd-coredump.socket sys-fs-fuse-connections.mount \
    && truncate -s 0 /etc/machine-id

FROM guest-common AS guest-gcp
COPY --from=gcp-quote /gcp-tpm-quote /usr/bin/gcp-tpm-quote
# The link is for workers up to 0.11.0. Remove it with the next image.
RUN printf 'MEASURED_BOOT_PLATFORM=gcp\n' > /usr/lib/measured-boot-runner/platform.env \
    && ln -s gcp-tpm-quote /usr/bin/ellmender-gcp-quote \
    && echo 'virtio_pci virtio_scsi sd_mod' > /boot/runner-drivers

FROM guest-common AS guest-aws
COPY deploy/measured-boot-runner/nitro-tpm-attest /usr/bin/
RUN printf 'MEASURED_BOOT_PLATFORM=aws\n' > /usr/lib/measured-boot-runner/platform.env \
    && echo 'nvme' > /boot/runner-drivers

FROM guest-${PLATFORM} AS guest
# One thread: how zstd splits its input must not depend on the machine.
# No virtfs: dracut would add it only when the machine that builds the image is itself a QEMU VM.
RUN kernel="$(find /lib/modules -mindepth 1 -maxdepth 1 -printf '%f\n')" \
    && dracut --force --reproducible --compress "zstd -15 -q -T1" --no-hostonly --no-hostonly-cmdline --kver "$kernel" \
        --add "systemd-veritysetup" --omit "virtfs" --add-drivers "dm_verity $(cat /boot/runner-drivers)" \
        /boot/runner-initrd

FROM --platform=$BUILDPLATFORM debian:trixie@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c AS image-builder
ARG PLATFORM
ARG SOURCE_DATE_EPOCH
COPY deploy/measured-boot-runner/debian.sources /etc/apt/sources.list.d/debian.sources
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        cryptsetup-bin dosfstools e2fsprogs gdisk libarchive13t64 mtools openssl python3-pefile qemu-utils sbsigntool systemd-ukify \
    && apt-get clean \
    && find /var/lib/apt/lists -type f -delete
COPY --from=guest / /guest
COPY deploy/measured-boot-runner/build-disk.sh /usr/local/bin/build-disk
COPY deploy/measured-boot-runner/measure-uki.py /usr/local/bin/measure-uki
ENV PLATFORM=$PLATFORM SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH
ENTRYPOINT ["/usr/local/bin/build-disk"]
