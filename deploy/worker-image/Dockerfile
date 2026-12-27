# The worker image for one cloud: --build-arg PLATFORM=aws or gcp (scripts/build-worker-image.sh). The last
# stage contains the guest filesystem and the image assembly tools. Run the container with an output
# directory at /out. Only the guest stages are amd64; everything else runs on the architecture of the builder,
# which BuildKit sets as BUILDPLATFORM, and which Docker's older builder needs as a --build-arg.
ARG PLATFORM=gcp
ARG BUILDPLATFORM

FROM --platform=$BUILDPLATFORM golang:1.26-trixie AS gcp-quote
WORKDIR /src
COPY deploy/worker-image/gcp-attest/ ./
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath -ldflags="-s -w" -o /ellmender-gcp-quote .

# AWS's tools: nitro-tpm-attest runs in the guest, nitro-tpm-pcr-compute in the assembly stage.
FROM --platform=$BUILDPLATFORM rust:1-slim-trixie AS nitro-tpm-tools
ARG NITRO_TPM_TOOLS_COMMIT=cfb39eb2ff47e493f278e54768986ba79c5b2421
RUN dpkg --add-architecture amd64 && apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates cmake git gcc-x86-64-linux-gnu g++-x86-64-linux-gnu libtss2-dev:amd64 make pkg-config \
    && rustup target add x86_64-unknown-linux-gnu
# v2.0.0
RUN git init -q /src && cd /src && git fetch -q --depth 1 https://github.com/aws/NitroTPM-Tools "$NITRO_TPM_TOOLS_COMMIT" \
    && git checkout -q FETCH_HEAD
WORKDIR /src
RUN cargo build --locked --release -p nitro-tpm-pcr-compute && cp target/release/nitro-tpm-pcr-compute /
RUN CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc \
    PKG_CONFIG_ALLOW_CROSS=1 PKG_CONFIG_LIBDIR=/usr/lib/x86_64-linux-gnu/pkgconfig:/usr/share/pkgconfig \
    cargo build --locked --release --target x86_64-unknown-linux-gnu -p nitro-tpm-attest \
    && x86_64-linux-gnu-strip -o /nitro-tpm-attest target/x86_64-unknown-linux-gnu/release/nitro-tpm-attest

FROM --platform=$BUILDPLATFORM node:24-trixie AS codex
ARG CODEX_VERSION=0.179.0
RUN npm pack --ignore-scripts "@openai/codex@${CODEX_VERSION}-linux-x64" --pack-destination /tmp \
    && mkdir /codex \
    && tar -xzf "/tmp/openai-codex-${CODEX_VERSION}-linux-x64.tgz" -C /codex \
        --strip-components=3 package/vendor/x86_64-unknown-linux-musl

# Not debian:trixie, which the older builder would take for the architecture it already has.
FROM --platform=linux/amd64 amd64/debian:trixie AS guest-common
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
COPY --from=codex /codex /opt/codex
COPY deploy/worker-image/fstab /etc/fstab
COPY deploy/worker-image/ellmender-worker.service /etc/systemd/system/
COPY deploy/worker-image/start-worker /usr/lib/ellmender/start-worker
RUN mkdir -p /etc/systemd/network /var/lib/ellmender \
    && printf '[Match]\nType=ether\n\n[Network]\nDHCP=yes\n' > /etc/systemd/network/80-ether.network \
    && ln -s /opt/codex/bin/codex /usr/bin/codex \
    && systemctl enable systemd-networkd systemd-resolved ellmender-worker.service \
    && systemctl mask getty@.service serial-getty@.service console-getty.service \
        emergency.service rescue.service proc-sys-fs-binfmt_misc.automount sys-kernel-config.mount systemd-pstore.service \
        systemd-coredump.socket sys-fs-fuse-connections.mount \
    && truncate -s 0 /etc/machine-id

FROM guest-common AS guest-gcp
COPY --from=gcp-quote /ellmender-gcp-quote /usr/bin/ellmender-gcp-quote
COPY deploy/worker-image/crypttab.gcp /etc/crypttab
RUN printf 'ELLMENDER_PLATFORM=gcp-shielded-vm\n' > /usr/lib/ellmender/platform.env \
    && printf '%s\n' 'ACTION=="add|change", SUBSYSTEM=="block", KERNEL=="sd*", ENV{DEVTYPE}=="disk", ENV{ID_VENDOR}=="Google", ENV{ID_SERIAL_SHORT}=="ellmender-scratch", SYMLINK+="disk/by-id/google-ellmender-scratch"' \
        > /etc/udev/rules.d/65-ellmender-scratch.rules \
    && echo 'virtio_pci virtio_scsi sd_mod' > /boot/ellmender-drivers

FROM guest-common AS guest-aws
COPY --from=nitro-tpm-tools /nitro-tpm-attest /usr/bin/nitro-tpm-attest
COPY deploy/worker-image/crypttab.aws /etc/crypttab
COPY deploy/worker-image/aws-measurements.conf /etc/systemd/system/ellmender-worker.service.d/measurements.conf
# EBS volumes are NVMe devices, numbered in any order. The root volume has a partition table, the scratch disk is blank.
RUN printf 'ELLMENDER_PLATFORM=aws-nitro-tpm\n' > /usr/lib/ellmender/platform.env \
    && printf '%s\n' 'ACTION=="add|change", SUBSYSTEM=="block", KERNEL=="nvme*n*", ENV{DEVTYPE}=="disk", ENV{ID_PART_TABLE_TYPE}=="", SYMLINK+="disk/ellmender-scratch"' \
        > /etc/udev/rules.d/65-ellmender-scratch.rules \
    && echo 'nvme' > /boot/ellmender-drivers

FROM guest-${PLATFORM} AS guest
RUN kernel="$(find /lib/modules -mindepth 1 -maxdepth 1 -printf '%f\n')" \
    && dracut --force --no-hostonly --no-hostonly-cmdline --kver "$kernel" \
        --add "systemd-veritysetup" --add-drivers "dm_verity $(cat /boot/ellmender-drivers)" \
        /boot/ellmender-initrd

FROM --platform=$BUILDPLATFORM debian:trixie AS image-builder
ARG PLATFORM
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        cryptsetup-bin dosfstools e2fsprogs gdisk mtools openssl qemu-utils sbsigntool systemd-ukify \
    && apt-get clean \
    && find /var/lib/apt/lists -type f -delete
COPY --from=nitro-tpm-tools /nitro-tpm-pcr-compute /usr/local/bin/
COPY --from=guest / /guest
COPY deploy/worker-image/build-disk.sh /usr/local/bin/build-disk
ENV PLATFORM=$PLATFORM
ENTRYPOINT ["/usr/local/bin/build-disk"]
