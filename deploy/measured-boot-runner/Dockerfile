# The image for one cloud: --build-arg PLATFORM=aws or gcp (scripts/build-worker-image.sh). The last
# stage contains the guest filesystem and the image assembly tools. Run the container with an output
# directory at /out. Only the guest stages are amd64; everything else runs on the architecture of the builder,
# which BuildKit sets as BUILDPLATFORM, and which Docker's older builder needs as a --build-arg.
ARG PLATFORM=gcp
ARG BUILDPLATFORM

FROM --platform=$BUILDPLATFORM golang:1.26-trixie AS gcp-quote
WORKDIR /src
COPY deploy/measured-boot-runner/gcp-attest/ ./
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath -ldflags="-s -w" -o /gcp-tpm-quote .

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
COPY --from=nitro-tpm-tools /nitro-tpm-attest /usr/bin/nitro-tpm-attest
RUN printf 'MEASURED_BOOT_PLATFORM=aws\n' > /usr/lib/measured-boot-runner/platform.env \
    && echo 'nvme' > /boot/runner-drivers

FROM guest-${PLATFORM} AS guest
RUN kernel="$(find /lib/modules -mindepth 1 -maxdepth 1 -printf '%f\n')" \
    && dracut --force --no-hostonly --no-hostonly-cmdline --kver "$kernel" \
        --add "systemd-veritysetup" --add-drivers "dm_verity $(cat /boot/runner-drivers)" \
        /boot/runner-initrd

FROM --platform=$BUILDPLATFORM debian:trixie AS image-builder
ARG PLATFORM
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        cryptsetup-bin dosfstools e2fsprogs gdisk mtools openssl qemu-utils sbsigntool systemd-ukify \
    && apt-get clean \
    && find /var/lib/apt/lists -type f -delete
COPY --from=nitro-tpm-tools /nitro-tpm-pcr-compute /usr/local/bin/
COPY --from=guest / /guest
COPY deploy/measured-boot-runner/build-disk.sh /usr/local/bin/build-disk
ENV PLATFORM=$PLATFORM
ENTRYPOINT ["/usr/local/bin/build-disk"]
