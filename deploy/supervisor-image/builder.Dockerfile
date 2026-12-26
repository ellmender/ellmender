# Compiles the supervisor for linux/amd64 (scripts/build-image.sh), on amd64 or arm64 hosts. Debian 12,
# like the image that the binary runs in, so that the glibc versions fit.
FROM rust:1-bookworm
RUN apt-get update \
 && apt-get install -y --no-install-recommends $(dpkg --print-architecture | grep -qx amd64 || echo gcc-x86-64-linux-gnu libc6-dev-amd64-cross) \
 && rm -rf /var/lib/apt/lists/* \
 && rustup target add x86_64-unknown-linux-gnu
ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc \
    CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc \
    CARGO_TARGET_DIR=/target
