# The supervisor for Cloud Run (server mode, linux/amd64). Build with scripts/build-image.sh.
# Compiles on the builder's own architecture for amd64, without emulation.
FROM --platform=$BUILDPLATFORM rust:1-bookworm AS build
RUN dpkg --print-architecture | grep -qx amd64 \
 || (apt-get update && apt-get install -y --no-install-recommends gcc-x86-64-linux-gnu libc6-dev-amd64-cross)
RUN rustup target add x86_64-unknown-linux-gnu
ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc \
    CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc
WORKDIR /src
COPY . .
# The caches keep compiled dependencies between builds. Cargo goes by modification times, which in
# a git archive are those of the commit and may be older than the cache: touch the sources, so that
# our own crates are always compiled again.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    find crates site prompts -type f -exec touch {} + \
 && cargo build --release --locked -p ellmender-supervisor --target x86_64-unknown-linux-gnu \
 && x86_64-linux-gnu-strip -o /ellmender-supervisor target/x86_64-unknown-linux-gnu/release/ellmender-supervisor

# glibc and nothing else; TLS roots are compiled in (rustls + webpki-roots).
FROM --platform=linux/amd64 gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /ellmender-supervisor /usr/local/bin/ellmender-supervisor
ENTRYPOINT ["/usr/local/bin/ellmender-supervisor", "serve", "--config", "/etc/ellmender/supervisor.toml"]
