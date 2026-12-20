# The supervisor for Cloud Run (server mode). Build from the repository root:
#   scripts/build-image.sh <artifact registry image>
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p ellmender-supervisor \
 && strip target/release/ellmender-supervisor

# glibc and nothing else; TLS roots are compiled in (rustls + webpki-roots).
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/ellmender-supervisor /usr/local/bin/ellmender-supervisor
ENTRYPOINT ["/usr/local/bin/ellmender-supervisor", "serve", "--config", "/etc/ellmender/supervisor.toml"]
