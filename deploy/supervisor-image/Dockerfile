# The supervisor for Cloud Run (server mode, linux/amd64). scripts/build-image.sh compiles the binary
# and builds this. glibc and nothing else; TLS roots are compiled in (rustls + webpki-roots).
FROM gcr.io/distroless/cc-debian12:nonroot
COPY ellmender-supervisor /usr/local/bin/ellmender-supervisor
ENTRYPOINT ["/usr/local/bin/ellmender-supervisor", "serve", "--config", "/etc/ellmender/supervisor.toml"]
