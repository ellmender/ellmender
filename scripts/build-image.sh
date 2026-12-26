#!/usr/bin/env bash
# Builds the supervisor image for Cloud Run (linux/amd64) with the local Docker and pushes it. Compiled
# dependencies stay in Docker volumes (ellmender-build-*) between builds. Only committed files are used
# (a git archive of HEAD), never untracked or ignored files from the working directory. Needs gcloud
# credentials that may push.
# Usage: scripts/build-image.sh <region>-docker.pkg.dev/<project>/<repository>/supervisor:<tag>
# Prints the pushed image by digest, for the instance's `image`.
set -euo pipefail
cd "$(dirname "$0")/.."
image=${1:?usage: $0 <image>}
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/src" "$tmp/image"
# -m: new modification times. Cargo goes by them, and those of the commit may be older than the cache.
git archive HEAD | tar -xm -C "$tmp/src"

docker build -q -t ellmender-builder - < deploy/supervisor-image/builder.Dockerfile >&2
docker run --rm -v "$tmp/src:/src:ro" -v ellmender-build-target:/target -v ellmender-build-registry:/usr/local/cargo/registry \
  -w /src ellmender-builder sh -ec '
    cargo build --release --locked -p ellmender-supervisor --target x86_64-unknown-linux-gnu >&2
    x86_64-linux-gnu-strip -o /tmp/bin /target/x86_64-unknown-linux-gnu/release/ellmender-supervisor
    cat /tmp/bin' > "$tmp/image/ellmender-supervisor"
chmod 755 "$tmp/image/ellmender-supervisor"

cp deploy/supervisor-image/Dockerfile "$tmp/image/"
docker build --platform linux/amd64 -t "$image" "$tmp/image" >&2
# Log in only for this push: the token does not stay in ~/.docker.
gcloud auth print-access-token |
  docker --config "$tmp" login -u oauth2accesstoken --password-stdin "https://${image%%/*}" >&2
docker --config "$tmp" push "$image" >&2
docker inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$image" | grep -F "${image%:*}@" | head -1
