#!/usr/bin/env bash
# Builds the supervisor image for Cloud Run (linux/amd64) with the local Docker (BuildKit) and pushes
# it. Compiled dependencies are cached between builds. Only committed files are used (a git archive of
# HEAD), never untracked or ignored files from the working directory. Needs gcloud credentials that may push.
# Usage: scripts/build-image.sh <region>-docker.pkg.dev/<project>/<repository>/supervisor:<tag>
# Prints the pushed image by digest, for the instance's `image`.
set -euo pipefail
cd "$(dirname "$0")/.."
image=${1:?usage: $0 <image>}
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
git archive HEAD | DOCKER_BUILDKIT=1 docker build --provenance=false --platform linux/amd64 \
  -f deploy/supervisor-image/Dockerfile -t "$image" - >&2
# Log in only for this push: the token does not stay in ~/.docker.
gcloud auth print-access-token |
  docker --config "$tmp" login -u oauth2accesstoken --password-stdin "https://${image%%/*}" >&2
docker --config "$tmp" push "$image" >&2
docker inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$image" | grep -F "${image%:*}@" | head -1
