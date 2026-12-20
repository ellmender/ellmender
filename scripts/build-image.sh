#!/usr/bin/env bash
# Builds the supervisor image for Cloud Run (linux/amd64) with Cloud Build and pushes it (on the
# default machine, which is inside the free tier). Only committed files are uploaded (a git
# archive of HEAD), never untracked or ignored files from the working directory.
# Usage: scripts/build-image.sh <region>-docker.pkg.dev/<project>/<repository>/supervisor:<tag>
# Prints the pushed image by digest, for the instance's `image`.
set -euo pipefail
cd "$(dirname "$0")/.."
image=${1:?usage: $0 <image>}
project=$(cut -d/ -f2 <<<"$image")
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
git archive --format=tar.gz -o "$tmp/source.tgz" HEAD
cat > "$tmp/cloudbuild.yaml" <<YAML
steps:
- name: gcr.io/cloud-builders/docker
  args: [build, -f, deploy/supervisor-image/Dockerfile, -t, "$image", .]
images: ["$image"]
YAML
gcloud builds submit --project "$project" --config "$tmp/cloudbuild.yaml" "$tmp/source.tgz" >&2
gcloud artifacts docker images describe "$image" --format 'value(image_summary.fully_qualified_digest)'
