#!/usr/bin/env bash
# Builds the image that VMs of jobs boot (deploy/measured-boot-runner) with the local Docker. The same commit gives the same measurements on
# every machine, and for AWS the same files; .github/workflows/worker-image.yml builds the published ones. On a machine that is not amd64, Docker
# must be able to run amd64 containers (QEMU's binfmt_misc handlers).
# Usage: scripts/build-worker-image.sh aws|gcp <name>, for example: aws measured-boot-runner-3
# Writes to target/worker-image/: the disk (<name>.vmdk or <name>.tar.gz), <name>.json, which describes it with its boot
# measurements, and for Google Cloud <name>.der, the certificate for Secure Boot.
# DOCKER_BUILD_ARGS: more options for `docker build`, such as --no-cache.
set -euo pipefail
cd "$(dirname "$0")/.."
cloud=${1:-} name=${2:-}
[[ $cloud =~ ^(aws|gcp)$ && $name =~ ^[a-z][a-z0-9-]*[a-z0-9]$ ]] || { echo "usage: $0 aws|gcp <name>" >&2; exit 1; }
out=target/worker-image
case $(docker version --format '{{.Server.Arch}}') in arm64) platform=linux/arm64 ;; *) platform=linux/amd64 ;; esac

commit=$(git describe --always --dirty --abbrev=12 --exclude='*')
# shellcheck disable=SC2086
docker build ${DOCKER_BUILD_ARGS:-} -f deploy/measured-boot-runner/Dockerfile \
  --build-arg "PLATFORM=$cloud" --build-arg "BUILDPLATFORM=${BUILDPLATFORM:-$platform}" \
  -t "measured-boot-runner-$cloud" .
mkdir -p "$out"
tmp=$(mktemp -d "$PWD/$out/build.XXXXXX"); trap 'rm -rf "$tmp"' EXIT
docker run --rm -v "$tmp:/out" -e "OWNER=$(id -u):$(id -g)" "measured-boot-runner-$cloud"
case $cloud in
  aws) disk=$name.vmdk; mv "$tmp/disk.vmdk" "$out/$disk" ;;
  gcp) disk=$name.tar.gz; mv "$tmp/disk.tar.gz" "$out/$disk"; mv "$tmp/secure-boot.der" "$out/$name.der" ;;
esac
jq --arg disk "$(sha256sum "$out/$disk" | cut -d' ' -f1)" --arg commit "$commit" \
  '{description: "Runs the script in the metadata, after measuring it into PCR 8 of the TPM. General purpose, no credentials. https://github.com/ellmender/ellmender/tree/master/deploy/measured-boot-runner", commit: $commit, disk_sha256: $disk, pcrs: .}' "$tmp/measurements.json" > "$out/$name.json"
echo "Built $out/$disk:"
cat "$out/$name.json"
