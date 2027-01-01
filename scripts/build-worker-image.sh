#!/usr/bin/env bash
# Builds the image that VMs of jobs boot (deploy/measured-boot-runner) with the local Docker. On a machine that is not amd64, Docker
# must be able to run amd64 containers (QEMU's binfmt_misc handlers).
# Usage: scripts/build-worker-image.sh aws|gcp <name>, for example: aws measured-boot-runner-1
# Writes the disk to target/worker-image/. For AWS, also describes the image in
# deploy/terraform/worker-image-aws/images/<name>.json, from which Terraform publishes it.
set -euo pipefail
cd "$(dirname "$0")/.."
cloud=${1:-} name=${2:-}
[[ $cloud =~ ^(aws|gcp)$ && $name =~ ^[a-z][a-z0-9-]*[a-z0-9]$ ]] || { echo "usage: $0 aws|gcp <name>" >&2; exit 1; }
out=target/worker-image
about=deploy/terraform/worker-image-aws/images/$name.json
# Every build has other measurements, so a published name must keep its image.
[[ $cloud = gcp || ! -e $about ]] || { echo "$about exists. Choose a new name, or delete it if that image was never published." >&2; exit 1; }
case $(docker version --format '{{.Server.Arch}}') in arm64) platform=linux/arm64 ;; *) platform=linux/amd64 ;; esac

commit=$(git describe --always --dirty --abbrev=12)
docker build -f deploy/measured-boot-runner/Dockerfile --build-arg "PLATFORM=$cloud" --build-arg "BUILDPLATFORM=$platform" \
  -t "measured-boot-runner-$cloud" .
mkdir -p "$out"
tmp=$(mktemp -d "$PWD/$out/build.XXXXXX"); trap 'rm -rf "$tmp"' EXIT
docker run --rm -v "$tmp:/out" -e "OWNER=$(id -u):$(id -g)" "measured-boot-runner-$cloud"
if [[ $cloud = gcp ]]; then
  mv "$tmp/disk.tar.gz" "$out/$name.tar.gz"
  mv "$tmp/secure-boot.der" "$out/$name.der"
  echo "Built $out/$name.tar.gz and its Secure Boot certificate $out/$name.der"
  exit
fi
mv "$tmp/disk.vmdk" "$out/$name.vmdk"
# PCR13 (system extensions) stays at zero like PCR12 (changes to the command line, credentials).
jq --arg disk "$(sha256sum "$out/$name.vmdk" | cut -d' ' -f1)" --arg commit "$commit" \
  '{description: "Runs the script in the user data, after measuring it into PCR 8 of the NitroTPM. General purpose, no credentials. https://github.com/ellmender/ellmender/tree/master/deploy/measured-boot-runner", commit: $commit, disk_sha256: $disk, pcrs: {"4": .Measurements.PCR4, "12": .Measurements.PCR12, "13": ("0" * 96)}}' \
  "$tmp/measurements.json" > "$tmp/about.json"
mv "$tmp/about.json" "$about"
echo "Built $out/$name.vmdk, described in $about"
