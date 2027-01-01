#!/usr/bin/env bash
# Uploads a Google Cloud worker image that build-worker-image.sh built, as a private image, and boots it once without a
# job. Checks that it measures the boot script, that this starts the worker, with Codex CLI, and that the worker gets a
# quote. Compares the boot measurements with those in target/worker-image/<name>.json. The supervisor it calls does
# not exist, so it then powers off. Takes a few minutes and costs about a cent. The VM and the uploaded file
# are deleted at the end; the image stays. If it exists already, only boots it.
# Usage: scripts/test-gcp-worker-image.sh <name> <project> <worker URL> [<zone>]
set -euo pipefail
cd "$(dirname "$0")/.."
usage="usage: $0 <name> <project> <worker URL> [<zone>]"
name=${1:?$usage} project=${2:?$usage} worker=${3:?$usage} zone=${4:-us-central1-a}
about=target/worker-image/$name.json
[[ -e $about ]] || { echo "No $about: build or download the image first" >&2; exit 1; }
gc() { gcloud --quiet --project "$project" "$@"; }
vm=$name-test-$RANDOM bucket=
cleanup() {
  rm -f "${script:-}"
  gc compute instances delete "$vm" --zone "$zone" > /dev/null 2>&1 && echo "Deleted the VM $vm." || true
  [[ -z $bucket ]] || gc storage rm -r "gs://$bucket" > /dev/null 2>&1 || echo "Delete the bucket $bucket by hand." >&2
}
trap cleanup EXIT

# The boot script, as the supervisor makes it (crates/core/src/compute.rs).
script=$(mktemp)
sha256=$(curl -fsSL "$worker" | sha256sum | cut -d ' ' -f 1)
sed "s|@WORKER_URL@|$worker|; s|@WORKER_SHA256@|$sha256|" crates/core/src/worker-boot.sh > "$script"
event=$(sha256sum < "$script" | cut -d ' ' -f 1)
pcr8=$({ head -c 32 /dev/zero; xxd -r -p <<< "$event"; } | sha256sum | cut -d ' ' -f 1)

if ! gc compute images describe "$name" > /dev/null 2>&1; then
  bucket=$project-image-upload-$RANDOM
  gc storage buckets create "gs://$bucket" --location "${zone%-*}" --uniform-bucket-level-access --public-access-prevention > /dev/null
  gc storage cp "target/worker-image/$name.tar.gz" "gs://$bucket/"
  gc compute images create "$name" --source-uri "gs://$bucket/$name.tar.gz" --guest-os-features UEFI_COMPATIBLE \
    --signature-database-file "target/worker-image/$name.der" --storage-location us > /dev/null
  echo "Created the image $name."
fi

# As the supervisor launches workers. ".invalid" never resolves.
gc compute instances create "$vm" --zone "$zone" --machine-type e2-small --image "$name" --boot-disk-size 20 \
  --create-disk device-name=ellmender-scratch,size=10,type=pd-balanced,auto-delete=yes \
  --shielded-secure-boot --shielded-vtpm --shielded-integrity-monitoring --no-service-account --no-scopes \
  --max-run-duration 20m --instance-termination-action DELETE \
  --metadata "ellmender-job-id=image-test,ellmender-supervisor-url=https://supervisor.invalid,ellmender-role=proxy,ellmender-codex=yes" \
  --metadata-from-file "measured-boot-script=$script" > /dev/null
echo "Started $vm. Waiting for its console output."
console=
for _ in $(seq 40); do
  sleep 8
  latest=$(gc compute instances get-serial-port-output "$vm" --zone "$zone" 2> /dev/null) || continue
  # Empty once the VM has stopped: keep what there was before.
  [[ ${#latest} -lt ${#console} ]] || console=$latest
  [[ $console == *"attesting as proxy"* || $console == *"reboot: Power down"* ]] && break
done
line=$(grep -o 'attesting as proxy with .*' <<< "$console" | head -n 1) || { tail -n 60 <<< "$console"; echo "FAILED: the worker did not get a quote." >&2; exit 1; }
grep -o 'measured script:.*' <<< "$console" | head -n 1
echo "$line"
[[ $line == *"PCR8=$pcr8"* ]] || { echo "FAILED: PCR8 should be $pcr8" >&2; exit 1; }
for pcr in 4 12 13; do
  want=$(jq -r --arg pcr "$pcr" '.pcrs[$pcr]' "$about")
  got=$(sed -nE "s/.*[^0-9]$pcr *: *0x([0-9A-Fa-f]{64})([^0-9A-Fa-f].*)?$/\1/p" <<< "$console" | head -n 1 | tr A-F a-f)
  [[ $got == "$want" ]] || { echo "FAILED: PCR$pcr is '$got', expected $want" >&2; exit 1; }
done
echo "OK: the image boots, has the expected measurements, measures the boot script, and the worker gets a quote."
