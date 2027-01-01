#!/usr/bin/env bash
# Boots a published AWS worker image once, without a job. Checks that the worker gets an
# attestation document from NitroTPM, and compares the boot measurements it prints on the
# console with those in deploy/terraform/worker-image-aws/images/<name>.json. The supervisor it calls does not exist, so
# it then powers off. Takes a few minutes and costs about a cent. Needs credentials that may run
# instances, and a default VPC. The instance is terminated at the end.
# Usage: scripts/test-aws-worker-image.sh <name> <worker URL> [<instance type>] [<region>]
set -euo pipefail
cd "$(dirname "$0")/.."
usage="usage: $0 <name> <worker URL> [<instance type>] [<region>]"
name=${1:?$usage} worker=${2:?$usage}
export AWS_REGION=${4:-us-east-1} AWS_PAGER=
about=deploy/terraform/worker-image-aws/images/$name.json
ami=$(aws ec2 describe-images --owners self --filters "Name=name,Values=$name" --query 'Images[0].ImageId' --output text)
[[ $ami == ami-* ]] || { echo "No image $name in $AWS_REGION: run terraform apply in deploy/terraform/worker-image-aws" >&2; exit 1; }

type=${3:-m8i.large}
# The boot script, as the supervisor makes it (crates/core/src/compute.rs).
script=$(mktemp)
sha256=$(curl -fsSL "$worker" | sha256sum | cut -d ' ' -f 1)
sed "s|@WORKER_URL@|$worker|; s|@WORKER_SHA256@|$sha256|" crates/core/src/worker-boot.sh > "$script"
trap 'rm -f "$script"' EXIT
# As the supervisor launches workers, with a blank scratch disk like theirs. ".invalid" never resolves.
instance=$(aws ec2 run-instances --image-id "$ami" --instance-type "$type" \
  --instance-initiated-shutdown-behavior stop --metadata-options HttpTokens=required,InstanceMetadataTags=enabled \
  --block-device-mappings 'DeviceName=/dev/sdb,Ebs={VolumeSize=10,VolumeType=gp3,DeleteOnTermination=true}' \
  --user-data "file://$script" \
  --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=$name-test},{Key=ellmender-job-id,Value=image-test},{Key=ellmender-supervisor-url,Value=https://supervisor.invalid},{Key=ellmender-role,Value=proxy},{Key=ellmender-codex,Value=yes}]" \
  --query 'Instances[0].InstanceId' --output text)
trap 'rm -f "$script"; aws ec2 terminate-instances --instance-ids "$instance" > /dev/null && echo "Terminated $instance."' EXIT
echo "Started $instance ($type) from $ami in $AWS_REGION. Waiting for its console output."

# The worker calls the supervisor once it has its attestation document from NitroTPM.
attested=supervisor.invalid/v1/worker/hello
console=
for _ in $(seq 90); do
  sleep 5
  # Empty as soon as the instance has stopped: keep what there was before.
  latest=$(aws ec2 get-console-output --latest --instance-id "$instance" --query Output --output text) || continue
  [[ ${#latest} -lt ${#console} ]] || console=$latest
  [[ $(aws ec2 describe-instances --instance-ids "$instance" --query 'Reservations[0].Instances[0].State.Name' --output text) != stopped ]] || break
  [[ $console == *"$attested"* || $console == *"reboot: Power down"* ]] && break
done
[[ $console == *"$attested"* ]] || { tail -n 60 <<< "$console"; echo "FAILED: the worker did not get an attestation document." >&2; exit 1; }

# tpm2_pcrread prints "  4 : 0xABC…", which the journal prefixes.
pcr8=$({ head -c 48 /dev/zero; sha384sum < "$script" | cut -d ' ' -f 1 | xxd -r -p; } | sha384sum | cut -d ' ' -f 1)
for pcr in 4 8 12 13; do
  want=$(jq -r --arg pcr "$pcr" --arg pcr8 "$pcr8" '(.pcrs + {"8": $pcr8})[$pcr]' "$about")
  got=$(sed -nE "s/.*[^0-9]$pcr *: *0x([0-9A-Fa-f]{96}).*/\1/p" <<< "$console" | head -n 1 | tr A-F a-f)
  [[ $got == "$want" ]] || { echo "$console" | tail -n 60; echo "FAILED: PCR$pcr is '$got', expected $want" >&2; exit 1; }
done
grep -o 'measured script:.*' <<< "$console" | head -n 1
echo "OK: the image boots, attests with NitroTPM, and has the expected measurements."
