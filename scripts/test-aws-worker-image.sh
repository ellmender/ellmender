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
# As the supervisor launches workers, with a blank scratch disk like theirs. ".invalid" never resolves.
instance=$(aws ec2 run-instances --image-id "$ami" --instance-type "$type" \
  --instance-initiated-shutdown-behavior stop --metadata-options HttpTokens=required \
  --block-device-mappings 'DeviceName=/dev/sdb,Ebs={VolumeSize=10,VolumeType=gp3,DeleteOnTermination=true}' \
  --user-data '{"job_id":"image-test","supervisor_url":"https://supervisor.invalid","role":"proxy","worker_url":"'"$worker"'"}' \
  --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=$name-test}]" \
  --query 'Instances[0].InstanceId' --output text)
trap 'aws ec2 terminate-instances --instance-ids "$instance" > /dev/null && echo "Terminated $instance."' EXIT
echo "Started $instance ($type) from $ami in $AWS_REGION. Waiting for its console output."

# The worker calls the supervisor once it has its attestation document from NitroTPM.
attested=supervisor.invalid/v1/worker/hello
console=
for _ in $(seq 40); do
  sleep 15
  console=$(aws ec2 get-console-output --latest --instance-id "$instance" --query Output --output text 2>/dev/null) || continue
  [[ $console == *"$attested"* || $console == *"reboot: Power down"* ]] && break
done
[[ $console == *"$attested"* ]] || { grep "start-worker" <<< "$console" || tail -n 60 <<< "$console"; echo "FAILED: the worker did not get an attestation document." >&2; exit 1; }

# tpm2_pcrread prints "  4 : 0xABC…", which the journal prefixes.
for pcr in 4 12 13; do
  want=$(jq -r --arg pcr "$pcr" '.pcrs[$pcr]' "$about")
  got=$(sed -nE "s/.*[^0-9]$pcr *: *0x([0-9A-Fa-f]{96}).*/\1/p" <<< "$console" | head -n 1 | tr A-F a-f)
  [[ $got == "$want" ]] || { echo "$console" | tail -n 60; echo "FAILED: PCR$pcr is '$got', expected $want" >&2; exit 1; }
done
grep -o 'worker program:.*' <<< "$console" | head -n 1
echo "OK: the image boots, attests with NitroTPM, and has the expected measurements."
