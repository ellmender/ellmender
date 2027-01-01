#!/bin/sh
# Boots a VM of an ellmender job (https://github.com/ellmender/ellmender). The image (deploy/measured-boot-runner)
# measures this script into PCR 8 before it runs it, and the supervisor sends a job only to a VM that ran exactly this.
#
# The parameters in the metadata are not measured, and whoever pays for the VM can change them. The worker's evidence
# names all that matter: with a wrong one, the supervisor does not accept it.
set -eu
worker_url='@WORKER_URL@'
worker_sha256='@WORKER_SHA256@'
codex_url=https://registry.npmjs.org/@openai/codex/-/codex-0.179.0-linux-x64.tgz
codex_sha512=e3edec707b872f22e4c2f7ae20489f4ef05e349abe3fae98d52fdefdbe83849d3b7a0a1bb34ca37cba83b7878b82b287a868e364e6463c2ec3e84c6519604ca8

metadata() {
  curl -fsS --noproxy '*' --retry 5 --retry-all-errors --connect-timeout 5 --max-time 30 "$@"
}
parameter() {
  case "$MEASURED_BOOT_PLATFORM" in
    gcp) metadata -H 'Metadata-Flavor: Google' "http://metadata.google.internal/computeMetadata/v1/instance/attributes/ellmender-$1" ;;
    aws) metadata -H "X-aws-ec2-metadata-token: $token" "http://169.254.169.254/latest/meta-data/tags/instance/ellmender-$1" ;;
  esac
}
download() { # file, URL
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 --globoff -fsSL --max-filesize 400000000 \
    --retry 5 --retry-all-errors --connect-timeout 20 --max-time 300 -o "$1" "$2"
}
case "$MEASURED_BOOT_PLATFORM" in
  gcp) export ELLMENDER_PLATFORM=gcp-shielded-vm ;;
  aws)
    export ELLMENDER_PLATFORM=aws-nitro-tpm
    token=$(metadata -X PUT -H 'X-aws-ec2-metadata-token-ttl-seconds: 300' http://169.254.169.254/latest/api/token)
    ;;
  *) echo "unknown platform" >&2; exit 1 ;;
esac
ELLMENDER_JOB_ID=$(parameter job-id)
ELLMENDER_SUPERVISOR_URL=$(parameter supervisor-url)
ELLMENDER_ROLE=$(parameter role)
codex=$(parameter codex)
export ELLMENDER_JOB_ID ELLMENDER_SUPERVISOR_URL ELLMENDER_ROLE RUST_LOG=info

# In memory, where nobody can change it after the check.
bin=/run/ellmender-worker
download "$bin" "$worker_url"
echo "$worker_sha256  $bin" | sha256sum -c --quiet
chmod 0700 "$bin"

# The scratch disk: the one without partitions. Plain dm-crypt with a key that exists only in this kernel's memory, so
# snapshots of the disk are unreadable. The worker checks all mounts before it attests (crates/worker/src/storage.rs).
scratch_disk() {
  for d in /sys/block/sd* /sys/block/nvme*; do
    name=${d##*/}
    [ -b "/dev/$name" ] || continue
    set -- "$d/$name"*
    [ -e "$1" ] || { echo "/dev/$name"; return; }
  done
}
for _ in $(seq 30); do
  udevadm settle
  disk=$(scratch_disk)
  [ -z "$disk" ] || break
  sleep 2
done
[ -n "$disk" ] || { echo "no scratch disk" >&2; exit 1; }
cryptsetup open --batch-mode --type plain --cipher aes-xts-plain64 --key-size 512 --sector-size 4096 \
  --key-file /dev/urandom "$disk" scratch
mkfs.ext4 -q /dev/mapper/scratch
scratch=/run/ellmender-scratch
mkdir -p "$scratch"
mount -o rw,nosuid,nodev,noatime /dev/mapper/scratch "$scratch"

# Codex CLI, for jobs that use it. It is too big for memory, and dm-crypt does not notice changes to the disk, but
# dm-verity does.
if [ "$codex" = yes ]; then
  tmp=$scratch/codex
  mkdir -p "$tmp/root" /run/codex
  download "$tmp/codex.tgz" "$codex_url"
  echo "$codex_sha512  $tmp/codex.tgz" | sha512sum -c --quiet
  tar -xzf "$tmp/codex.tgz" -C "$tmp/root" --strip-components=3 --no-same-owner package/vendor/x86_64-unknown-linux-musl
  mkfs.ext4 -q -O '^has_journal' -d "$tmp/root" "$tmp/codex.img" 1G
  root_hash=$(veritysetup format "$tmp/codex.img" "$tmp/codex.verity" | sed -n 's/^Root hash:[[:space:]]*//p')
  veritysetup open "$tmp/codex.img" codex "$tmp/codex.verity" "$root_hash"
  mount -o ro,nosuid,nodev /dev/mapper/codex /run/codex
  rm -rf "${tmp:?}/root" "${tmp:?}/codex.tgz"
fi

# The supervisor ends jobs long before. This is for a VM that it cannot reach: the image powers off when we are done.
exec timeout --kill-after=60 6h "$bin" --workdir "$scratch/work"
