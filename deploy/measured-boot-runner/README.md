# measured-boot-runner

A VM image for Google Cloud and AWS that does one thing: it measures a script from the VM's metadata into the virtual TPM,
and then runs it. With the cloud's attestation, a VM can prove to others which image it booted and which script it ran, even
if they do not trust the owner of the cloud account.

It is general purpose, and anyone may use it. Nothing in it is specific to the ellmender, which uses it for the VMs of its jobs.

## Use

| | Google Cloud | AWS |
|---|---|---|
| Image | `projects/ellmender/global/images/measured-boot-runner-2` | the public AMI `measured-boot-runner-2` in us-east-1 |
| VM | any type that supports Shielded VM, with Secure Boot and vTPM | a type whose NitroTPM can attest: M7i, M8i and T8i do, T3 does not |
| Script | metadata attribute `measured-boot-script` (up to 256 KB) | user data (up to 16 KB) |
| Evidence | `gcp-tpm-quote <nonce>`: a TPM 2.0 quote, signed by the key that `getShieldedInstanceIdentity` returns | `nitro-tpm-attest`: a document signed by the Nitro hypervisor |
| PCR banks | SHA-256 | SHA-384 |

* The script runs as root, from `/run/measured-boot-runner/script`. Start it with `#!/bin/sh`. `MEASURED_BOOT_PLATFORM` is `gcp` or `aws`.
* When it ends, the VM powers off. The image sets no time limit. If you need one, set it in the script, for
  example with `timeout`, or with `maxRunDuration` on Google Cloud.
* The script's output goes to the console, which the owner of the account can read.
* To run something bigger, have the script download it **and check its hash**. Then the measurement of the script covers that too.
* Everything else in the metadata (other attributes, instance tags) is **not measured**. A script must treat it as input from a
  stranger.
* Only `/run` and `/tmp` are writable. If a tool needs `/var`, mount a tmpfs there.
* On board: `curl`, `git`, `tpm2-tools`, `cryptsetup`, `veritysetup`, `mkfs.ext4`, `bubblewrap`, and what comes with a small Debian.

## What a verifier checks

1. The signature of the evidence, up to the cloud's key, and a fresh nonce.
2. **PCR 4** is that of a published image. It covers the kernel, the initrd, the kernel command line and, through dm-verity, the
   whole root file system. **PCR 12 and 13** must be zero: systemd-stub measures additions to the command line,
   credentials and system extensions there, which the owner could put on a copy of the disk. PCR 7 alone is not enough: by default, Secure Boot on
   Google Cloud also accepts what Microsoft signed.
3. **PCR 8** is `H(0…0 ‖ H(script))`, with the hash `H` of the bank. The console shows the values.

The script can extend PCR 8 itself once it has its evidence. Then nothing that runs later in the VM can get the same evidence again.

Measurements of the published images: for AWS in [`images`](../terraform/worker-image-aws/images), for Google Cloud in the
`reference_measurements` of the [main instance](../terraform/ellmender/config.toml).
[Below](#where-a-published-image-comes-from) is how to check that they belong to this recipe. `measured-boot-runner-2` and older cannot be
checked: they were built by hand, and every build was different.

Both clouds' evidence says what booted, not that memory is encrypted: you trust the cloud provider, but not the owner of the account.

## What protects the VM from its owner

* No interactive access: no sshd, no guest agents (SSM agent, EC2 Instance Connect, Google's guest agent, OS Login), no getty on any
  console, no cloud-init or startup scripts, and no emergency shell in the initrd (`rd.shell=0 rd.emergency=poweroff`). The
  owner has the serial console, and can make the boot fail by damaging the root disk.
* The root file system is read-only, on dm-verity, `/var` included. `/tmp` and `/run` are in memory. Nothing is mounted automatically, neither the EFI
  system partition nor disks that are attached later, and there is no swap.
* No crash kernel and no pstore backend, which would write memory or kernel logs to storage that outlives the VM. EFI runtime services are
  off, because the owner of an AWS account can download UEFI variables.

The owner can snapshot every disk. A script that needs space must encrypt it with a key that it makes up, and must not rely on
disks to keep data unchanged: [`worker-boot.sh`](../../crates/core/src/worker-boot.sh) shows how, with plain dm-crypt and dm-verity.

## Where a published image comes from

You can check it in two ways, which complement each other.

**Build provenance: who built it, from what.** The GitHub workflow [`worker-image.yml`](../../.github/workflows/worker-image.yml) builds the
images when a tag `measured-boot-runner-<number>` is pushed, and publishes them as a release. GitHub signs for every file which workflow
built it from which commit, and records the signature in a public log:

```sh
tag=measured-boot-runner-3
gh release download $tag --repo ellmender/ellmender
gh attestation verify measured-boot-runner-gcp.json --repo ellmender/ellmender \
  --signer-workflow ellmender/ellmender/.github/workflows/worker-image.yml --source-ref refs/tags/$tag
```

The `.json` files matter most, because they contain the boot measurements. A running VM proves its PCR 4, 12 and 13, and the provenance
says which commit gives these values. So nobody has to trust whoever imported the disk into a cloud, or the image that the cloud lists.

**Reproducible builds: that the builder did nothing else.** The same commit gives the same measurements, and for AWS the
same files, byte for byte:

```sh
git checkout $tag && scripts/build-worker-image.sh gcp measured-boot-runner-gcp    # then compare the pcrs in target/worker-image/*.json with the release
```

The disk for Google Cloud differs in its signature, for which each build makes a key and deletes it. PCR 4 leaves the signature out. It covers the
kernel, the initrd and the command line, and that contains the dm-verity hash of the root file system.

The workflow itself builds each image on an amd64 and on an arm64 machine, and publishes nothing if these differ.

GitHub runs the builder, so the provenance alone means trusting GitHub. An attested VM as the builder would not help: its own image would have
to come from somewhere.

## Build and publish

```sh
scripts/build-worker-image.sh aws <name>     # or gcp; needs Docker. The result is in target/worker-image/
scripts/measured-boot-test.sh                # tests the scripts with a software TPM
```

`Dockerfile` and `build-disk.sh` build the image for either cloud; only the attestation tool, the disk drivers and the platform
file differ. Any change to them changes the measurements, and then the image needs a new name.

To stay reproducible, nothing in the build may depend on when or where it runs:

* `debian.sources` names one moment of snapshot.debian.org, and the `Dockerfile` pins the base images by digest, and `go.sum` the Go modules. **Updates, security updates included, come only by changing these**: the date in `debian.sources`, the same date as
  `SOURCE_DATE_EPOCH`, and the digests.
* `build-disk.sh` sets every timestamp, UUID, salt and file order.
* Only the signature for Google Cloud's Secure Boot differs. Nothing relies on it: PCR 4, 12 and 13 say what booted. AWS boots without it.

To publish, push the tag, and import the disks of the release:

**AWS:** [`deploy/terraform/worker-image-aws`](../terraform/worker-image-aws/main.tf) publishes the image from an AWS account used only
for that: it imports the disk, registers an AMI with UEFI and NitroTPM in each region, and makes it public. The steps are at the top of
`main.tf`. `terraform output -raw supervisor_config` prints the AMI ids and measurements for the supervisor's configuration.
`scripts/test-aws-worker-image.sh` compares the measurements with those of a real boot.

**Google Cloud:** the image is an archive (`.tar.gz`) with a certificate for Secure Boot (`.der`). `scripts/test-gcp-worker-image.sh` uploads the
image, boots it, and compares the measurements. For the main instance, Terraform (`deploy/terraform/ellmender`) copies the image into the
operator's project and makes the copy public (`roles/compute.imageUser` for `allAuthenticatedUsers`). The publisher pays only for storing the image, about $0.03 a month.

`measure-uki.py` computes the measurements during the build, as AWS's `nitro-tpm-pcr-compute` does. For Google
Cloud, they are those of a boot with Secure Boot on; without it, PCR 4 differs.
