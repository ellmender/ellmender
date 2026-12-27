# Worker images (AWS attestable AMI, GCE Shielded VM image)

Each job runs on two VMs, a proxy and a sandbox (docs/ARCHITECTURE.md), booted from the same image.
Workers run on ordinary VMs in the funder's cloud account, booted from a published image whose
boot measurements are attested by the cloud's virtual TPM:

| | AWS | GCP |
|---|---|---|
| VM | EC2 instance with NitroTPM | Shielded VM (Secure Boot, vTPM) |
| Evidence | NitroTPM attestation document (`nitro-tpm-attest`), COSE_Sign1 signed by the Nitro hypervisor | TPM2 quote (`tpm2_quote`) signed by the vTPM key returned by Compute Engine for the expected instance |
| Verifier | `attest::verify_nitrotpm_document` | `vtpm::verify_gce` |
| Root of trust | AWS Nitro Root-G1 (built in) | Authenticated Compute Engine Shielded Instance Identity API |
| Supervisor config | `worker.aws_amis`, `aws_attestation` | `worker.gcp_image`, `gcp_attestation` |

Both trust the cloud provider, not the funder. Neither encrypts memory against the hypervisor;
the protection against the funder (the account owner) comes from the image itself, so the
requirements below are what the security rests on.

## One recipe, two outputs

Build one image description (for example with mkosi, NixOS or KIWI) for both clouds. Per cloud
only the platform file and the attestation tool differ. The image must:

* boot in UEFI mode from a **unified kernel image** (UKI: kernel, initrd and command line in one
  signed PE binary) whose command line carries the dm-verity root hash. The firmware measures the
  UKI into PCR4, so PCR4 pins kernel, initrd, command line and, through dm-verity, the whole root
  filesystem. With systemd-stub, PCR11 does the same.
* **leave PCR 8 at zero**: the sandbox VM extends it to give up attesting (`attest::TAINT_PCR`).
* **not rely on PCR7 alone**. On GCE the default Secure Boot database trusts Microsoft-signed
  shims, so PCR7 says little about what booted. On AWS, PCR7 is enough only with a custom
  Secure Boot database that contains just the release signing key.
* have a read-only root filesystem with `start-worker` (this directory) as
  `/usr/lib/ellmender/start-worker`, `curl`, `git`, `unshare` (util-linux), `tpm2_pcrextend`
  (tpm2-tools) and the toolchains the maintained projects need, plus
  * AWS: `/usr/bin/nitro-tpm-attest` (package `aws-nitro-tpm-tools`),
  * GCP: `ellmender-gcp-quote`, built from `gcp-attest/` using Google’s go-tpm-tools,
* contain `/usr/lib/ellmender/platform.env` with `ELLMENDER_PLATFORM=aws-nitro-tpm` or
  `ELLMENDER_PLATFORM=gcp-shielded-vm`, and enable `ellmender-worker.service` (this directory),
* provide **no interactive access**: no sshd, no guest agents (no SSM agent, no EC2 Instance
  Connect, no Google guest agent or OS Login), no getty on any console, no cloud-init /
  startup-script handling. Instance metadata and user data are read only by the worker, as boot
  information (job id, supervisor URL and role),
* make **every writable location** either memory or the encrypted scratch disk. The funder can
  snapshot every disk of the running VM, and tools and the agent may write anything anywhere, so
  this is not left to them. The worker checks it (`crates/worker/src/storage.rs`) once,
  before it attests. Nothing may mount anything later: no automount, no udisks, no handling of
  hot-plugged disks:
  * root: read-only, on the dm-verity device (`CRYPT-VERITY-…`), e.g. erofs or a read-only ext4;
  * `/var` and `/tmp`: tmpfs (`systemd.volatile=state` on the kernel command line, and `fstab`).
    `systemd.volatile=overlay` is refused, because the checker cannot see where overlay writes
    go;
  * `/var/lib/ellmender` (the work directory): the scratch disk that the supervisor attaches to
    every worker (`worker.scratch_disk_gb`), opened as **plain dm-crypt with `/dev/urandom` as
    key file** and formatted on every boot (`crypttab.gcp`, `crypttab.aws`, `fstab`). Plain mode
    has no header or key slots, so the key exists only in kernel memory and is lost when the VM
    stops; a snapshot holds only ciphertext. The worker refuses LUKS volumes, because a LUKS
    key can be stored;
  * the EFI system partition is not mounted, and there is no automount;
  * `efivarfs` is read-only or not mounted (AWS lets the account owner download the UEFI
    variables);
  * swap: none, or only on plain dm-crypt with a random key;
  * no crash kernel (`crashkernel=` absent) and no pstore backend
    (`module_blacklist=efi_pstore`), because both write memory or kernel
    logs to storage that outlives the VM.

  dm-crypt here gives confidentiality, not integrity. The funder could detach the disk and change
  ciphertext, but that only corrupts data (XTS turns any change into random garbage); it cannot
  read anything.

Builds must be reproducible. Publish the recipe, the reference measurements and the image ids.

## AWS

Register the AMI with `--tpm-support v2.0 --boot-mode uefi`, copy it to the supported regions and
make it public. Starting points: the NixOS builder in
[aws/nitrotpm-attestation-samples](https://github.com/aws/nitrotpm-attestation-samples) or the
Amazon Linux 2023 KIWI description.

```toml
[worker.aws_amis]
"us-east-1" = "ami-0123456789abcdef0"

[aws_attestation]
reference_measurements = [ { "4" = "<sha384 hex>", "12" = "<sha384 hex>" } ]
```

## GCP

### The worker binary

The image does not contain the worker. At every boot, `start-worker` downloads the binary of the
latest release of `ellmender/ellmender` (built by `.github/workflows/worker-release.yml` when a
`worker-v*` tag is pushed) into memory, logs its release URL and SHA-256 on the console, and runs
it. A new worker is therefore deployed by publishing a release; the image only needs rebuilding
for changes to the OS, the attestation helper or Codex CLI. The URL is fixed in the image so that
the funder, who controls the VM's metadata, cannot choose what an attested VM runs, and the
release repository is reserved (`source_repo`), so no job can publish a worker. Attestation
proves that the image booted; the image trusts GitHub's release for the binary.

### Prototype with Codex

On an amd64 Docker builder, run these from the repository root:

```sh
docker build -f deploy/worker-image/gcp.Dockerfile -t ellmender-worker-image-builder .
mkdir -p worker-artifacts
docker run --rm -v "$(pwd)/worker-artifacts:/out" ellmender-worker-image-builder
```

The output is a private image archive (`worker-disk.tar.gz`) and the public certificate
(`secure-boot.der`) for its signed unified kernel image. Upload the archive to a private
Cloud Storage location and register it with `gcloud compute images create`, using
`--source-uri`, `--guest-os-features=UEFI_COMPATIBLE`, and
`--signature-database-file=secure-boot.der`. Each prototype build generates its own signing
key and root hash. Validate the boot with Secure Boot enabled and a blank disk named
`ellmender-scratch` before using it. The image includes the Codex binary and contains no
authentication files. The kernel command line disables EFI runtime services to keep firmware
variables unwritable, and disables automatic GPT mounts and Debian's `binfmt_misc` automount.

New workers use the vTPM signing-key template at `0x01c10001`. The supervisor
retrieves the matching public key for the job's project, zone, and instance name
through `getShieldedInstanceIdentity`. The sponsor's launcher account needs
`compute.instances.getShieldedInstanceIdentity` alongside its existing VM permissions.
The supervisor checks the quote signature, job nonce, and an approved PCR4 or PCR11
measurement before sending any job credentials. Older certificate-bearing workers
continue to require the configured Google vTPM CA fingerprints.

Create the image from the raw disk with `--guest-os-features=UEFI_COMPATIBLE`. Make it usable by
everyone (`roles/compute.imageUser` for `allAuthenticatedUsers`), so that funders' projects can
boot it:

```sh
gcloud compute images add-iam-policy-binding <image> --project <project> \
  --member=allAuthenticatedUsers --role=roles/compute.imageUser
```

Every new image needs this. For the main instance, Terraform does it (`deploy/terraform/ellmender`): it copies the
image into the operator's project and makes the copy public. The publisher pays only for storing it (about $0.03 a month): Google charges no
network fees for creating disks or images from an image. Any machine type that supports Shielded VM works, including small and cheap ones (e2).

```toml
[worker]
gcp_image = "projects/ellmender-releases/global/images/ellmender-worker-1-0-0"
gcp_machine_type = "e2-standard-4"
gcp_proxy_machine_type = "e2-small"
scratch_disk_gb = 100   # encrypted scratch disk of the sandbox VM (AWS: gp3, GCP: pd-balanced)

[gcp_attestation]
reference_measurements = [ { "4" = "<sha256 hex>" } ]
```

To get the reference measurements, boot the exact signed image once and read the quoted
SHA-256 PCRs from the worker's `attesting as proxy with SHA-256 PCR4=… PCR7=… PCR8=… PCR11=…` line on the serial
console (it is logged before the supervisor checks the quote, so a boot without a job works). Compare the readings with the boot measurements of the release artifact
before pinning them in the supervisor configuration.
