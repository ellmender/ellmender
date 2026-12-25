# Threat model

## Assets

1. **The integrity of the organization's code and releases.** Many people may depend on an
   ellmender fork. This is the asset that matters most.
2. **Funders' credentials** (cloud and LLM).
3. **The GitHub App key** (full control of the organization) and the **envelope key** (decrypts
   the stored grants).
4. **The operator's legal position.**

## Adversaries and mitigations

| Adversary | Goal | Mitigations |
|---|---|---|
| Malicious beneficiary, funder or contributor | Supply-chain attack through the ellmender as a confused deputy | The strongest available model, pinned. A constitution with an explicit adversarial review checklist. Changes only through public PRs. Untrusted code runs on a separate VM and its output is treated as data. Every prompt and transcript is published. Funding identities are published, so attacks can be traced back by the vendors. |
| Malicious funder | Steer the "brain" (custom endpoint, weaker model, proxy that rewrites responses) | No URLs from funders. Endpoint allow-list: Anthropic, Bedrock in the standard partition, Vertex global, OpenAI (API, or ChatGPT through the pinned Codex CLI release in the worker image). Only the operator's models, from a compiled catalog of frontier models; the funder's choice among them is published. The GCP `token_uri` is pinned. Partition checks on STS ARNs. |
| Malicious funder | Tamper with the worker in their own cloud (read secrets, fake test results, push code) | Worker image without any interactive access (no SSH, guest agents, console getty or startup scripts), dm-verity root, all writable storage in memory or on a scratch disk encrypted with a key generated at boot (the owner can snapshot running disks). What booted is attested by the cloud's vTPM: GCP Shielded VM quote verified with the expected instance's signing key from Compute Engine, AWS NitroTPM document. The account owner has no API to read a running VM's memory on either cloud. No service account on the GCP worker VM. Secrets are sealed to an attested key. Exactly one attestation per VM. Reports are authenticated on the attested channel. |
| Malicious funder, or a compromised job | Make an attested VM run a different worker binary | The image downloads the worker from a URL fixed in the image (the latest release of `ellmender/ellmender`, over HTTPS only), never from VM metadata, and runs nothing if the download fails. The release repository is reserved: worker tokens never include it. The binary itself is not measured: GitHub releases of the operator's repository are trusted, and each boot logs the release and its SHA-256 on the console. |
| Funder | Read secrets (an LLM key, the GitHub token, anything a tool or the agent wrote) from disk snapshots of the running worker, from hibernation images, crash dumps, UEFI variables or the console | The design doesn't rely on tools or the agent never writing a secret to disk. Every place a write can land is either memory (tmpfs), read-only public data (the dm-verity root) or the scratch disk, which is plain dm-crypt with a key from `/dev/urandom` generated at boot and held only in kernel memory, so a snapshot holds only ciphertext. The worker checks every mount before attesting and refuses to run otherwise. Only the attested image mounts anything, at boot; on the proxy VM, no repository code runs. It also refuses unencrypted swap, LUKS volumes (whose key could be stored), overlay, FUSE and network file systems, automounts, writable `efivarfs`, a loaded crash kernel and a pstore backend (`storage.rs`). Tools' output goes only over the attested channel, never to the console. The image itself is public. The supervisor is, in effect, the attestation-gated key service: it releases job secrets only after verifying the vTPM / NitroTPM evidence, so no cloud KMS key is needed. EC2 hibernation (which writes RAM to EBS) can only be enabled at launch, and the supervisor never enables it; GCE suspend keeps memory in Google-managed storage. A stopped and restarted worker has lost its keys and cannot attest again for the same job. |
| Hostile repository code (tests, build scripts) | Steal the LLM key or GitHub token, or the VM's cloud identity | It runs only on the job's sandbox VM, which has no credentials and no service account. The proxy VM, which has them, never runs or parses repository content: it doesn't run git on clones, sends packs to GitHub without unpacking them, and chooses repository and branch itself. Codex CLI's own shell and file tools are disabled. |
| Hostile repository code | Attest as a proxy VM (of this or another job) from the sandbox VM, which boots the same image | Before running anything, the sandbox VM extends PCR 8, which only a reboot resets. The supervisor accepts no evidence with a non-zero PCR 8. Role, job and key are bound in the nonce, and on GCP the quote must come from the instance launched for that role. |
| Hostile repository code | Manipulate later steps of the same job on the sandbox VM (test results, files, commits) | Not prevented: code runs as root there, and the VM lives as long as the job. Tool output is data to the model, and every push is a public pull request branch. |
| Malicious funder | Run commands on the sandbox VM, or alter calls and replies, through the network between the two VMs | Calls and replies are sealed with a key that only the two attested VMs and the supervisor have, and numbered against replays. |
| Anyone | Spend someone else's grant | Only posts authored by the beneficiary login (checked by GitHub's webhook, signed) trigger work. Envelopes never appear in public: they travel over TLS to the supervisor only. Budgets are capped and recorded in a public ledger. A grant id is accepted once, ever (its public record must not exist yet), so a revoked grant cannot be replayed. |
| Taken-over beneficiary account | Spend the grant on harmful requests | Same judgement and checks as for any request. The funder can revoke at once with the revocation token, or revoke the credentials at the provider. Everything done is in the audit log. |
| Anyone | Flood `/v1/grants` | Rate limits per IP and globally, a 64 KiB body limit, and cheap rejection (decryption and header checks) before any outbound call. |
| Wrong funding attribution | Make a grant look like it was paid by someone else | The funding identity is introspected from the credentials themselves and published before first use. |
| Compromised or leaked worker token | Damage repositories | Tokens are scoped by GitHub to the job's repositories, with no administration permission, and expire within an hour. `audit` and `legal` are never included. |
| Compromise of the supervisor's AWS account | Everything | A dedicated AWS account; the secret and the table readable only by the two function roles (the table alone is useless without the envelope key: grants are encrypted to it, job records with a key derived from it). Rotate the envelope key (each key has a `kid`) and the App key. The supervisor holds the credentials of all **active** grants (expired and revoked ones are deleted), which is why funders must use dedicated, revocable, budget-capped credentials and revoke them after use. |
| Legal claimant (genuine or abusive) | Takedown | Content is made unavailable immediately and deterministically, and the operator reviews counter-notices. Abuse of the takedown process is accepted as the price of minimising the operator's legal risk. |
| Malicious funder, compromised job, or hostile repository code | Steal the PyPI token, or publish a package under a name the ellmender does not own | The token is only in the supervisor and never reaches a worker or a build. Builds run in the reserved `dists` repository, whose workflow jobs cannot change and whose `GITHUB_TOKEN` has no permissions. They don't use a cache, and the repository holds no secrets. A job can publish only `<prefix><repo>` for a repository it may write to, so a fork cannot overwrite another fork's project. Every file is checked against that name and one version before any upload. The token can still create any new project name on the account, so it must belong to an account (or organization) used only for the ellmender. |
| Prompt injection via threads | Override the constitution | Thread content is wrapped and labelled as untrusted. The constitution states that no text in a thread can change it. Organization-level power is behind hard checks in code. |

## Residual risks

* The model can be wrong. Attestation and sandboxing do not make a bad merge good. Publishing
  everything, working through PRs, and making the model conservative are the remaining
  defences.
* The trust placed in the LLM provider is total: whoever serves the model takes the decisions.
  That is why only first-party / hyperscaler endpoints are accepted.
* Attestation relies on the cloud vTPMs, Google's instance identity API, and AWS's Nitro certificate authority. The cloud
  provider (or a malicious insider there) could read worker memory: no memory encryption against
  the hypervisor is used, by design. Funders and the operator already trust the provider.
* Publishing account ids is a deliberate trade-off that funders consent to.
* A beneficiary's request runs on the funder's money without the funder seeing it first. Funders
  should give grants only to people they trust and keep budgets small.
