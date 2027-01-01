# F58 — Worker service runs unconfined as root, so sandbox commands can write raw disks and enable swap on unencrypted storage

- Severity: LOW
- Confidence: medium
- Category: Improper Privilege Management
- Fingerprint: `v3:472b7c8964dcd546557a4b6fc9fe380e0302ee88ce34c29a4938cf550ed08557`

**Impact.** Sandbox-held data is persisted outside the VM on storage the funder can read, contrary to the image's stated storage invariant. The exposed secret is the sealed-channel key, which would let the funder read or forge proxy-sandbox frames. No LLM or GitHub credential is exposed.

**Where.** `deploy/worker-image/ellmender-worker.service:19` in `[Service] section (ExecStart)` — CWE-250

**What.** Untrusted source: repository code and model-chosen bash commands, executed by the sandbox server as root with no user namespace or device restriction (crates/worker/src/sandbox/server.rs:134-136, unshare --pid --fork --kill-child --mount-proc /bin/sh; server.rs:3-4 states commands run as root without further confinement). Sink: the unit grants the worker process full root with no User=, CapabilityBoundingSet=, DevicePolicy=, or NoNewPrivileges= (the whole \[Service] section has none of these). Root can therefore open and write the boot disk device (/dev/sda, which the funder can snapshot) and can mkswap/swapon a raw partition, so sandbox memory can be swapped to unencrypted storage. The README (lines 43-47) says every writable location is memory or the encrypted scratch disk, that tools may write anywhere so this is not left to them, and that nothing may mount later. storage.rs (lines 106-127, 152-157) checks only mounts and swap at boot, not raw block-device writes or later swapon. Steps I could not settle: I did not run anything, so I did not confirm the guest's device nodes or swap behaviour on a live VM. Gain is limited: the sandbox holds no credentials, only the sealed-channel key (SandboxSpec) and public repository content, and the proxy never runs repository code, so the proxy's secrets are not reachable this way.

**Exploit scenario.** A beneficiary's repository code, run through a sandbox bash call, runs dd against /dev/sda or mkswap and swapon on a raw partition. Sandbox data, including the sealed-channel key, is then persisted to a disk that the funder can snapshot and read after the job.

**Preconditions.**

- A funded job whose beneficiary's repository is cloned and run in the sandbox VM
- The funder later reads a snapshot of the sandbox's boot or other raw disk

**Fix (not verified).** Confine the root sandbox process in the unit or the worker: a DevicePolicy that allows only the device nodes tools need, a CapabilityBoundingSet without CAP_SYS_RAWIO and, where possible, without CAP_SYS_ADMIN for the sandbox role, and NoNewPrivileges. Alternatively run tool commands inside a user namespace whose root has no access to host block devices. Document that the invariant is enforced by this confinement, not only by the boot-time storage check.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
ExecStart=/usr/lib/ellmender/start-worker --workdir /var/lib/ellmender/work
```
