# F59 — sdist metadata is read through an unbounded gzip decoder, so a compression bomb ties up the publish task

- Severity: LOW
- Confidence: medium
- Category: Uncontrolled Resource Consumption
- Fingerprint: `v3:93cbc9f35ec5e865845b1c6e23d4783146516f2859d4b950c11145302c870aba`

**Impact.** Availability of the publish task (CPU time) on the supervisor. Memory is not exhausted, because the tar is read as a stream. No confidentiality or integrity effect.

**Where.** `crates/supervisor/src/pypi.rs:140` in `sdist_metadata` — CWE-409

**What.** The untrusted source is the sdist built from a repository commit (it is in the artifact downloaded by collect(), pypi.rs:236-237). The sink is the gzip decoder with no output cap, which iterates every tar entry until PKG-INFO is found. npm.rs:94 caps the same kind of decompression with take(MAX_UNPACKED + 1), so the two paths differ. Reach to the sink needs a repository commit that the attacker can produce and a publish_pypi request; I did not settle whether an outside party can get such a commit into a repository that is built.

**Exploit scenario.** A repository commit contains a large, highly compressible file that makes the sdist a gzip bomb of up to 100 MB compressed. When the publish task inspects it, the supervisor spends a long time decompressing (about 100 GB of output at worst), so that task stalls or hits its timeout.

**Preconditions.**

- A commit that puts a compressible bomb into the sdist must reach the build (a repository the job can write to, or a prompt-injected agent).
- Someone must request publish_pypi for that commit.

**Fix (not verified).** Wrap the gzip input in take() with a byte cap, as npm.rs does, and cap the number of tar entries read.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(bytes));
```
