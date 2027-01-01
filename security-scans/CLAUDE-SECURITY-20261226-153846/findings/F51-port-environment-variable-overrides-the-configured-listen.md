# F51 — PORT environment variable overrides the configured listen address and binds all interfaces

- Severity: LOW
- Confidence: medium
- Category: Exposure of Resource to Wrong Sphere
- Fingerprint: `v3:50af32fb488e714641a48e98f66e7fa808405dffde83a0ef5ceab2722f2dd8be`

**Impact.** Exposure of the server-mode HTTP surface beyond the configured listen address. Limited on its own, because the routes are designed for public use.

**Where.** `crates/supervisor/src/main.rs:408` in `serve` — CWE-1327

**What.** Untrusted source: the process environment, which the operator controls. Sink: serve() replaces the configured listen address with 0.0.0.0:PORT whenever PORT is set (main.rs:407-410), so the listener is bound to all interfaces even when the operator configured 127.0.0.1 (supervisor.example.toml:4). The PORT value itself is not validated beyond string formatting. The impact is on the server-mode surface only, which covers the grant API, the funding page, the signed webhook and the worker API, and is intended to be public on Cloud Run and Lambda. I did not confirm an attacker-reachable path from PORT alone.

**Exploit scenario.** A server-mode operator whose environment sets PORT for another tool starts the supervisor, and it listens on every interface although supervisor.toml says 127.0.0.1. Routes that were meant to stay local become reachable from the network.

**Preconditions.**

- Server mode (serve subcommand)
- PORT environment variable set in the operator's environment

**Fix (not verified).** Apply PORT only when a Cloud Run marker is present (for example ELLMENDER_ROLE is set), or bind to the configured listen address unless an explicit override is set. Validate that PORT parses as a u16.

**Verification.** 2 of 3 verifiers confirmed the flaw.

**Code.**

```
Ok(port) => format!("0.0.0.0:{port}"),
```
