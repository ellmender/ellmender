# F68 — Funding page /fund/ can be framed by other sites: no frame-ancestors or X-Frame-Options header

- Severity: LOW
- Confidence: low
- Category: Improper Restriction of Rendered UI Layers or Frames
- Fingerprint: `v3:92c14b5fc7ef102f8cd0c24caeebe3ea72e93ff2f6be1dc42adf2f27422b6af4`

**Impact.** UI redress on the funder's own actions: an unintended grant with the funder's own credentials, or revocation of the funder's grant.

**Where.** `crates/supervisor/src/main.rs:333` in `router` — CWE-1021

**What.** Source: any third-party site can embed the page. Sink: the /fund/ route at line 333 returns the HTML with no framing header, and no response-header layer is applied to the funding router (grep of crates/supervisor/src and crates/core/src found no X-Frame-Options, frame-ancestors or header layer). The only protection is the meta CSP at site/index.html:9, and browsers ignore frame-ancestors delivered in a meta tag. Harm needs the victim's signed-in state inside the framed context. In browsers that partition sessionStorage by top-level site, the framed page starts signed out, which limits the attack. Where storage is shared, an overlay could get a signed-in funder to click Revoke (native confirm still appears) or to submit a grant with credentials they typed themselves. I could not verify browser partitioning behaviour or whether a GitHub Pages copy of the page sends framing headers; the repo does not show either.

**Exploit scenario.** A malicious page frames `https://<supervisor>/fund/?beneficiary=<attacker>&starting_point=<thread>` over a decoy UI. In a browser with shared sessionStorage the victim sees their signed-in form, types their own provider key and clicks Submit under the overlay, which funds the attacker's beneficiary. Alternatively the victim is tricked into revoking one of their own grants.

**Preconditions.**

- Victim is signed in on the page in a browser that shares sessionStorage with the framing site.
- Victim is induced to interact with the overlay and, for a grant, to type credentials.

**Fix (not verified).** Send 'Content-Security-Policy: frame-ancestors 'none'' (or 'X-Frame-Options: DENY') as an HTTP response header on /fund/ and the other funding routes; apply the same on any Pages host.

**Verification.** 2 of 3 verifiers confirmed the flaw.

**Code.**

```
.route("/fund/", get(move || async move { axum::response::Html(funding_html) }))
```
