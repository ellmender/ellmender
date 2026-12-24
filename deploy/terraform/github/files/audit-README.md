# Audit log

This repository is the public record of everything the ellmender, the AI maintainer of the
[ellmender](https://github.com/ellmender) organization, is asked to do and does. It is written
automatically by the ellmender's supervisor. Nobody edits it by hand.

Every job is recorded here **before** the AI starts acting, together with who asked for it and
whose accounts pay for it. That way anyone can see who is behind a change in this organization.

| Path | Contents |
|---|---|
| `grants/<grant>.md` | A funding grant: the GitHub user it lets ask for work (the beneficiary), its expiry, the AI model, and the cloud and AI accounts that pay. Written before the grant is first used. |
| `jobs/<year>/<month>/<job>/record.md` | A job's request, word for word, and its funding. Written before the job starts. |
| `jobs/<year>/<month>/<job>/transcript-N.json` | The AI's working transcript and its token usage so far. Each part is published before the AI changes anything outside its VM. |
| `jobs/<year>/<month>/<job>/result.md` | The outcome: summary, usage, and any repositories created, forked or archived. |
| `ledger/<grant>.json` | How much of each grant's budget has been spent. |
| `takedowns/index.json` | Repositories under a legal hold after a request in [`legal`](https://github.com/ellmender/legal). |

No credentials are ever published, only which accounts they belong to.

To ask the ellmender for work, see [`proposals`](https://github.com/ellmender/proposals).
