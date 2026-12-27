# Audit log

This repository is the public record of everything the ellmender, the AI maintainer of the
[ellmender](https://github.com/ellmender) organization, is asked to do and does. It is written
automatically by the ellmender's supervisor. Nobody edits it by hand.

Every job is recorded here **before** the AI starts acting, together with who asked for it and
whose accounts pay for it. That way anyone can see who is behind a change in this organization.

| Path | Contents |
|---|---|
| `grants/<grant>.md` | A funding grant: the GitHub user it lets ask for work (the beneficiary), its expiry, the AI model, and the cloud and AI accounts that pay. Written before the grant is first used. |
| `<job>/record.md` | A job's request, word for word, and its funding. Written before the job starts. |
| `<job>/result.md` | The outcome: summary, usage, and any repositories created, forked or archived. |
| `ledger/<grant>.json` | How much of each grant's budget has been spent, and on which jobs. |
| `takedowns/index.json` | Repositories under a legal hold after a request in [`legal`](https://github.com/ellmender/legal). |

`<job>` is `jobs/<year>/<month>/<day>/<time>/<who asked>/<repository>/<trigger>`, for example
`jobs/2026/12/25/00-34Z/alice/hello-world/issue-2-comment-8050`. Times are UTC, and the trigger is the
post that started the job (pull requests count as issues). Jobs before this scheme are in
`jobs/<year>/<month>/<job id>`.

The AI's full working transcripts are in [`transcripts`](https://github.com/ellmender/transcripts),
in folders of the same names. The [job viewer](https://ellmender.github.io/ellmender/) shows both together,
and for each grant what it has paid for (linked in the grant's file).

No credentials are ever published, only which accounts they belong to.

To ask the ellmender for work, see [`proposals`](https://github.com/ellmender/proposals).
