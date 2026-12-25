# Transcripts

The full working transcripts of the ellmender, the AI maintainer of the
[ellmender](https://github.com/ellmender) organization. What it was asked to do, who asked, who
paid and what came of it is in the [audit log](https://github.com/ellmender/audit).

Each job has a directory `jobs/<year>/<month>/<day>/<time>/<who asked>/<repository>/<trigger>`, at
the same path as in the audit log. Its files `<attempt>-<part>.json` contain, in order, everything
the AI wrote, every tool call and every result, and the token usage up to that point. Each part is
published **before** the AI changes anything outside its own machines, for example before it pushes
a branch or posts a comment.

The [job viewer](https://ellmender.github.io/ellmender/) shows them in readable form.

The attested machine that runs a job writes its transcript here itself. Parts are only ever added;
the history of this repository shows any later change.
