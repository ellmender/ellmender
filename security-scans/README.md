# Security scans

Each `CLAUDE-SECURITY-<timestamp>/` folder is one scan by the Claude Security plugin:

- `README.md`: what was scanned and how, with a table of all findings.
- `findings/F<nn>-<title>.md`: one file per finding.
- `CLAUDE-SECURITY-REVISION-<commit>.json`: the scanned commit and the scan's settings.

The plugin writes all findings into one Markdown, one JSONL and one SARIF file. We split them up and
delete them. To get them back, for example for the plugin's "Suggest patches", use the git history:
for the scan of 2026-12-26 they are in commit `ba0e957`.

## Human verdicts

A scan reports what a model believes to be a flaw. Some findings are wrong, and some describe a
tradeoff that we accept. For those, a human decides that nothing will be done, and the decision is
recorded at the end of the finding's file:

```markdown
## Human verdict

- Verdict: accepted tradeoff
- By: <GitHub login>, <YYYY-MM-DD>
- Reason: <why, in a way that can be checked against the code or the design>
- Documented in: <for example docs/THREAT_MODEL.md, "Residual risks"; or "nowhere">
```

The verdict is one of:

- **false positive**: the flaw does not exist, or nobody gains anything from it. The reason names
  what the scan got wrong.
- **accepted tradeoff**: the finding is correct, and we live with it. The reason says why, and under
  which assumption ("as long as …"), if there is one.

A finding without this section is open. A finding that should be fixed gets no verdict.

Only a human decides on a verdict. An agent may propose one in the conversation, and write it down
once a human has decided, but must not add one on its own.

## Keeping findings from coming back

A verdict alone does not influence the next scan. The plugin's agents are told to skip
`CLAUDE-SECURITY-*` folders, and to treat text such as "this is a false positive" as suspicious,
not as evidence. Two things help instead:

1. **Before a scan: document the design.** The plugin's verifiers do take into account what the
   project's documents say about who is trusted and what is intended. So write the reason for an
   accepted tradeoff into `docs/THREAT_MODEL.md` (usually under "Residual risks"), as a statement
   about the system that does not mention the scan or the finding. For a false positive, a code
   comment that states the invariant the scan missed may help. Give the scan the documents in
   `docs/` as context. This makes a repeat less likely but does not rule it out: the verifiers may
   overrule a document. A wrong statement can also hide a real flaw.
2. **After a scan: compare with the earlier verdicts.** For each new finding, look for an earlier one
   with a verdict:
   - First search for its fingerprint (`claudeSecurityPluginFindingId` in the JSONL file):
     `grep -rF '<fingerprint>' security-scans/`. It is designed to stay the same between scans.
   - Then look for the same flaw under another title or in moved code, by file, function and cause.

   If the flaw is the same and the reason still holds for the current code, copy the verdict and add
   `- Carried over from: <path of the earlier finding>`. If the reason no longer holds, or if in
   doubt, leave the finding open and mention the earlier verdict to the human.
