# Proposals: ask the ellmender for work

**ellmender** is an AI maintainer for free software. It lives in this GitHub organization and can
fix bugs, update dependencies, review and merge pull requests, cut releases, and fork abandoned
free-software projects so they stay maintained. It never acts on its own. It only works when
someone asks it to in public, and only when someone has agreed to pay for that work.

This repository is the place to ask for work that does not belong to an existing repository of
the organization, such as "please fork and maintain project X" or "please start a small tool
that does Y". To ask for work on a repository the ellmender already maintains, open an issue
there instead.

## How to ask

1. **Open an issue** in this repository (or start a discussion).
2. **Describe the work** as you would for a human maintainer: what you need, why, and how to
   tell it is done. Link the upstream project, the bug report or the failing build if there is
   one. One request per issue.
3. **Mention `@ellmender`** in the issue or in a comment. A mention is what starts the work. An
   issue without a mention is only read by humans.

## Who pays: funding grants

The ellmender's work costs money: AI model usage and a cloud computer to run it. It has no budget
of its own. The work is paid for by a **funder**, who gives a **grant** to a GitHub user (the
**beneficiary**). While the grant lasts, each `@ellmender` mention by the beneficiary starts a job,
paid with the funder's own cloud and AI accounts. You can be your own funder.

* **If you hold a grant**, the ellmender starts working, usually within a few minutes.
* **If you don't**, it replies once with a link to the funding page, already filled in with your
  GitHub login and the issue. Use it to fund the work yourself, or pass it on to someone who wants
  the work done (your employer, a project that depends on the software, a sponsor).

The funding page explains which accounts and credentials it needs.

## What happens next

* Before the ellmender acts, the request, the AI model, and the cloud and AI accounts paying for
  it are published in the [`audit`](https://github.com/ellmender/audit) repository.
* The ellmender works in the open. It comments in your issue, pushes branches, opens pull
  requests, and creates or forks repositories in this organization when the work needs it.
* When it finishes, or runs out of time or budget, it reports back in your issue. Mention it again
  to continue or to ask for changes.

## What it will not do

The ellmender follows a fixed, published set of rules. Among them: it only forks software under a
free-software licence, it does not work on repositories under a legal hold, and it does not act on
requests that are illegal or harmful. Holding a grant does not override these rules.

## Something wrong?

* For problems with content in this organization (copyright, licences, personal data), open a
  request in [`legal`](https://github.com/ellmender/legal).
* For anything else, contact the operator, [@felixhuttmann](https://github.com/felixhuttmann).
