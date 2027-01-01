// Which addresses the page makes clickable. No DOM here: tests/js/form.test.mjs runs it.

// Like parse_starting_point in crates/core/src/github.rs, which also checks the organization.
const THREAD = /^https:\/\/github\.com\/[A-Za-z0-9-]+\/[A-Za-z0-9._-]+\/(?:issues|pull|discussions)\/[0-9]{1,9}\/?(?:#(?:issuecomment|discussioncomment|discussion_r)-[0-9]{1,15})?$/;

// The address of an issue, pull request, discussion or comment on GitHub, or null if it is anything else.
export function threadUrl(text) {
  const url = String(text ?? "").trim();
  // The browser must not read it differently, as it does with a repository called "..".
  return THREAD.test(url) && new URL(url).href === url ? url : null;
}
