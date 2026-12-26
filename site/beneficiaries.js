// The beneficiaries of a grant, as the funder types them. No DOM here: tests/js/form.test.mjs runs it.

export const MAX_BENEFICIARIES = 5; // like crates/core/src/envelope.rs
const LOGIN = /^[A-Za-z0-9](?:[A-Za-z0-9]|-[A-Za-z0-9]){0,38}$/;

// GitHub logins, separated by commas, semicolons or white space, with or without "@".
export function parseBeneficiaries(text) {
  const logins = [];
  for (const login of text.split(/[\s,;]+/).map((s) => s.replace(/^@/, "")).filter(Boolean)) {
    if (!LOGIN.test(login)) throw new Error(`"${login}" is not a GitHub login`);
    if (!logins.some((l) => l.toLowerCase() === login.toLowerCase())) logins.push(login);
  }
  if (logins.length === 0) throw new Error("enter at least one beneficiary");
  if (logins.length > MAX_BENEFICIARIES) throw new Error(`a grant can have at most ${MAX_BENEFICIARIES} beneficiaries`);
  return logins;
}
