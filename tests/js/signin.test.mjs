// Signing in on the funding page. Run: node --test tests/js/signin.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { authorizeUrl, currentSession, endSession, saveSession, signInReturn } from "../../site/signin.js";

function fakeStorage() {
  const items = new Map();
  return { getItem: (k) => items.get(k) ?? null, setItem: (k, v) => items.set(k, v), removeItem: (k) => items.delete(k) };
}
const signIn = { client_id: "id", redirect_uri: "https://fund.example/fund/" };
const search = "?beneficiary=octocat";

test("a round trip restores the query and proves who asked for the code", async () => {
  const storage = fakeStorage();
  const url = new URL(await authorizeUrl(signIn, search, storage));
  const sent = Object.fromEntries(url.searchParams);
  assert.equal(url.origin + url.pathname, "https://github.com/login/oauth/authorize");
  assert.deepEqual([sent.client_id, sent.redirect_uri, sent.code_challenge_method], ["id", signIn.redirect_uri, "S256"]);
  assert.ok(!("scope" in sent), "asks for no permissions");
  const back = signInReturn(`?code=c&state=${sent.state}`, storage);
  assert.equal(back.search, search);
  assert.equal(back.body.code, "c");
  assert.equal(createHash("sha256").update(back.body.code_verifier).digest("base64url"), sent.code_challenge);
  assert.ok(signInReturn(`?code=c&state=${sent.state}`, storage).error, "works once");
});

test("a return that this tab did not ask for is refused", async () => {
  const storage = fakeStorage();
  assert.ok(signInReturn("?code=c&state=undefined", storage).error);
  await authorizeUrl(signIn, search, storage);
  const back = signInReturn("?code=c&state=x", storage);
  assert.ok(back.error && !back.body);
});

test("refusal by the user is reported, other visits are left alone", async () => {
  const storage = fakeStorage();
  const state = new URL(await authorizeUrl(signIn, search, storage)).searchParams.get("state");
  assert.equal(signInReturn("?beneficiary=octocat", storage), null);
  assert.match(signInReturn(`?error=access_denied&error_description=The+user+denied&state=${state}`, storage).error, /The user denied/);
});

test("sessions end", () => {
  const storage = fakeStorage();
  assert.equal(currentSession(storage), null);
  saveSession({ token: "t", id: 1, login: "octocat", expires_at: 100 }, storage);
  assert.equal(currentSession(storage, 99).login, "octocat");
  assert.equal(currentSession(storage, 100), null);
  endSession(storage);
  assert.equal(currentSession(storage, 99), null);
});
