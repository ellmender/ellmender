// "Sign in with GitHub" (crates/supervisor/src/signin.rs). The page sends the user to GitHub, gets
// back a code, and the supervisor exchanges it for a session, which stays in this browser.
// No DOM here: tests/js/signin.test.mjs runs it in Node.

const PENDING = "ellmender-sign-in";
const SESSION = "ellmender-session";

const b64url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const random = () => b64url(crypto.getRandomValues(new Uint8Array(32)));

// Where to send the user. `signIn` is the `sign_in` of /v1/policy; `search` is the page's query, to
// be restored afterwards.
export async function authorizeUrl(signIn, search, storage) {
  const [state, verifier] = [random(), random()];
  storage.setItem(PENDING, JSON.stringify({ state, verifier, search }));
  const url = new URL("https://github.com/login/oauth/authorize");
  url.search = new URLSearchParams({
    client_id: signIn.client_id,
    redirect_uri: signIn.redirect_uri,
    state,
    code_challenge: b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))),
    code_challenge_method: "S256",
  });
  return url.href;
}

// What GitHub sent the user back with: null if this is no such visit, otherwise the query from
// before, and the body for POST /v1/session or an error.
export function signInReturn(search, storage) {
  const params = new URLSearchParams(search);
  if (!params.has("state") || !(params.has("code") || params.has("error"))) return null;
  const pending = JSON.parse(storage.getItem(PENDING) ?? "null");
  storage.removeItem(PENDING);
  if (pending?.state !== params.get("state")) return { search: "", error: "This sign-in was not started in this tab. Sign in again." };
  if (!params.has("code")) return { search: pending.search, error: "GitHub did not sign you in: " + (params.get("error_description") ?? params.get("error")) };
  return { search: pending.search, body: { code: params.get("code"), code_verifier: pending.verifier } };
}

export const saveSession = (session, storage) => storage.setItem(SESSION, JSON.stringify(session));
export const endSession = (storage) => storage.removeItem(SESSION);

export function currentSession(storage, now = Date.now() / 1000) {
  const session = JSON.parse(storage.getItem(SESSION) ?? "null");
  return session?.id && session.expires_at > now ? session : null;
}
