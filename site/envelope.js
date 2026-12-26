// ellmender grant envelope: client-side encryption with WebCrypto only.
// Must stay byte-compatible with crates/core/src/envelope.rs.
//
//   shared = X25519(ephemeral, supervisor)
//   key    = HKDF-SHA256(salt = SHA256("ellmender-envelope-v1"), ikm = shared,
//                        info = "ellmender-envelope-v1" || epk || supervisor_pk)
//   ct     = AES-256-GCM(key, iv(12), secret JSON, aad = ascii(header b64url))

const CONTEXT = new TextEncoder().encode("ellmender-envelope-v1");

export function b64url(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function unb64url(str) {
  const s = str.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(s + "===".slice((s.length + 3) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

function randomHex(n) {
  return Array.from(crypto.getRandomValues(new Uint8Array(n)), (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * @param pubDoc the supervisor key document ({kid, x25519_public})
 * @param grant  {beneficiaries, starting_point?, expires_at, budget: {max_llm_usd, max_compute_usd}, spot}
 * @param secret the credential payload (see policy.rs SecretPayload)
 * @returns {envelope, header}
 */
export async function sealEnvelope(pubDoc, grant, secret) {
  const subtle = crypto.subtle;
  const spk = unb64url(pubDoc.x25519_public);
  const supervisorKey = await subtle.importKey("raw", spk, { name: "X25519" }, false, []);
  const eph = await subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const epk = new Uint8Array(await subtle.exportKey("raw", eph.publicKey));
  const shared = await subtle.deriveBits({ name: "X25519", public: supervisorKey }, eph.privateKey, 256);

  const header = {
    v: 1,
    kid: pubDoc.kid,
    epk: b64url(epk),
    beneficiaries: grant.beneficiaries,
    grant_id: randomHex(16),
    created_at: Math.floor(Date.now() / 1000),
    expires_at: grant.expires_at,
    budget: grant.budget,
    spot: grant.spot !== false,
  };
  if (grant.starting_point) header.starting_point = String(grant.starting_point);
  const headerB64 = b64url(new TextEncoder().encode(JSON.stringify(header)));

  const salt = new Uint8Array(await subtle.digest("SHA-256", CONTEXT));
  const ikm = await subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  const key = await subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: concat(CONTEXT, epk, spk) },
    ikm, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: new TextEncoder().encode(headerB64) },
    key, new TextEncoder().encode(JSON.stringify(secret)));

  return { envelope: `ellmender1.${headerB64}.${b64url(iv)}.${b64url(ct)}`, header };
}
