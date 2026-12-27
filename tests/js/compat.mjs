// Seals an envelope with site/envelope.js (Node's WebCrypto) for the key document given as argv[2].
// Used by scripts/compat-test.sh to prove browser/Rust compatibility.
import { readFileSync } from "node:fs";
import { sealEnvelope } from "../../site/envelope.js";

const pubDoc = JSON.parse(readFileSync(process.argv[2], "utf8"));
const now = Math.floor(Date.now() / 1000);
const { envelope } = await sealEnvelope(
  pubDoc,
  { beneficiaries: ["alice", "bob"], starting_point: "https://github.com/ellmender/proposals/issues/42",
    expires_at: now + 86400, budget: { max_llm_usd: 25, max_compute_usd: 3 }, spot: true },
  { llm: "anthropic-bedrock", compute: "aws", consent_publish_identity: true,
    aws: { access_key_id: "AKIAIOSFODNN7EXAMPLE", secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", region: "us-east-1" } },
);
process.stdout.write(envelope + "\n");
