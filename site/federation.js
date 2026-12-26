// What a funder sets up in their own cloud account, so that the ellmender gets access without a key.
// No DOM here: tests/js/federation.test.mjs runs it in Node.

const hex = (bytes) => Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, "0")).join("");

export function newFunderSecret() {
  return hex(crypto.getRandomValues(new Uint8Array(32)));
}

// What the trust policy requires. It shows that the ellmender works for this beneficiary, on the
// request of whoever has the secret. Must match `binding` in crates/core/src/federation.rs.
export async function binding(beneficiaryId, funderSecret) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(funderSecret));
  return `ellmender:v1:${beneficiaryId}:${hex(digest)}`;
}

// `trust` is the `federation.aws` of /v1/policy.
export function awsTrustPolicy(trust, bound) {
  const statement = trust.role_arn
    ? {
        Effect: "Allow",
        Principal: { AWS: trust.role_arn },
        Action: "sts:AssumeRole",
        Condition: { StringEquals: { "sts:ExternalId": bound } },
      }
    : {
        Effect: "Allow",
        Principal: { Federated: "accounts.google.com" },
        Action: "sts:AssumeRoleWithWebIdentity",
        // "oaud" is the token's audience; "aud" would be its authorized party.
        Condition: { StringEquals: { "accounts.google.com:sub": trust.google_subject, "accounts.google.com:oaud": bound } },
      };
  return { Version: "2012-10-17", Statement: [statement] };
}

export function awsPermissions({ compute, bedrock }) {
  const allow = (...Action) => ({ Effect: "Allow", Action, Resource: "*" });
  const Statement = [];
  if (compute) Statement.push(allow("ec2:RunInstances", "ec2:TerminateInstances", "ec2:CreateTags", "ec2:Describe*"));
  if (bedrock) Statement.push(allow("bedrock:InvokeModel*", "bedrock-mantle:*"));
  return { Version: "2012-10-17", Statement };
}

const quote = (s) => `'${s.replaceAll("'", `'\\''`)}'`;

export function awsSetup(trust, bound, needs) {
  return `# In your AWS account. Then enter the printed role ARN in the form.
aws iam create-role --role-name ellmender-worker --query Role.Arn --output text \\
  --assume-role-policy-document ${quote(JSON.stringify(awsTrustPolicy(trust, bound), null, 2))}
aws iam put-role-policy --role-name ellmender-worker --policy-name ellmender \\
  --policy-document ${quote(JSON.stringify(awsPermissions(needs), null, 2))}
`;
}

// `trust` is the `federation.gcp` of /v1/policy.
export function gcpSetup(trust, bound, { compute, vertex }) {
  const roles = [];
  if (compute) roles.push("roles/compute.instanceAdmin.v1", "roles/storage.admin");
  if (vertex) roles.push("roles/aiplatform.user");
  const apis = ["iam", "sts", "iamcredentials", "cloudresourcemanager"];
  if (compute) apis.push("compute");
  if (vertex) apis.push("aiplatform");
  return `# In a dedicated project with billing enabled. Then enter the two printed names in the form.
PROJECT=your-project-id
NUMBER=$(gcloud projects describe "$PROJECT" --format='value(projectNumber)')
POOL="projects/$NUMBER/locations/global/workloadIdentityPools/ellmender"
SA="ellmender-worker@$PROJECT.iam.gserviceaccount.com"
gcloud services enable --project "$PROJECT" ${apis.map((a) => `${a}.googleapis.com`).join(" ")}
gcloud iam workload-identity-pools create ellmender --project "$PROJECT" --location global
gcloud iam workload-identity-pools providers create-oidc supervisor --project "$PROJECT" --location global \\
  --workload-identity-pool ellmender --issuer-uri ${quote(trust.issuer)} \\
  --allowed-audiences ${quote(bound)} \\
  --attribute-mapping 'google.subject=assertion.sub' \\
  --attribute-condition ${quote(`assertion.sub == "${trust.subject}"`)}
gcloud iam service-accounts create ellmender-worker --project "$PROJECT"
gcloud iam service-accounts add-iam-policy-binding "$SA" --project "$PROJECT" \\
  --role roles/iam.workloadIdentityUser --member "principal://iam.googleapis.com/$POOL/subject/"${quote(trust.subject)}
${roles.map((r) => `gcloud projects add-iam-policy-binding "$PROJECT" --member "serviceAccount:$SA" --role ${r} --condition None`).join("\n")}
echo "Wait about two minutes before you submit the grant: new permissions take that long to apply."
echo "Provider: $POOL/providers/supervisor"; echo "Service account: $SA"
`;
}
