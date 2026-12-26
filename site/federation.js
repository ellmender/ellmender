// What a funder sets up in their own cloud account, so that the ellmender gets access without a key.
// No DOM here: tests/js/federation.test.mjs runs it in Node.

// What the trust policy requires: a grant submitted by this GitHub user, as whom the supervisor saw
// them sign in. Must match `binding` in crates/core/src/federation.rs.
export const binding = (funderId) => `ellmender:v2:funder:${funderId}`;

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

// The same as Terraform. JSON is valid HCL as long as no string contains a template ("${").
export function awsTerraform(trust, bound, needs) {
  return `resource "aws_iam_role" "ellmender" {
  name               = "ellmender-worker"
  assume_role_policy = jsonencode(${JSON.stringify(awsTrustPolicy(trust, bound), null, 2)})
}

resource "aws_iam_role_policy" "ellmender" {
  name   = "ellmender"
  role   = aws_iam_role.ellmender.id
  policy = jsonencode(${JSON.stringify(awsPermissions(needs), null, 2)})
}

# Enter this in the form.
output "role_arn" {
  value = aws_iam_role.ellmender.arn
}
`;
}

function gcpNeeds({ compute, vertex }) {
  const roles = [];
  if (compute) roles.push("roles/compute.instanceAdmin.v1", "roles/storage.admin");
  if (vertex) roles.push("roles/aiplatform.user");
  const apis = ["iam", "sts", "iamcredentials", "cloudresourcemanager"];
  if (compute) apis.push("compute");
  if (vertex) apis.push("aiplatform");
  return { roles, apis: apis.map((a) => `${a}.googleapis.com`) };
}

export function gcpTerraform(trust, bound, needs) {
  const { roles, apis } = gcpNeeds(needs);
  const s = JSON.stringify;
  return `variable "project" {
  description = "Id of a dedicated project with billing enabled"
  type        = string
}

resource "google_project_service" "ellmender" {
  for_each           = toset(${s(apis)})
  project            = var.project
  service            = each.value
  disable_on_destroy = false
}

resource "google_iam_workload_identity_pool" "ellmender" {
  project                   = var.project
  workload_identity_pool_id = "ellmender"
  depends_on                = [google_project_service.ellmender]
}

resource "google_iam_workload_identity_pool_provider" "ellmender" {
  project                            = var.project
  workload_identity_pool_id          = google_iam_workload_identity_pool.ellmender.workload_identity_pool_id
  workload_identity_pool_provider_id = "supervisor"
  attribute_mapping                  = { "google.subject" = "assertion.sub" }
  attribute_condition                = ${s(`assertion.sub == "${trust.subject}"`)}
  oidc {
    issuer_uri        = ${s(trust.issuer)}
    allowed_audiences = [${s(bound)}]
  }
}

resource "google_service_account" "ellmender" {
  project    = var.project
  account_id = "ellmender-worker"
  depends_on = [google_project_service.ellmender]
}

resource "google_service_account_iam_member" "ellmender" {
  service_account_id = google_service_account.ellmender.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principal://iam.googleapis.com/\${google_iam_workload_identity_pool.ellmender.name}/subject/${trust.subject}"
}

resource "google_project_iam_member" "ellmender" {
  for_each = toset(${s(roles)})
  project  = var.project
  role     = each.value
  member   = "serviceAccount:\${google_service_account.ellmender.email}"
}

# Enter these in the form. Allow about two minutes for new permissions to apply.
output "provider" {
  value = google_iam_workload_identity_pool_provider.ellmender.name
}

output "service_account" {
  value = google_service_account.ellmender.email
}
`;
}

// `trust` is the `federation.gcp` of /v1/policy.
export function gcpSetup(trust, bound, needs) {
  const { roles, apis } = gcpNeeds(needs);
  return `# In a dedicated project with billing enabled. Then enter the two printed names in the form.
PROJECT=your-project-id
NUMBER=$(gcloud projects describe "$PROJECT" --format='value(projectNumber)')
POOL="projects/$NUMBER/locations/global/workloadIdentityPools/ellmender"
SA="ellmender-worker@$PROJECT.iam.gserviceaccount.com"
gcloud services enable --project "$PROJECT" ${apis.join(" ")}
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
