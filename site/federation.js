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
  if (compute) {
    Statement.push(allow("ec2:RunInstances", "ec2:TerminateInstances", "ec2:CreateTags", "ec2:Describe*"));
    // AWS creates this role by itself when an account first uses spot VMs.
    Statement.push({ ...allow("iam:CreateServiceLinkedRole"), Condition: { StringEquals: { "iam:AWSServiceName": "spot.amazonaws.com" } } });
  }
  if (bedrock) Statement.push(allow("bedrock:InvokeModel*", "bedrock-mantle:*"));
  return { Version: "2012-10-17", Statement };
}

// The code below gives every opaque id a name, and a comment on how to look it up. `funder` is the
// signed-in user: `id` and `login`.
const lookup = (funder) => `@${funder.login}: https://api.github.com/user/${funder.id}`;

const quote = (s) => `'${s.replaceAll("'", `'\\''`)}'`;

// The ellmender's identity toward AWS, as a variable whose name says what it is.
function awsIdentity(trust) {
  return trust.role_arn
    ? { key: "role_arn", name: "ellmender_role_arn", value: trust.role_arn, about: "IAM role of the ellmender" }
    : { key: "google_subject", name: "ellmender_service_account_id", value: trust.google_subject,
        about: `Unique id of the ellmender's service account ${trust.google_email} (AWS cannot check its name)` };
}

export function awsSetup(trust, funder, needs) {
  const who = awsIdentity(trust);
  const NAME = who.name.toUpperCase();
  // In a here-document the shell fills in the variables.
  const policy = awsTrustPolicy({ [who.key]: `$${NAME}` }, binding("$FUNDER_GITHUB_ID"));
  return `# In your AWS account. Then enter the printed role ARN in the form.
# The GitHub user who may submit grants for this account. ${lookup(funder)}
FUNDER_GITHUB_ID=${quote(String(funder.id))}
# ${who.about}
${NAME}=${quote(who.value)}
TRUST_POLICY=$(cat <<EOF
${JSON.stringify(policy, null, 2)}
EOF
)
aws iam create-role --role-name ellmender-worker --query Role.Arn --output text \\
  --assume-role-policy-document "$TRUST_POLICY"
aws iam put-role-policy --role-name ellmender-worker --policy-name ellmender \\
  --policy-document ${quote(JSON.stringify(awsPermissions(needs), null, 2))}
`;
}

const funderVariable = (funder) => `variable "funder_github_id" {
  description = "Numeric id of the GitHub user who may submit grants that use this account"
  type        = string
  default     = "${funder.id}" # ${lookup(funder)}
}
`;

// The same as Terraform. JSON is valid HCL; the only templates ("${") in it are our variables.
export function awsTerraform(trust, funder, needs) {
  const who = awsIdentity(trust);
  const policy = awsTrustPolicy({ [who.key]: `\${var.${who.name}}` }, binding("${var.funder_github_id}"));
  return `${funderVariable(funder)}
variable "${who.name}" {
  description = ${JSON.stringify(who.about)}
  type        = string
  default     = ${JSON.stringify(who.value)}
}

resource "aws_iam_role" "this" {
  name               = "ellmender-worker"
  assume_role_policy = jsonencode(${JSON.stringify(policy, null, 2)})
}

resource "aws_iam_role_policy" "this" {
  name   = "ellmender"
  role   = aws_iam_role.this.id
  policy = jsonencode(${JSON.stringify(awsPermissions(needs), null, 2)})
}

# Enter this in the form.
output "role_arn" {
  value = aws_iam_role.this.arn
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

const gcpIdentity = "Who the ellmender is to Google Cloud: its service account, or its IAM role if it runs on AWS";

// `trust` is the `federation.gcp` of /v1/policy: the pool accepts tokens in which `claim` is `identity`.
export function gcpTerraform(trust, funder, needs) {
  const { roles, apis } = gcpNeeds(needs);
  const s = JSON.stringify;
  return `variable "project" {
  description = "Id of a dedicated project with billing enabled"
  type        = string
}

${funderVariable(funder)}
variable "ellmender_identity" {
  description = "${gcpIdentity}"
  type        = string
  default     = ${s(trust.identity)}
}

resource "google_project_service" "this" {
  for_each           = toset(${s(apis)})
  project            = var.project
  service            = each.value
  disable_on_destroy = false
}

resource "google_iam_workload_identity_pool" "this" {
  project                   = var.project
  workload_identity_pool_id = "ellmender"
  depends_on                = [google_project_service.this]
}

resource "google_iam_workload_identity_pool_provider" "this" {
  project                            = var.project
  workload_identity_pool_id          = google_iam_workload_identity_pool.this.workload_identity_pool_id
  workload_identity_pool_provider_id = "supervisor"
  attribute_mapping                  = { "google.subject" = "assertion.${trust.claim}" }
  attribute_condition                = "assertion.${trust.claim} == '\${var.ellmender_identity}'"
  oidc {
    issuer_uri        = ${s(trust.issuer)}
    allowed_audiences = ["${binding("${var.funder_github_id}")}"]
  }
}

resource "google_service_account" "this" {
  project    = var.project
  account_id = "ellmender-worker"
  depends_on = [google_project_service.this]
}

resource "google_service_account_iam_member" "this" {
  service_account_id = google_service_account.this.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principal://iam.googleapis.com/\${google_iam_workload_identity_pool.this.name}/subject/\${var.ellmender_identity}"
}

resource "google_project_iam_member" "this" {
  for_each = toset(${s(roles)})
  project  = var.project
  role     = each.value
  member   = "serviceAccount:\${google_service_account.this.email}"
}

# Enter these in the form. Allow about two minutes for new permissions to apply.
output "provider" {
  value = google_iam_workload_identity_pool_provider.this.name
}

output "service_account" {
  value = google_service_account.this.email
}
`;
}

export function gcpSetup(trust, funder, needs) {
  const { roles, apis } = gcpNeeds(needs);
  return `# In a dedicated project with billing enabled. Then enter the two printed names in the form.
PROJECT=your-project-id
# The GitHub user who may submit grants for this project. ${lookup(funder)}
FUNDER_GITHUB_ID=${quote(String(funder.id))}
# ${gcpIdentity}
ELLMENDER_IDENTITY=${quote(trust.identity)}
PROJECT_NUMBER=$(gcloud projects describe "$PROJECT" --format='value(projectNumber)')
POOL="projects/$PROJECT_NUMBER/locations/global/workloadIdentityPools/ellmender"
SA="ellmender-worker@$PROJECT.iam.gserviceaccount.com"
gcloud services enable --project "$PROJECT" ${apis.join(" ")}
gcloud iam workload-identity-pools create ellmender --project "$PROJECT" --location global
gcloud iam workload-identity-pools providers create-oidc supervisor --project "$PROJECT" --location global \\
  --workload-identity-pool ellmender --issuer-uri ${quote(trust.issuer)} \\
  --allowed-audiences "${binding("$FUNDER_GITHUB_ID")}" \\
  --attribute-mapping 'google.subject=assertion.${trust.claim}' \\
  --attribute-condition "assertion.${trust.claim} == '$ELLMENDER_IDENTITY'"
gcloud iam service-accounts create ellmender-worker --project "$PROJECT"
gcloud iam service-accounts add-iam-policy-binding "$SA" --project "$PROJECT" \\
  --role roles/iam.workloadIdentityUser --member "principal://iam.googleapis.com/$POOL/subject/$ELLMENDER_IDENTITY"
${roles.map((r) => `gcloud projects add-iam-policy-binding "$PROJECT" --member "serviceAccount:$SA" --role ${r} --condition None`).join("\n")}
echo "Wait about two minutes before you submit the grant: new permissions take that long to apply."
echo "Provider: $POOL/providers/supervisor"; echo "Service account: $SA"
`;
}
