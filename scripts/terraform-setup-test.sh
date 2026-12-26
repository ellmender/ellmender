#!/usr/bin/env bash
# Checks that Terraform accepts the code that the funding page shows (site/federation.js).
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/aws" "$tmp/gcp"
node --input-type=module - "$tmp" <<'JS'
import { writeFileSync } from "node:fs";
import { awsTerraform, gcpTerraform } from "./site/federation.js";
const dir = process.argv[2];
const funder = { id: 1, login: "octocat" };
const email = "e@p.iam.gserviceaccount.com";
writeFileSync(`${dir}/aws/main.tf`, awsTerraform({ google_subject: "42", google_email: email }, funder, { compute: true, bedrock: true }));
writeFileSync(`${dir}/gcp/main.tf`, gcpTerraform({ issuer: "https://accounts.google.com", claim: "email", identity: email }, funder, { compute: true, vertex: true }));
JS
for cloud in aws gcp; do
  terraform -chdir="$tmp/$cloud" init -input=false > "$tmp/init.log" || { cat "$tmp/init.log"; exit 1; }
  terraform -chdir="$tmp/$cloud" validate
done
# With the variables filled in, the trust is the one meant.
policy=$(sed -n '/assume_role_policy = /,/^})/p' "$tmp/aws/main.tf" | sed '1s/.*jsonencode(//; $s/)$//' | tr -d '\n')
result=$(echo "jsonencode($policy)" | terraform -chdir="$tmp/aws" console)
[[ $result == *ellmender:v2:funder:1* && $result == *42* ]] || { echo "wrong AWS trust: $result"; exit 1; }
condition=$(sed -n 's/^ *attribute_condition *= //p' "$tmp/gcp/main.tf")
result=$(echo "$condition" | terraform -chdir="$tmp/gcp" console -var project=p)
[[ $result == *"assertion.email == 'e@p.iam.gserviceaccount.com'"* ]] || { echo "wrong Google Cloud trust: $result"; exit 1; }
echo "The trust has the expected values."
