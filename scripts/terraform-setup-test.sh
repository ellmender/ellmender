#!/usr/bin/env bash
# Checks that Terraform accepts the code that the funding page shows (site/federation.js).
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/aws" "$tmp/gcp"
node --input-type=module - "$tmp" <<'JS'
import { writeFileSync } from "node:fs";
import { awsTerraform, binding, gcpTerraform } from "./site/federation.js";
const dir = process.argv[2];
writeFileSync(`${dir}/aws/main.tf`, awsTerraform({ google_subject: "42" }, binding(1), { compute: true, bedrock: true }));
writeFileSync(`${dir}/gcp/main.tf`, gcpTerraform({ issuer: "https://accounts.google.com", subject: "42" }, binding(1), { compute: true, vertex: true }));
JS
for cloud in aws gcp; do
  terraform -chdir="$tmp/$cloud" init -input=false > "$tmp/init.log" || { cat "$tmp/init.log"; exit 1; }
  terraform -chdir="$tmp/$cloud" validate
done
