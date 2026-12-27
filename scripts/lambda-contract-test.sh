#!/usr/bin/env bash
# Runs the supervisor binary under a mock Lambda Runtime API (tests/lambda/mock_runtime.py) and
# checks that function URL events reach the HTTP router and task events reach the task runner.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$tmp"' EXIT
cargo build -q -p ellmender-supervisor
bin=target/debug/ellmender-supervisor

# Throwaway secrets and a config that points at them.
$bin keygen --out "$tmp/envelope.key" > /dev/null
openssl genrsa -out "$tmp/app.pem" 2048 2>/dev/null
echo "webhook-secret" > "$tmp/webhook-secret"
sed -e "s#^github_app_key_file = .*#github_app_key_file = \"$tmp/app.pem\"#" \
    -e "s#^github_webhook_secret_file = .*#github_webhook_secret_file = \"$tmp/webhook-secret\"#" \
    -e "s#^envelope_key_file = .*#envelope_key_file = \"$tmp/envelope.key\"#" \
    -e 's/^# "us-east-1" = "ami-/"us-east-1" = "ami-/' \
    -e "s#^state_dir = .*#state_dir = \"$tmp/state\"#" supervisor.example.toml > "$tmp/supervisor.toml"

url_event() { # method path body headers-json
  python3 - "$@" <<'PY'
import json, sys
method, path, body, headers = sys.argv[1], sys.argv[2], sys.argv[3], json.loads(sys.argv[4])
headers = {"host": "abc.lambda-url.us-east-1.on.aws", "x-forwarded-for": "203.0.113.7", **headers}
print(json.dumps({
    "version": "2.0", "routeKey": "$default", "rawPath": path, "rawQueryString": "",
    "headers": headers, "isBase64Encoded": False, **({"body": body} if body else {}),
    "requestContext": {
        "accountId": "anonymous", "apiId": "abc", "domainName": headers["host"], "domainPrefix": "abc",
        "http": {"method": method, "path": path, "protocol": "HTTP/1.1", "sourceIp": "203.0.113.7", "userAgent": "test"},
        "requestId": "r", "routeKey": "$default", "stage": "$default", "time": "06/Dec/2026:00:00:00 +0000", "timeEpoch": 0,
    },
}))
PY
}

run() { # role events-file out-file
  python3 tests/lambda/mock_runtime.py 19009 "$2" "$3" & mock=$!
  sleep 0.5
  AWS_LAMBDA_RUNTIME_API=127.0.0.1:19009 AWS_LAMBDA_FUNCTION_NAME=test AWS_LAMBDA_FUNCTION_MEMORY_SIZE=256 \
    AWS_LAMBDA_FUNCTION_VERSION='$LATEST' ELLMENDER_ROLE=$1 ELLMENDER_CONFIG_FILE="$tmp/supervisor.toml" \
    RUST_LOG=warn $bin & sup=$!
  wait $mock; kill $sup 2>/dev/null || true; wait $sup 2>/dev/null || true
}

origin="https://ellmender-supervisor.github.io"
printf '[%s,%s,%s,%s,%s]' \
  "$(url_event GET /healthz '' '{}')" \
  "$(url_event GET /v1/public-key '' '{}')" \
  "$(url_event POST /webhook '{"action":"created"}' '{"content-type":"application/json","x-github-event":"issue_comment","x-hub-signature-256":"sha256=00"}')" \
  "$(url_event OPTIONS /v1/grants '' "{\"origin\":\"$origin\",\"access-control-request-method\":\"POST\"}")" \
  "$(url_event GET /v1/policy '' "{\"origin\":\"$origin\"}")" > "$tmp/http-events.json"
run http "$tmp/http-events.json" "$tmp/http-out.json"

echo '[{"kind": "no_such_task"}]' > "$tmp/task-events.json"
run tasks "$tmp/task-events.json" "$tmp/task-out.json"

python3 - "$tmp/http-out.json" "$tmp/task-out.json" "$origin" <<'PY'
import json, sys
http, tasks, origin = json.load(open(sys.argv[1])), json.load(open(sys.argv[2])), sys.argv[3]
assert "init_error" not in http, http
r = [http[f"req-{i}"]["body"] for i in range(5)]
assert all(http[f"req-{i}"]["kind"] == "response" for i in range(5)), http
assert r[0]["statusCode"] == 200 and r[0]["body"] == "ok", r[0]
assert r[1]["statusCode"] == 200 and '"x25519_public"' in r[1]["body"] and '"endpoint"' in r[1]["body"], r[1]
assert r[2]["statusCode"] == 401, r[2]
assert r[3]["statusCode"] == 204 and r[3]["headers"].get("access-control-allow-origin") == origin, r[3]
policy = json.loads(r[4]["body"])
prices = policy.pop("compute_usd_per_hour")
assert list(prices["aws"]) == ["us-east-1"] and 0.1 < prices["aws"]["us-east-1"] < 1 and 0.1 < prices["gcp"]["europe-west4"] < 1, prices
assert r[4]["statusCode"] == 200 and policy == {"federation": {"aws": None, "gcp": None}, "max_job_minutes": 180, "sign_in": None, "viewer_url": None, "providers": [{"id": f"anthropic-{p}", "model": "claude-opus-5-6"} for p in ("api", "bedrock", "vertex")]}, r[4]
assert r[4]["headers"].get("access-control-allow-origin") == origin, r[4]
assert tasks["req-0"]["kind"] == "error", tasks
print("lambda contract ok: function URL events routed (healthz, public key, webhook auth, CORS, policy); bad task rejected")
PY
