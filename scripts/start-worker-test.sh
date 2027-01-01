#!/usr/bin/env bash
# Runs the worker image's start-worker in a container, with a software TPM and imitations of both clouds' metadata
# servers. Checks that it measures the program before it runs it, that the PCRs are the ones the supervisor expects
# (the test the_worker_pcr_is_what_a_tpm_computes in crates/core/src/attest.rs), and that it refuses bad URLs. Needs Docker.
set -euo pipefail
cd "$(dirname "$0")/.."
docker build -q -t ellmender-start-worker-test - > /dev/null <<'D'
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl iproute2 openssl python3 swtpm tpm2-tools && apt-get clean
D
docker run --rm -i --cap-add NET_ADMIN --add-host metadata.google.internal:127.0.0.1 --add-host files.test:127.0.0.1 \
  -v "$PWD/deploy/worker-image/start-worker:/start-worker:ro" ellmender-start-worker-test bash -s <<'T'
set -euo pipefail
ip addr add 169.254.169.254/32 dev lo
mkdir -p /srv; cd /srv
openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 2 -subj /CN=files.test -addext subjectAltName=DNS:files.test 2> /dev/null
cp cert.pem /usr/local/share/ca-certificates/test.crt; update-ca-certificates > /dev/null 2>&1
# The "worker" shows what was measured by the time it runs.
printf '#!/bin/sh\necho "args: $*"; tpm2_pcrread sha256:8+sha384:8\n' > worker
cat > server.py <<'P'
import http.server, ssl, threading
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def reply(self, body):
        self.send_response(200 if body is not None else 403); self.send_header("Content-Length", str(len(body or b""))); self.end_headers(); self.wfile.write(body or b"")
    def do_PUT(self): self.reply(b"tok" if self.path == "/latest/api/token" else None)
    def do_GET(self):
        url = open("/srv/url", "rb").read()
        if self.path.startswith("/computeMetadata"):
            return self.reply(url if self.path.endswith("/ellmender-worker-url") and self.headers["Metadata-Flavor"] == "Google" else None)
        if self.path == "/latest/user-data":
            return self.reply(b'{"job_id":"j","supervisor_url":"https://s.test","role":"proxy","worker_url":"' + url + b'"}' if self.headers["X-aws-ec2-metadata-token"] == "tok" else None)
        self.reply(open("/srv/worker", "rb").read() if self.path == "/worker" else None)
tls = http.server.ThreadingHTTPServer(("127.0.0.1", 443), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain("cert.pem", "key.pem"); tls.socket = c.wrap_socket(tls.socket, server_side=True)
threading.Thread(target=tls.serve_forever, daemon=True).start()
http.server.ThreadingHTTPServer(("", 80), H).serve_forever()
P
python3 server.py & sleep 1
port=2321
boot() { # a new TPM, as after a reboot
  port=$((port + 2)); mkdir -p /tmp/tpm/$port; export TPM2TOOLS_TCTI=swtpm:port=$port
  swtpm socket --tpm2 --tpmstate dir=/tmp/tpm/$port --server type=tcp,port=$port --ctrl type=tcp,port=$((port + 1)) --flags not-need-init,startup-clear --daemon
}
expected() { # bank
  local zero; zero=$(head -c "$(($1 / 8))" /dev/zero | od -An -v -tx1 | tr -d ' \n')
  local event; event=$(printf %s "$sha" | "sha$1sum" | cut -d ' ' -f 1)
  printf %b "$(sed 's/../\\x&/g' <<< "$zero$event")" | "sha$1sum" | cut -d ' ' -f 1
}
sha=$(sha256sum worker | cut -d ' ' -f 1)
for platform in gcp-shielded-vm aws-nitro-tpm; do
  boot; printf %s https://files.test/worker > url
  out=$(ELLMENDER_PLATFORM=$platform sh /start-worker --workdir /w | tr A-F a-f)
  for want in "args: --workdir /w" "$(expected 256)" "$(expected 384)"; do
    grep -qF -- "$(tr A-F a-f <<< "$want")" <<< "$out" || { echo "FAILED on $platform: no '$want' in: $out" >&2; exit 1; }
  done
  for bad in http://files.test/worker 'https://files.test/worker?x' "https://files.test/worker' -o /x" 'https://files.test/{worker,key}' $'https://files.test/worker\n--x' file:///srv/worker -K/srv/url https:// ''; do
    printf %s "$bad" > url
    if out=$(ELLMENDER_PLATFORM=$platform sh /start-worker 2>&1) || [[ $out == *args:* ]]; then echo "FAILED on $platform: accepted '$bad': $out" >&2; exit 1; fi
  done
done
# Fixed values for the unit test.
sha=1f6b0c3e8a4d5f7290b1c2d3e4f5061728394a5b6c7d8e9fa0b1c2d3e4f50617
boot; printf %s "$sha" > event; tpm2_pcrevent 8 event > /dev/null; tpm2_pcrread sha256:8+sha384:8 | tr A-F a-f
echo "start-worker ok"
T
