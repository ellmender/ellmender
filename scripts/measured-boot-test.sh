#!/usr/bin/env bash
# Runs the image's run-measured-script in a container, with a software TPM and imitations of both clouds' metadata
# servers. Checks that it measures the script before it runs it, and that the PCRs are the ones the supervisor expects
# (the test the_worker_pcr_is_what_a_tpm_computes in crates/core/src/attest.rs). Then does the same with the worker's real
# boot script (crates/core/src/worker-boot.sh) up to the scratch disk, which a container does not have. Needs Docker.
set -euo pipefail
cd "$(dirname "$0")/.."
docker build -q -t measured-boot-test - > /dev/null <<'D'
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl iproute2 openssl python3 swtpm tpm2-tools && apt-get clean
D
docker run --rm -i --cap-add NET_ADMIN --add-host metadata.google.internal:127.0.0.1 --add-host files.test:127.0.0.1 \
  -v "$PWD/deploy/measured-boot-runner/run-measured-script:/run-measured-script:ro" \
  -v "$PWD/crates/core/src/worker-boot.sh:/worker-boot.sh:ro" measured-boot-test bash -s <<'T'
set -euo pipefail
ip addr add 169.254.169.254/32 dev lo
mkdir -p /srv; cd /srv
openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 2 -subj /CN=files.test -addext subjectAltName=DNS:files.test 2> /dev/null
cp cert.pem /usr/local/share/ca-certificates/test.crt; update-ca-certificates > /dev/null 2>&1
echo "the worker" > worker
cat > server.py <<'P'
import http.server, ssl, threading
PARAMETERS = {"ellmender-job-id": b"j", "ellmender-supervisor-url": b"https://s.test", "ellmender-role": b"proxy", "ellmender-codex": b"no"}
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def reply(self, body):
        self.send_response(200 if body is not None else 403); self.send_header("Content-Length", str(len(body or b""))); self.end_headers(); self.wfile.write(body or b"")
    def do_PUT(self): self.reply(b"tok" if self.path == "/latest/api/token" else None)
    def do_GET(self):
        script = open("/srv/script", "rb").read()
        name = self.path.rsplit("/", 1)[1]
        if self.path.startswith("/computeMetadata/v1/instance/attributes/") and self.headers["Metadata-Flavor"] == "Google":
            return self.reply(script if name == "measured-boot-script" else PARAMETERS.get(name))
        if self.headers["X-aws-ec2-metadata-token"] == "tok":
            if self.path == "/latest/user-data": return self.reply(script)
            if self.path.startswith("/latest/meta-data/tags/instance/"): return self.reply(PARAMETERS.get(name))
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
expected() { # bank, file
  local zero; zero=$(head -c "$(($1 / 8))" /dev/zero | od -An -v -tx1 | tr -d ' \n')
  local event; event=$("sha$1sum" < "$2" | cut -d ' ' -f 1)
  printf %b "$(sed 's/../\\x&/g' <<< "$zero$event")" | "sha$1sum" | cut -d ' ' -f 1
}
fail() { echo "FAILED on $platform: $*" >&2; exit 1; }
for platform in gcp aws; do
  export MEASURED_BOOT_PLATFORM=$platform
  # Shows what was measured by the time it runs. Longer than the 1024 bytes that a TPM hashes at once.
  { printf '#!/bin/sh\necho "the script runs"; tpm2_pcrread sha256:8+sha384:8\n#'; head -c 3000 /dev/zero | tr '\0' x; } > script
  boot; out=$(sh /run-measured-script | sed '1,/the script runs/d' | tr A-F a-f)
  for bank in 256 384; do
    grep -qF "$(expected $bank script)" <<< "$out" || fail "PCR 8 (sha$bank) is not $(expected $bank script) in: $out"
  done
  : > script; boot
  if sh /run-measured-script > /dev/null 2>&1; then fail "ran an empty script"; fi

  # The worker's script: gets its parameters and the worker, and stops for lack of a disk. With another hash, earlier.
  for hash in "$(sha256sum worker | cut -d ' ' -f 1)" "$(printf '%064d' 0)"; do
    sed "s|@WORKER_URL@|https://files.test/worker|; s|@WORKER_SHA256@|$hash|; s|seq 30|seq 1|; s|udevadm settle|:|; s|/sys/block/|/nowhere/|g" /worker-boot.sh > script
    boot; if out=$(sh /run-measured-script 2>&1); then fail "no disk, but no error: $out"; fi
    case $hash in
      0000*) [[ $out == *"did NOT match"* && $out != *"no scratch disk"* ]] || fail "accepted another worker: $out" ;;
      *) [[ $out == *"no scratch disk"* ]] || fail "$out" ;;
    esac
  done
done
# Fixed values for the unit test.
printf %s 1f6b0c3e8a4d5f7290b1c2d3e4f5061728394a5b6c7d8e9fa0b1c2d3e4f50617 > event
boot; tpm2_pcrevent 8 event > /dev/null; tpm2_pcrread sha256:8+sha384:8 | tr A-F a-f
echo "measured boot ok"
T
