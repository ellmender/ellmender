#!/usr/bin/env python3
"""A minimal mock of the AWS Lambda Runtime API, for testing the supervisor's Lambda mode locally.

Usage: mock_runtime.py <port> <events.json> <out.json>
Serves the events in order on /2018-06-01/runtime/invocation/next, records each response or
error, writes them to <out.json> once all events are answered, and exits.
"""
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

port, events_file, out_file = int(sys.argv[1]), sys.argv[2], sys.argv[3]
events = json.load(open(events_file))
results = {}
lock = threading.Lock()
cursor = {"next": 0}
done = threading.Event()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path != "/2018-06-01/runtime/invocation/next":
            self.send_error(404)
            return
        with lock:
            i = cursor["next"]
            cursor["next"] += 1
        if i >= len(events):
            time.sleep(3600)  # no more work: park the poller (like Lambda freezing the sandbox)
            return
        body = json.dumps(events[i]).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Lambda-Runtime-Aws-Request-Id", f"req-{i}")
        self.send_header("Lambda-Runtime-Deadline-Ms", "9999999999999")
        self.send_header("Lambda-Runtime-Invoked-Function-Arn", "arn:aws:lambda:eu-central-1:123456789012:function:test")
        self.send_header("Lambda-Runtime-Trace-Id", "Root=1-00000000-000000000000000000000000")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        parts = self.path.split("/")
        if "/init/error" in self.path:
            results["init_error"] = data.decode()
            done.set()
        else:
            req, kind = parts[4], parts[5]
            with lock:
                results[req] = {"kind": kind, "body": json.loads(data or b"null")}
                if len([k for k in results if k.startswith("req-")]) == len(events):
                    done.set()
        self.send_response(202)
        self.send_header("Content-Length", "0")
        self.end_headers()


ThreadingHTTPServer.daemon_threads = True
server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
done.wait(60)
json.dump(results, open(out_file, "w"), indent=2)
server.shutdown()
