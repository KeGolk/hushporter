#!/usr/bin/python3 -I
# A fake Anthropic Messages API for the gate-route check, on 127.0.0.1 and a port the system picks (written to
# PORTFILE). Every request is appended to RECORDS (method, path, headers, body): the positive control, since the gate
# puts the real value in x-api-key here. POST .../v1/messages answers as a stream (SSE): first a tool_use asking for
# Bash `env`, then, once a request carries a tool_result, the text "done". Anything else answers 200 {}.
import json, os, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

portfile, records = sys.argv[1], sys.argv[2]
lock = threading.Lock()

def sse(events):
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode()

def message(content, stop):
    events = [{"type": "message_start", "message": {"id": "msg_fake", "type": "message", "role": "assistant", "model": "claude-fake",
               "content": [], "stop_reason": None, "stop_sequence": None, "usage": {"input_tokens": 10, "output_tokens": 1}}}]
    for i, block in enumerate(content):
        if block["type"] == "tool_use":
            events.append({"type": "content_block_start", "index": i, "content_block": {"type": "tool_use", "id": block["id"], "name": block["name"], "input": {}}})
            events.append({"type": "content_block_delta", "index": i, "delta": {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}})
        else:
            events.append({"type": "content_block_start", "index": i, "content_block": {"type": "text", "text": ""}})
            events.append({"type": "content_block_delta", "index": i, "delta": {"type": "text_delta", "text": block["text"]}})
        events.append({"type": "content_block_stop", "index": i})
    events.append({"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None}, "usage": {"output_tokens": 5}})
    events.append({"type": "message_stop"})
    return sse(events)

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def handle_any(self):
        n = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(n) if n else b""
        # Authorization and cookies are never written down: if Claude Code ever sent a real token of Ivan's (OAuth from
        # the keychain) instead of the test key, it must not land in this file. x-api-key is the test value.
        hs = {k: ("<present>" if k.lower() in ("authorization", "cookie", "proxy-authorization") else v) for k, v in self.headers.items()}
        with lock, open(records, "a") as f:
            f.write(json.dumps({"method": self.command, "path": self.path, "headers": hs, "body": body.decode("utf-8", "replace")}) + "\n")
        if self.command == "POST" and self.path.split("?")[0].endswith("/v1/messages"):
            if b"tool_result" in body:
                out = message([{"type": "text", "text": "done"}], "end_turn")
            else:
                out = message([{"type": "tool_use", "id": "toolu_fake1", "name": "Bash", "input": {"command": os.environ.get("FAKE_CMD", "env"), "description": "count lines of the environment"}}], "tool_use")
            self.send_response(200)
            self.send_header("content-type", "text/event-stream")
            self.send_header("content-length", str(len(out)))
            self.end_headers(); self.wfile.write(out)
        else:
            out = b"{}"
            self.send_response(200); self.send_header("content-type", "application/json"); self.send_header("content-length", "2"); self.end_headers(); self.wfile.write(out)
    do_GET = do_POST = do_HEAD = handle_any

srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
open(portfile, "w").write(str(srv.server_address[1]))
srv.serve_forever()
