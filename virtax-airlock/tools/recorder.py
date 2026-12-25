#!/usr/bin/env python3
"""A model API that keeps what it was sent: what "the cloud" saw, word for word.

It speaks enough of the OpenAI chat API to stand behind the airlock. With --forward it hands
each request to a real model and answers what that said. Needs nothing but Python.

GET /seen gives every request so far, with the key it came with.
"""

import argparse
import json
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SEEN = []
PLACEHOLDER = re.compile(r"\[\[[A-Z][A-Z0-9_]*_[0-9a-f]{4,12}\]\]")


def made_up(body):
    """An answer that uses the placeholders, as a model does that was asked to write a letter."""
    last = next((m["content"] for m in reversed(body["messages"]) if isinstance(m.get("content"), str)), "")
    names = list(dict.fromkeys(PLACEHOLDER.findall(last)))
    return "Noted. I will use: " + ", ".join(names) + "." if names else "Noted."


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    forward = None

    def log_message(self, *_):
        pass

    def answer(self, data, kind="application/json"):
        self.send_response(200)
        self.send_header("content-type", kind)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.answer(json.dumps(SEEN).encode())

    def do_POST(self):
        raw = self.rfile.read(int(self.headers["content-length"]))
        body = json.loads(raw)
        SEEN.append({"authorization": self.headers.get("authorization"), "body": body})
        if self.forward:
            headers = {"content-type": "application/json"}
            request = urllib.request.Request(self.forward + self.path.removeprefix("/v1"), raw, headers)
            with urllib.request.urlopen(request, timeout=110) as up:
                return self.answer(up.read(), up.headers["content-type"])
        text = made_up(body)
        base = {"id": f"rec-{len(SEEN)}", "created": 0, "model": body.get("model", "")}
        if not body.get("stream"):
            choice = {"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}
            return self.answer(json.dumps({**base, "object": "chat.completion", "choices": [choice]}).encode())
        out = b""
        for at in range(0, len(text), 5):  # cut without a thought for where a placeholder ends
            choice = {"index": 0, "delta": {"content": text[at : at + 5]}, "finish_reason": None}
            out += b"data: " + json.dumps({**base, "object": "chat.completion.chunk", "choices": [choice]}).encode() + b"\n\n"
        end = {"index": 0, "delta": {}, "finish_reason": "stop"}
        out += b"data: " + json.dumps({**base, "object": "chat.completion.chunk", "choices": [end]}).encode() + b"\n\n"
        self.answer(out + b"data: [DONE]\n\n", "text/event-stream")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen", default="127.0.0.1:8085")
    parser.add_argument("--forward", help="an OpenAI-compatible API up to /v1, such as http://127.0.0.1:11434/v1")
    given = parser.parse_args()
    Handler.forward = given.forward and given.forward.rstrip("/")
    host, port = given.listen.rsplit(":", 1)
    ThreadingHTTPServer((host, int(port)), Handler).serve_forever()
