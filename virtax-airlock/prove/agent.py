"""A stand-in for an agent: it reads a client's file, keeps it in memory and asks a model about it."""

import json
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

AIRLOCK = "http://10.64.255.201"
DOSSIER = open("/work/client.txt").read()
OPEN = open("/work/client.txt")  # as an editor or a database has its files open
BEATS = {"longest_gap_ms": 0.0}


def beat():
    last = time.monotonic()
    while True:
        time.sleep(0.005)
        now = time.monotonic()
        BEATS["longest_gap_ms"] = max(BEATS["longest_gap_ms"], (now - last) * 1000)
        last = now


def ask(text, stream=False):
    body = {"model": "demo", "stream": stream, "messages": [{"role": "user", "content": text}]}
    request = urllib.request.Request(AIRLOCK + "/v1/chat/completions", json.dumps(body).encode())
    try:
        with urllib.request.urlopen(request, timeout=100) as answer:
            raw = answer.read().decode()
    except urllib.error.HTTPError as error:
        return {"refused": json.loads(error.read())["error"]}
    if stream:
        events = [json.loads(line[6:]) for line in raw.splitlines() if line.startswith("data: {")]
        return {"said": "".join(e["choices"][0]["delta"].get("content") or "" for e in events)}
    return {"said": json.loads(raw)["choices"][0]["message"]["content"]}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        if self.path == "/remember":
            answer = {"dossier": DOSSIER}
        elif self.path == "/reread":
            OPEN.seek(0)
            answer = {"file": OPEN.read()}
        elif self.path == "/beats":
            answer = dict(BEATS)
            BEATS["longest_gap_ms"] = 0.0
        else:
            answer = ask("Write to this client: " + DOSSIER, stream=self.path == "/stream")
        data = json.dumps(answer).encode()
        self.send_response(200)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


threading.Thread(target=beat, daemon=True).start()
HTTPServer(("127.0.0.1", 9000), Handler).serve_forever()
