"""Measurement helper for bench/run.sh: talks to `agentcourier mcp` sessions over JSON-RPC (stdin/stdout)
and prints one JSON result line per measurement; `report` turns those lines into a markdown table.

Run with python3 -I. Every process runs with the bench work folder as its current folder and a home
relative to it, so socket paths stay short."""

import hashlib
import json
import math
import os
import queue
import re
import subprocess
import sys
import threading
import time

PROTO = "2025-06-18"


class Session:
    """One long-lived `agentcourier mcp` process, as a coding agent would keep it open."""

    def __init__(self, exe, work, home, name, root=None):
        args = [exe, "mcp", "--name", name] + (["--root", root] if root else [])
        env = dict(os.environ, AGENTCOURIER_HOME=home)
        env.pop("AGENTCOURIER_NAME", None)
        self.p = subprocess.Popen(args, cwd=work, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.q = queue.Queue()
        self.next_id = 0
        threading.Thread(target=self._read, daemon=True).start()
        self.wait(self.write("initialize", {"protocolVersion": PROTO, "capabilities": {}, "clientInfo": {"name": "bench", "version": "0"}})[0])
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _read(self):
        for line in self.p.stdout:
            self.q.put((time.perf_counter(), line))
        self.q.put((time.perf_counter(), None))

    def _send(self, msg):
        line = json.dumps(msg).encode() + b"\n"
        self.p.stdin.write(line)
        self.p.stdin.flush()
        return len(line)

    def write(self, method, params):
        """Sends a request; returns its id and its size in bytes."""
        self.next_id += 1
        return self.next_id, self._send({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params})

    def tool(self, name, args):
        return self.write("tools/call", {"name": name, "arguments": args})

    def wait(self, rid, timeout=120, fail=True):
        """Returns (arrival time, raw line, parsed answer) of the answer to request rid; exits on an error if fail."""
        end = time.monotonic() + timeout
        while True:
            t, line = self.q.get(timeout=max(0.1, end - time.monotonic()))
            if line is None:
                sys.exit(f"agentcourier mcp exited while waiting for answer {rid}")
            msg = json.loads(line)
            if msg.get("id") == rid:
                if fail and ("error" in msg or msg.get("result", {}).get("isError")):
                    sys.exit(f"tool call failed: {line.decode()[:500]}")
                return t, line, msg

    def close(self):
        self.p.stdin.close()
        try:
            self.p.wait(5)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait()


def text_of(msg):
    return msg["result"]["content"][0]["text"]


def nearest_rank(xs, q):
    s = sorted(xs)
    return s[max(0, math.ceil(q * len(s)) - 1)]


def receive(rx, marker, wait=60):
    """Waits on rx's courier_inbox until a message containing marker arrives; returns (time, raw answer)."""
    rid, _ = rx.tool("courier_inbox", {"wait_seconds": wait})
    t, raw, _ = rx.wait(rid, wait + 10)
    if marker.encode() not in raw:
        sys.exit(f"inbox answer without {marker!r}: {raw.decode()[:500]}")
    return t, raw


def latency(exe, work, home_a, home_b, to, n):
    tx, rx = Session(exe, work, home_a, "alice"), Session(exe, work, home_b, "bob")
    # Warm-up: both sessions are registered and the link is up before timing starts.
    for i in range(3):
        rx.wait(rx.tool("courier_inbox", {"wait_seconds": 0})[0])
        tx.wait(tx.tool("courier_send", {"to": to, "text": f"warm-up {i}"})[0])
        receive(rx, f"warm-up {i}")
    total, call, inbox_bytes, req_bytes = [], [], 0, 0
    text = ""
    for i in range(n):
        text = f"bench message {i:03d}: is the build green?"
        rid_in, _ = rx.tool("courier_inbox", {"wait_seconds": 30})
        t0 = time.perf_counter()
        rid, req_bytes = tx.tool("courier_send", {"to": to, "text": text})
        t1, _, _ = tx.wait(rid)
        t2, raw, _ = rx.wait(rid_in, 40)
        if text.encode() not in raw:
            sys.exit(f"message {i} not in inbox answer: {raw.decode()[:500]}")
        total.append((t2 - t0) * 1000)
        call.append((t1 - t0) * 1000)
        inbox_bytes = len(raw)
    tx.close()
    rx.close()
    ms = lambda v: round(v, 2)
    return {"n": n, "p50": ms(nearest_rank(total, 0.5)), "p95": ms(nearest_rank(total, 0.95)), "max": ms(max(total)),
            "send_call_p50": ms(nearest_rank(call, 0.5)), "msg_bytes": len(text.encode()), "send_req_bytes": req_bytes,
            "inbox_bytes": inbox_bytes}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def send_file(exe, work, home_a, home_b, to, src_dir, name):
    size = os.path.getsize(os.path.join(src_dir, name))
    tx, rx = Session(exe, work, home_a, "alice", root=src_dir), Session(exe, work, home_b, "bob")
    rx.wait(rx.tool("courier_inbox", {"wait_seconds": 0})[0])
    rid_in, _ = rx.tool("courier_inbox", {"wait_seconds": 600})
    t0 = time.perf_counter()
    t1, _, _ = tx.wait(tx.tool("courier_send_file", {"to": to, "path": name})[0], 600)
    t2, raw, msg = rx.wait(rid_in, 610)
    got = json.loads(text_of(msg))
    msgs = [m for m in got.get("messages", []) if m.get("file")]
    if not msgs:
        sys.exit(f"no file in inbox answer: {raw.decode()[:500]}")
    path = msgs[0]["file"].get("path", "")
    if not os.path.isabs(path):
        path = os.path.join(work, path)
    same = sha256(path) == sha256(os.path.join(src_dir, name))
    tx.close()
    rx.close()
    secs = t2 - t0
    return {"bytes": size, "seconds": round(secs, 3), "send_call_s": round(t1 - t0, 3), "mb_s": round(size / secs / 1e6, 1), "same_sha256": same,
            "redacted": len(msgs[0].get("redacted") or [])}


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True).stdout


def text_files(repo):
    """(path, size) of every tracked file at HEAD that has no NUL byte (git's own text test)."""
    out, binary = [], 0
    entries = [e for e in git(repo, "ls-tree", "-r", "-z", "HEAD").split(b"\0") if e]
    blobs = []
    for e in entries:
        meta, path = e.split(b"\t", 1)
        _, kind, oid = meta.split()
        if kind == b"blob":
            blobs.append((path.decode(), oid.decode()))
    cat = subprocess.run(["git", "-C", repo, "cat-file", "--batch"], input="".join(o + "\n" for _, o in blobs).encode(),
                         check=True, capture_output=True).stdout
    pos = 0
    for path, _ in blobs:
        nl = cat.index(b"\n", pos)
        size = int(cat[pos:nl].split()[2])
        body = cat[nl + 1:nl + 1 + size]
        pos = nl + 1 + size + 1
        if b"\0" in body:
            binary += 1
        else:
            out.append((path, size))
    return out, binary


def sample_without(repo, sample, drop):
    """A one-commit copy of repo's HEAD in sample, without the files in drop."""
    subprocess.run(["rm", "-rf", sample], check=True)
    os.makedirs(sample)
    tar = subprocess.run(["git", "-C", repo, "archive", "HEAD"], check=True, capture_output=True).stdout
    subprocess.run(["tar", "-x", "-C", sample], input=tar, check=True)
    for p in drop:
        os.remove(os.path.join(sample, p))
    g = ["git", "-C", sample, "-c", "user.name=bench", "-c", "user.email=bench@example.invalid", "-c", "commit.gpgsign=false"]
    env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1")
    for args in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "bench sample"]):
        subprocess.run(g + args, check=True, env=env)


def send_repo(exe, work, home_a, home_b, to, repo, read, label):
    full, _ = text_files(repo)
    src, refused = repo, []
    rx = Session(exe, work, home_b, "bob")
    rx.wait(rx.tool("courier_inbox", {"wait_seconds": 0})[0])
    rid_in, _ = rx.tool("courier_inbox", {"wait_seconds": 300})
    # The sender refuses a repository whose files look like they hold secrets, before anything is sent; then the
    # bench sends a copy of HEAD without the files it named, and says so in the report.
    for _ in range(5):
        tx = Session(exe, work, home_a, "alice", root=src)
        t0 = time.perf_counter()
        rid, req_bytes = tx.tool("courier_send_repo", {"to": to})
        _, resp, msg = tx.wait(rid, 300, fail=False)
        tx.close()
        text = text_of(msg) if "result" in msg else ""
        if not msg.get("result", {}).get("isError"):
            break
        if "contain secrets: " not in text:
            sys.exit(f"courier_send_repo failed: {resp.decode()[:500]}")
        refused += re.findall(r"([^\s;:]+) \(", text.split("contain secrets: ", 1)[1])
        src = os.path.join(work, "sample")
        sample_without(repo, src, refused)
    else:
        sys.exit("courier_send_repo kept refusing the sample")
    print(f"courier_send_repo result: {text}", file=sys.stderr)
    t2, raw, _ = rx.wait(rid_in, 310)
    rx.close()
    if b"repository" not in raw:
        sys.exit(f"the repository did not arrive: {raw.decode()[:500]}")
    files, binary = text_files(src)
    sizes = dict(files)
    return {"repo": label, "head": git(repo, "rev-parse", "--short", "HEAD").decode().strip(),
            "full_text_files": len(full), "full_text_bytes": sum(b for _, b in full), "refused": sorted(refused),
            "text_files": len(files), "binary_files": binary, "text_bytes": sum(sizes.values()),
            "send_req_bytes": req_bytes, "send_resp_bytes": len(resp), "inbox_bytes": len(raw), "seconds": round(t2 - t0, 3),
            "read": [[p, sizes[p]] for p in read if p in sizes]}


def tok(n):
    return f"{math.ceil(n / 4):,}"


def report(path, meta):
    r = {}
    with open(path) as f:
        for line in f:
            v = json.loads(line)
            r[v.pop("kind")] = v
    out = [f"# agentcourier bench, {meta['date']}, {meta['host']}", "",
           f"Machine: {meta['cpu']}, {meta['cores']} cores, Linux {meta['kernel']}. Binary: agentcourier {meta['version']} ({meta['profile']} build).",
           "All runs on this one machine: nodes talk over 127.0.0.1 TCP (or the relay named below), so network delay is close to zero.",
           "", "## Message latency", "",
           "Time from the sender's courier_send call to the receiver's waiting courier_inbox returning the message, both agents being",
           "long-lived `agentcourier mcp` sessions (JSON-RPC over stdin/stdout; process start-up not counted). One message at a time,",
           "3 warm-up messages not counted. Percentiles are nearest-rank.", "",
           "| Path | Messages | p50 ms | p95 ms | max ms | send call p50 ms |", "|---|---|---|---|---|---|"]
    relay = f"two nodes through relay {meta['relay']}" if meta["relay"] else "two nodes through a relay"
    for kind, label in [("lat_local", "same node (two agents, one machine)"), ("lat_tcp", "two nodes over local TCP"), ("lat_relay", relay)]:
        v = r.get(kind)
        if v:
            out.append(f"| {label} | {v['n']} | {v['p50']} | {v['p95']} | {v['max']} | {v['send_call_p50']} |")
        elif kind == "lat_relay":
            out.append(f"| {label} | not run (no relay codes given) | - | - | - | - |")
    out += ["", "Assumption: the receiving node's flood limit (`[guard] per_minute`, default 120 messages a minute per machine) was raised",
            "to 100000 for this run, so the numbers show the delivery path, not the limiter. With the default, a burst above 120 a minute",
            "from one machine is told to retry later.", "", "## File transfer", "",
            "One file sent with courier_send_file from node A to node B over local TCP. Time is from the sender's call to the receiver's",
            "waiting courier_inbox returning the file; MB/s is size divided by that time (MB = 10^6 bytes). The receiver accepts an",
            "unknown binary file only after a malware scan, so the binary run includes the scan; text files need none.", "",
            "| File | Receiver's scanner | Size | Seconds to receiver | MB/s | Sender's call returned after s | Same SHA-256 |",
            "|---|---|---|---|---|---|---|"]
    scanner = meta.get("scanner", "unknown")
    for kind, label in [("file_text", "random text (base64) | off"), ("file_scan", f"random binary | default (auto: {scanner} here)")]:
        v = r.get(kind)
        if v:
            same = "yes" if v["same_sha256"] else (f"no: secret-like strings masked ({v['redacted']} kind)" if v["redacted"] == 1 else f"no: secret-like strings masked ({v['redacted']} kinds)")
            out.append(f"| {label} | {v['bytes']:,} bytes | {v['seconds']} | {v['mb_s']} | {v['send_call_s']} | {same} |")
    if any(r.get(k) and not r[k]["same_sha256"] for k in ("file_text", "file_scan")):
        out += ["", "The receiver cleans received text files: strings that look like secrets or personal data are masked, and random base64",
                "sometimes contains such strings by chance, so its copy differs; the size above is the sent file."]
    v = r.get("repo")
    if not v:
        return "\n".join(out) + "\n"
    rd = sum(b for _, b in v["read"])
    out += ["", "## Sharing a repository: tokens", "",
            f"Sample: repository {v['repo']} at commit {v['head']}: {v['full_text_files']} tracked text files, {v['full_text_bytes']:,} bytes."]
    if v["refused"]:
        out += [f"courier_send_repo refused it: its secret check flagged {len(v['refused'])} files (here: code, docs and tests that handle keys and",
                f"secrets: {', '.join(v['refused'])}). So the run below sends a one-commit copy of HEAD without those files."]
    out += [f"Sent sample: {v['text_files']} text files ({v['binary_files']} binary files not counted).",
            "Token rule (an estimate, not a tokenizer count): about 4 bytes per token for code and English text, rounded up.",
            "Agent-side bytes are whole JSON-RPC lines from a real run between two nodes; the model sees a bit less (no JSON-RPC framing).", "",
            "| What lands in an agent's context | Bytes | Tokens (bytes/4) |", "|---|---|---|",
            f"| Pasting every sent text file into the chat | {v['text_bytes']:,} | {tok(v['text_bytes'])} |",
            f"| Sender: courier_send_repo request | {v['send_req_bytes']:,} | {tok(v['send_req_bytes'])} |",
            f"| Sender: courier_send_repo result | {v['send_resp_bytes']:,} | {tok(v['send_resp_bytes'])} |",
            f"| Receiver: courier_inbox result announcing the repository | {v['inbox_bytes']:,} | {tok(v['inbox_bytes'])} |"]
    for p, b in v["read"]:
        out.append(f"| Receiver then reads `{p}` | {b:,} | {tok(b)} |")
    total = v["send_req_bytes"] + v["send_resp_bytes"] + v["inbox_bytes"] + rd
    out += [f"| Total with courier (both agents, example reads included) | {total:,} | {tok(total)} |", "",
            f"Example question for the reads: {meta['question']}",
            f"The repository took {v['seconds']} s from the sender's call to the receiver's inbox (snapshot of HEAD, local TCP,",
            f"receiver's default scanner, {scanner} here, included)."]
    lt = r.get("lat_local")
    if lt:
        out += ["", "## Per-message overhead", "",
                f"A {lt['msg_bytes']}-byte message: the sender's courier_send request is {lt['send_req_bytes']} bytes and the receiver's",
                f"courier_inbox result is {lt['inbox_bytes']} bytes (sender, thread, time and ids around the text)."]
    return "\n".join(out) + "\n"


def main():
    cmd, a = sys.argv[1], sys.argv[2:]
    if cmd == "latency":
        res = latency(a[0], a[1], a[2], a[3], a[4], int(a[5]))
    elif cmd == "file":
        res = send_file(*a[:7])
    elif cmd == "repo":
        res = send_repo(a[0], a[1], a[2], a[3], a[4], a[5], [p for p in a[6].split(",") if p], a[7])
    elif cmd == "report":
        sys.stdout.write(report(a[0], json.loads(a[1])))
        return
    else:
        sys.exit(f"unknown command {cmd}")
    print(json.dumps(res))


if __name__ == "__main__":
    main()
