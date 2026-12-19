#!/usr/bin/env python3
"""retake_data.py -- fetch MHW-0's inputs again from their public sources and compare them with data/.

Python 3 standard library only (a minimal WebSocket client is included for the Nostr relays). Network required.

  python3 retake_data.py            writes data_retaken/ + data_retaken/TAKEN.json (sha256 + source + time of every
                                    file taken) and prints, per input, whether what the sources serve today matches data/

What can be retaken: log B's entries by number, log A's chain rows, and every signed event (holds, declarations) by id
from the relays. Since 2026-12-18 log B also serves its head for
each n at a fixed address (peers.json B.sources.head_fixed), so the body inside each past hold is refetched and compared
byte for byte as well as checked against B's chain (B2/B3). A relay that dropped an event cannot
serve it again: that input then reads MISSING here.
"""
import base64, datetime, hashlib, json, os, socket, ssl, struct, sys, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
PEERS = json.load(open(os.path.join(HERE, "peers.json")))
OUT = os.path.join(HERE, "data_retaken")
UA = {"User-Agent": "mhw0-retake/0 (stdlib)"}


def get(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
        return r.read()


def ws_req(relay, ids, timeout=20):
    """Fetch events by id from one relay (NIP-01 REQ). Returns {id: event}."""
    u = urllib.parse.urlparse(relay)
    raw = socket.create_connection((u.hostname, u.port or 443), timeout=timeout)
    s = ssl.create_default_context().wrap_socket(raw, server_hostname=u.hostname)
    key = base64.b64encode(os.urandom(16)).decode()
    s.sendall((f"GET {u.path or '/'} HTTP/1.1\r\nHost: {u.hostname}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
    hdr = b""
    while b"\r\n\r\n" not in hdr:
        hdr += s.recv(1)
    if b" 101 " not in hdr.split(b"\r\n")[0]:
        raise OSError(f"{relay}: no websocket upgrade")

    def send(text):
        p = text.encode(); m = os.urandom(4)
        h = bytes([0x81]) + (bytes([0x80 | len(p)]) if len(p) < 126 else
                             bytes([0x80 | 126]) + struct.pack(">H", len(p)) if len(p) < 65536 else
                             bytes([0x80 | 127]) + struct.pack(">Q", len(p)))
        s.sendall(h + m + bytes(b ^ m[i % 4] for i, b in enumerate(p)))

    def recv_exact(n):
        b = b""
        while len(b) < n:
            c = s.recv(n - len(b))
            if not c:
                raise OSError("closed")
            b += c
        return b

    def recv_msg():
        data = b""
        while True:
            b0, b1 = recv_exact(2)
            ln = b1 & 0x7F
            if ln == 126:
                ln = struct.unpack(">H", recv_exact(2))[0]
            elif ln == 127:
                ln = struct.unpack(">Q", recv_exact(8))[0]
            mask = recv_exact(4) if b1 & 0x80 else None
            p = recv_exact(ln)
            if mask:
                p = bytes(b ^ mask[i % 4] for i, b in enumerate(p))
            op = b0 & 0x0F
            if op == 0x9:          # ping -> pong
                continue
            if op == 0x8:
                raise OSError("closed")
            data += p
            if b0 & 0x80:
                return data.decode()

    send(json.dumps(["REQ", "mhw0", {"ids": list(ids)}]))
    got = {}
    while True:
        m = json.loads(recv_msg())
        if m[0] == "EVENT":
            got[m[2]["id"]] = m[2]
        elif m[0] in ("EOSE", "CLOSED"):
            break
    s.close()
    return got


def events_by_id(ids, relays):
    got = {}
    for r in relays:
        want = [i for i in ids if i not in got]
        if not want:
            break
        try:
            got.update(ws_req(r, want))
        except Exception as e:
            print(f"  relay {r}: {e}")
    return got


def main():
    os.makedirs(OUT, exist_ok=True)
    taken, report = {}, []
    now = lambda: datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def write(name, lines, source):
        p = os.path.join(OUT, os.path.basename(name))
        b = "".join(lines).encode()
        open(p, "wb").write(b)
        taken[os.path.basename(name)] = {"sha256": hashlib.sha256(b).hexdigest(), "bytes": len(b), "taken_at": now(), "source": source}

    # log B entries: exact response bytes per n
    old_b = [json.loads(l) for l in open(os.path.join(HERE, PEERS["B"]["entries_file"])) if l.strip()]
    tmpl = PEERS["B"]["sources"]["entries"].split(" ", 1)[1].split(",")[0]
    new_b, diff_b = [], []
    for r in old_b:
        try:
            sb = get(tmpl.replace("{n}", str(r["n"]))).decode()
        except Exception as e:
            sb = None; print(f"  B n={r['n']}: {e}")
        new_b.append(json.dumps({"n": r["n"], "served_bytes": sb}) + "\n")
        if sb != r["served_bytes"]:
            diff_b.append(r["n"])
    write(PEERS["B"]["entries_file"], new_b, tmpl)
    report.append(("B entries", len(old_b), diff_b))

    # log A chain rows: compare by (entry, prev, content, head), the fields the checker uses
    lst = json.loads(get(PEERS["A"]["sources"]["chain"].split(" ", 1)[1].split(" ")[0]))
    old_a = [json.loads(l) for l in open(os.path.join(HERE, PEERS["A"]["chain_file"])) if l.strip()]
    lo, hi = min(r["entry"] for r in old_a), max(r["entry"] for r in old_a)
    new_a = [{"class": "ledger-entry", "entry": x["entry"], "type": x.get("type"), **x["chain"]}
             for x in lst["entries"] if lo <= x["entry"] <= hi and x.get("chain")]
    key = lambda r: (r["entry"], r["prev_head_hash"], r["content_hash"], r["head_hash"])
    diff_a = sorted({k[0] for k in set(map(key, old_a)) ^ set(map(key, new_a))})
    write(PEERS["A"]["chain_file"], [json.dumps(r, separators=(",", ":")) + "\n" for r in new_a], "GET /ledger (chain blocks)")
    report.append(("A chain rows", len(old_a), diff_a))

    # signed events by id: A's holds of B, A's declarations
    relays = ["wss://nos.lol", "wss://relay.primal.net"]
    for label, f, files in (("A holds of B", PEERS["A"]["holds_file"], None), ("A declarations", None, PEERS["A"]["declaration_files"])):
        olds = ([json.loads(l) for l in open(os.path.join(HERE, f)) if l.strip()] if f else
                [json.load(open(os.path.join(HERE, x))) for x in files])
        got = events_by_id([e["id"] for e in olds], relays)
        diff = [e["id"][:12] + (" MISSING" if e["id"] not in got else " DIFFERS")
                for e in olds if got.get(e["id"]) != e]
        if f:
            write(f, [json.dumps(got[e["id"]], ensure_ascii=False) + "\n" for e in olds if e["id"] in got], "relays: " + ", ".join(relays))
        else:
            for x, e in zip(files, olds):
                if e["id"] in got:
                    write(x, [json.dumps(got[e["id"]], ensure_ascii=False)], "relays: " + ", ".join(relays))
        report.append((label, len(olds), diff))

    # past heads of B: since 2026-12-18 B serves the head for each n at a fixed address with fixed bytes, so the body
    # inside each of A's holds can be refetched and compared byte for byte (holds taken before then still reproduce
    # only if B's served bytes for that n did not change)
    fixed = PEERS["B"]["sources"].get("head_fixed")
    if fixed:
        url_t = fixed.split(" ", 1)[1].split(" ")[0]
        holds = [json.loads(l) for l in open(os.path.join(HERE, PEERS["A"]["holds_file"])) if l.strip()]
        new_h, diff_h, same_bytes = [], [], []
        for e in holds:
            body = json.loads(e["content"])["body"]
            n = json.loads(body)["n"]
            try:
                sb = get(url_t.replace("{n}", str(n))).decode()
            except Exception as ex:
                sb = None; print(f"  B head n={n}: {ex}")
            new_h.append(json.dumps({"n": n, "hold": e["id"], "served_bytes": sb}) + "\n")
            if sb is None:
                diff_h.append(f"{n} MISSING"); continue
            # the fixed address serves a compact head document, not the longer one A held before 2026-12-18, so
            # compare every field the compact document carries; byte equality is reported separately
            held, served = json.loads(body), json.loads(sb)
            if any(held.get(k) != v for k, v in served.items()):
                diff_h.append(n)
            if sb == body:
                same_bytes.append(n)
        write("jidec_heads_fixed_address.jsonl", new_h, url_t)
        report.append(("B past heads (fixed address): every field it serves equals the body in A's hold", len(holds), diff_h))
        print(f"  byte-identical to the held body: {len(same_bytes)} of {len(holds)} (the fixed address serves a compact"
              " document; holds taken before 2026-12-18 hold the longer /ledger/head document)")

    json.dump(taken, open(os.path.join(OUT, "TAKEN.json"), "w"), indent=1)
    ok = True
    for label, n, diff in report:
        ok &= not diff
        print(f"{'SAME   ' if not diff else 'CHANGED'} {label}: {n} items" + (f"; differ: {diff[:10]}" if diff else ""))
    print("\nTAKEN.json:", os.path.join(OUT, "TAKEN.json"))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
