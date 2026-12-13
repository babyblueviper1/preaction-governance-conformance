#!/usr/bin/env python3
"""check_mhw.py -- MHW-0 mutual head-witness checker (draft). Python 3 standard library only, no network.

Two hash-chained logs hold each other's heads. A third party checks both directions from public bytes:

  direction A->B "held in a log":   peer B writes peer A's signed head event into one of B's own chained entries.
  direction B->A "held as an event": peer A signs the exact bytes of peer B's served head and broadcasts them.

Usage:
  python3 check_mhw.py                 check the real data in data/ (exit 0 = every check passes)
  python3 check_mhw.py --vectors       run vectors.json: real cases must pass, every mutated case must fail
                                       with exactly the check ids it lists (exit 0 = all as expected)
"""
import copy, datetime, hashlib, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import bip340  # noqa: E402

# Everything peer-specific (keys, chain ids, schemas, file names) is in peers.json; SPEC.md speaks of log A and log B.
PEERS = json.load(open(os.path.join(HERE, "peers.json")))
A_PUBKEY = PEERS["A"]["pubkey"]
A_CHAIN_ID = PEERS["A"]["chain_id"]
A_HEAD_SCHEMA = PEERS["A"]["head_schema"]
A_WITNESS_SCHEMA = PEERS["A"]["witness_schema"]
B_HEAD_SCHEMA = PEERS["B"]["head_schema"]


def sha(b):
    return hashlib.sha256(b if isinstance(b, bytes) else b.encode()).hexdigest()


def canon_b(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def nip01_id(ev):
    return sha(json.dumps([0, ev["pubkey"], ev["created_at"], ev["kind"], ev["tags"], ev["content"]],
                          separators=(",", ":"), ensure_ascii=False))


def event_ok(ev, pubkey):
    """NIP-01 id + BIP-340 signature by `pubkey`. Returns a list of failed check ids."""
    bad = []
    if nip01_id(ev) != ev.get("id"):
        bad.append("ID")
    if ev.get("pubkey") != pubkey:
        bad.append("KEY")
    try:
        if not bip340.verify(bytes.fromhex(ev["pubkey"]), bytes.fromhex(ev["id"]), bytes.fromhex(ev["sig"])):
            bad.append("SIG")
    except Exception:
        bad.append("SIG")
    return bad


def load():
    jl = lambda f: [json.loads(l) for l in open(os.path.join(HERE, f)) if l.strip()]
    return {
        "b_entries": {r["n"]: r["served_bytes"] for r in jl(PEERS["B"]["entries_file"])},
        "a_holds": jl(PEERS["A"]["holds_file"]),
        "a_chain": jl(PEERS["A"]["chain_file"]),
        "a_declarations": [json.load(open(os.path.join(HERE, f))) for f in PEERS["A"]["declaration_files"]],
    }


def declared_collisions(data, a_chain_rows, fails):
    """Entry numbers log A declares as collisions, read ONLY from its signed declaration events (no constant in code).
    Each event must verify under A's key, its record must hash to record_sha256 and to the event's sha256 tag, and that
    hash must be A's chained content_hash for the entry the event names: the declaration is itself inside A's chain."""
    out = set()
    by_entry = {}
    for r in a_chain_rows:
        by_entry.setdefault(r["entry"], set()).add(r["content_hash"])
    for ev in data.get("a_declarations", []):
        bad = [f"A_DECLARATION_{x}" for x in event_ok(ev, A_PUBKEY)]
        tags = {t[0]: t[1] for t in ev.get("tags", []) if len(t) > 1}
        try:
            c = json.loads(ev["content"]); rec = c["record"]
            h = sha(json.dumps(rec, sort_keys=True, separators=(",", ":")))
        except Exception:
            bad.append("A_DECLARATION_CONTENT"); fails += bad; continue
        if h != c.get("record_sha256") or h != tags.get("sha256"):
            bad.append("A_DECLARATION_CONTENT")
        try:
            n = int(tags.get("entry"))
        except Exception:
            n = None
        if n is None or h not in by_entry.get(n, set()):
            bad.append("A_DECLARATION_NOT_IN_CHAIN")
        fails += [f"{x}@{ev.get('id', '')[:12]}" for x in bad]
        if not bad:
            out |= {int(x["entry"]) for x in rec.get("collisions", [])}
    return out


def b_chain(b_entries, anchor_n, anchor_head):
    """Recompute B's running head forward from a held head. Returns {n: entry_sha256} and the B entries parsed."""
    parsed = {n: json.loads(raw) for n, raw in b_entries.items()}
    heads, prev = {anchor_n: anchor_head}, anchor_head
    for n in sorted(k for k in parsed if k > anchor_n):
        e = parsed[n]
        o = {"n": n, "claim_sha256": e["claim_sha256"], "prev_entry_sha256": prev}
        if e.get("schema") is not None:
            o["schema"] = e["schema"]
        if e.get("created_at") is not None:
            o["created_at"] = e["created_at"]
        prev = sha(canon_b(o))
        heads[n] = prev
    return heads, parsed


def ts(x):
    if isinstance(x, (int, float)):
        return float(x)
    return datetime.datetime.fromisoformat(str(x).replace("Z", "+00:00")).timestamp()


def day(x):
    return datetime.datetime.fromtimestamp(ts(x), datetime.timezone.utc).date()


def check(data):
    """Returns (report rows, failed check ids)."""
    fails, rows = [], []
    a_rows = data["a_chain"]
    a_heads = {}
    for r in a_rows:
        a_heads.setdefault(r["entry"], set()).add(r["head_hash"])
    # A chain continuity (served rows): every head recomputes; each prev is a head of entry n-1; a second row for
    # one entry number is allowed only where the A log declares the collision.
    for r in a_rows:
        if sha(r["content_hash"] + "|" + r["prev_head_hash"]) != r["head_hash"]:
            fails.append(f"A_CHAIN_RECOMPUTE@{r['entry']}")
        if r["entry"] - 1 in a_heads and r["prev_head_hash"] not in a_heads[r["entry"] - 1]:
            fails.append(f"A_CHAIN_LINK@{r['entry']}")
    declared = declared_collisions(data, a_rows, fails)
    for n, hs in a_heads.items():
        if len(hs) > 1 and n not in declared:
            fails.append(f"A_UNDECLARED_COLLISION@{n}")

    # ---- direction B->A: A holds B's served head as a signed event ----------------------------------------
    holds = []
    for ev in data["a_holds"]:
        f = [f"B1_{x}" for x in event_ok(ev, A_PUBKEY)]
        tags = {t[0]: t[1] for t in ev.get("tags", []) if len(t) > 1}
        c = json.loads(ev["content"])
        if tags.get("schema") != A_WITNESS_SCHEMA or c.get("schema") != A_WITNESS_SCHEMA:
            f.append("B1_SCHEMA")
        body = c.get("body", "")
        if sha(body) != c.get("body_hash"):
            f.append("B2_BODY_HASH")
        try:
            b = json.loads(body)
        except Exception:
            b = {}
        marker = sha(canon_b({"n": b.get("n"), "schema": B_HEAD_SCHEMA, "prev_entry_sha256": b.get("head"), "head": b.get("head")}))
        if b.get("schema") != B_HEAD_SCHEMA or marker != b.get("entry_sha256") or b.get("prev_entry_sha256") != b.get("head"):
            f.append("B2_MARKER")
        holds.append({"ev": ev, "n": b.get("n"), "head": b.get("head"), "fails": f})
    holds.sort(key=lambda h: (h["n"] or 0))
    anchor = holds[0]
    b_heads, b_parsed = b_chain(data["b_entries"], anchor["n"], anchor["head"])
    for h in holds:
        if h is not anchor:
            if h["n"] not in b_heads:
                h["fails"].append("B3_OUT_OF_RANGE")
            elif b_heads[h["n"]] != h["head"]:
                h["fails"].append("B3_POSITION")
        be = b_parsed.get(h["n"])
        if be and be.get("created_at") is not None and ts(h["ev"]["created_at"]) < ts(be["created_at"]):
            h["fails"].append("B4_ORDER")
        rows.append(("B->A", f"B n={h['n']}", h["ev"]["id"][:12], day(h["ev"]["created_at"]).isoformat(), h["fails"] or "ok"))
        fails += [f"{x}@B{h['n']}" for x in h["fails"]]

    # ---- direction A->B: B holds A's signed head event inside its own chained entries -----------------------
    held_days = []
    for n in sorted(b_parsed):
        e = b_parsed[n]
        rc = e.get("record_canonical", "")
        if A_CHAIN_ID not in rc:
            continue
        f = []
        if sha(rc) != e.get("claim_sha256"):
            f.append("L1_CLAIM")
        if n not in b_heads:
            f.append("L2_OUT_OF_RANGE")
        rec = json.loads(rc)
        for i, hh in enumerate(rec.get("heads", [])):
            ev = json.loads(hh["event"])
            g = [f"L3_{x}" for x in event_ok(ev, A_PUBKEY)]
            tags = {t[0]: t[1] for t in ev.get("tags", []) if len(t) > 1}
            if ev.get("kind") != 30078 or tags.get("schema") != A_HEAD_SCHEMA:
                g.append("L3_SCHEMA")
            c = json.loads(ev["content"])
            if c.get("chain") != A_CHAIN_ID:
                g.append("L4_CHAIN")
            if sha(c["content_hash"] + "|" + c["prev_head_hash"]) != c["head_hash"]:
                g.append("L4_RECOMPUTE")
            if hh.get("entry") != c.get("entry"):
                g.append("L4_CLAIMED_ENTRY")
            if c["head_hash"] not in a_heads.get(c.get("entry"), set()):
                g.append("L4_NOT_IN_A_CHAIN")
            if e.get("created_at") is not None and ts(e["created_at"]) < ts(ev["created_at"]):
                g.append("L5_ORDER")
            note = " (declared collision)" if c.get("entry") in declared else ""
            rows.append(("A->B", f"B entry {n} holds A {c.get('entry')}{note}", ev["id"][:12], str(rec.get("date")), (f + g) or "ok"))
            fails += [f"{x}@L{n}.{i}" for x in f + g]
        held_days.append(day(e["created_at"]) if e.get("created_at") is not None else None)

    # ---- cadence: at least one hold per UTC day, each direction --------------------------------------------
    for name, days in (("A->B", held_days), ("B->A", [day(h["ev"]["created_at"]) for h in holds])):
        ds = sorted({x for x in days if x})
        for a, b in zip(ds, ds[1:]):
            if (b - a).days > 1:
                fails.append(f"C1_MISSED_DAY@{name}:{a}..{b}")
    # ---- mutual: every B entry that holds an A head lies inside B's chain as anchored by A's own holds -------
    last_b = max(h["n"] for h in holds)
    for n in sorted(b_parsed):
        if A_CHAIN_ID in b_parsed[n].get("record_canonical", "") and n > last_b:
            fails.append(f"M1_NOT_YET_ANCHORED@{n}")
    return rows, fails


def mutate(data, m):
    d = copy.deepcopy(data)
    op = m["op"]
    if op == "a_hold_body_byte":          # flip one byte of the witnessed body; the event is otherwise untouched
        ev = d["a_holds"][m["i"]]; c = json.loads(ev["content"]); c["body"] = c["body"].replace(m["from"], m["to"], 1)
        ev["content"] = json.dumps(c, ensure_ascii=False, separators=(",", ":"))
    elif op == "a_hold_resign":           # same content, re-signed by another key (a hold made by the wrong party)
        ev = d["a_holds"][m["i"]]; sk = hashlib.sha256(m["seed"].encode()).digest()
        ev["pubkey"] = bip340.pubkey(sk).hex(); ev["id"] = nip01_id(ev); ev["sig"] = bip340.sign(sk, bytes.fromhex(ev["id"])).hex()
    elif op == "a_hold_claims_other_n":   # A re-signs a hold whose body names one n but carries another n's head
        ev = d["a_holds"][m["i"]]; c = json.loads(ev["content"]); b = json.loads(c["body"])
        donor = json.loads(json.loads(d["a_holds"][m["donor"]]["content"])["body"])
        b["head"] = b["prev_entry_sha256"] = donor["head"]
        b["entry_sha256"] = sha(canon_b({"n": b["n"], "schema": B_HEAD_SCHEMA, "prev_entry_sha256": b["head"], "head": b["head"]}))
        c["body"] = json.dumps(b, indent=2); c["body_hash"] = sha(c["body"])
        ev["content"] = json.dumps(c, ensure_ascii=False, separators=(",", ":"))
        sk = hashlib.sha256(m["seed"].encode()).digest(); ev["pubkey"] = bip340.pubkey(sk).hex()
        ev["id"] = nip01_id(ev); ev["sig"] = bip340.sign(sk, bytes.fromhex(ev["id"])).hex()
    elif op == "b_entry_field":           # B rewrites one field of a holding entry and recomputes its claim hash
        e = json.loads(d["b_entries"][m["n"]]); rec = json.loads(e["record_canonical"])
        if m["field"] == "head_entry":
            rec["heads"][0]["entry"] = m["value"]
        elif m["field"] == "event_head_hash":
            ev = json.loads(rec["heads"][0]["event"]); c = json.loads(ev["content"]); c["head_hash"] = m["value"]
            ev["content"] = json.dumps(c, separators=(",", ":")); rec["heads"][0]["event"] = json.dumps(ev, separators=(",", ":"))
        e["record_canonical"] = json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        e["claim_sha256"] = sha(e["record_canonical"])
        d["b_entries"][m["n"]] = json.dumps(e)
    elif op == "b_entry_created_at":      # B back-dates a holding entry to before the event it holds
        e = json.loads(d["b_entries"][m["n"]]); e["created_at"] = m["value"]; d["b_entries"][m["n"]] = json.dumps(e)
    elif op == "b_drop_entries":          # a day with no hold: the B entries of that day are absent from the export
        for n in m["ns"]:
            d["b_entries"].pop(n, None)
    elif op == "a_drop_holds":            # A skipped a day: its hold events for those B entry numbers are absent
        d["a_holds"] = [ev for ev in d["a_holds"] if json.loads(json.loads(ev["content"])["body"]).get("n") not in m["ns"]]
    elif op == "a_decl_resign":           # the declaration event re-signed by another key: it no longer counts
        ev = d["a_declarations"][m["i"]]; sk = hashlib.sha256(m["seed"].encode()).digest()
        ev["pubkey"] = bip340.pubkey(sk).hex(); ev["id"] = nip01_id(ev); ev["sig"] = bip340.sign(sk, bytes.fromhex(ev["id"])).hex()
    elif op == "a_chain_dup":             # a second row for an entry number the A log has not declared
        r = dict(next(x for x in d["a_chain"] if x["entry"] == m["entry"])); r["content_hash"] = "00" * 32
        r["head_hash"] = sha(r["content_hash"] + "|" + r["prev_head_hash"]); d["a_chain"].append(r)
    else:
        raise SystemExit(f"unknown op {op}")
    return d


def main():
    data = load()
    if "--vectors" not in sys.argv:
        rows, fails = check(data)
        for r in rows:
            print(*r, sep="  |  ")
        print(f"\n{len(rows)} holds checked; " + ("ALL PASS" if not fails else f"FAIL: {fails}"))
        return 1 if fails else 0
    vec = json.load(open(os.path.join(HERE, "vectors.json")))
    ok = True
    for v in vec["cases"]:
        d = data
        for m in v.get("mutations", []):
            d = mutate(d, m)
        _, fails = check(d)
        ids = sorted({f.split("@")[0] for f in fails})
        good = ids == sorted(v["expect_fail"])
        ok &= good
        print(f"{'OK ' if good else 'BAD'} {v['id']:4} expect {v['expect_fail'] or 'pass'} got {ids or 'pass'}  -- {v['what']}")
    print("\nALL VECTORS AS EXPECTED" if ok else "\nVECTOR MISMATCH")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
