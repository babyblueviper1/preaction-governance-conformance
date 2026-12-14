#!/usr/bin/env python3
"""Independent check of Receipt Gate's synthetic session-lifecycle pack (review pack v2, commit fa6d6a8).

Written from the pack's README and its signed data only; Vertice's verify-synthetic.mjs was not read or run.
Usage: python3 -I check_sessions.py <pack>/synthetic [--mutants]

Checks, for every record in receipts.jsonl:
  - gate fingerprint = sha256(raw 32-byte public key) and matches index.json; Ed25519 over JCS(record) under that key
  - the chain: sequence 1..N with no gap, previousRecordDigest = sha256(JCS(previous record)), the first is null
  - user statements (session-binding, session-marked-ended): Ed25519 over JCS(statement) by userPublicKeyHex,
    whose fingerprint is the statement's userKeyFingerprint
  - batch heads: RFC 9162 root over records firstSeq..lastSeq, headDigest = sha256(JCS(head)), previousHeadDigest chain
  - sessionDigest = sha256(utf8(session_id)) for every scenario (index.json sessionDigestRule)
For every session attestation, recomputed from the signed records alone:
  - chainHeadDigest = the attestation's own previousRecordDigest
  - receiptCount = records of that session in [seqFrom, seqTo]
  - sessionReceiptsDigest: the README does not state its preimage; the obvious readings are tried and the match is named
  - marks = every session-marked-ended record of the session in range, in order (receipt, route, acting key)
  - termination = the last end or mark in range, cleared by any later activity of the session (null while open)
For every mark: lastEventSeq is an activity receipt of the same session (tool-use, turn, session-start, session-end),
its issuedAt = lastEventAt, it is the latest such receipt before the mark, and issuedAt(mark) - lastEventAt >= markIdleMs.
For every owner override: it falls inside a maintenance interval turned on (and not yet off) by setting-change records.
Refused attempts: no record carries the stranger key's fingerprint.
--mutants: S4's marks emptied, one mark's markIdleMs raised, one byte of a tool-use flipped -- each must FAIL.
"""
import copy, hashlib, json, sys
from datetime import datetime
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_bundle import jcs, sha, ed25519_ok  # noqa: E402

ACTIVITY = {"tool-use", "turn", "session-start", "session-end"}


def ms(t):
    return datetime.fromisoformat(t.replace("Z", "+00:00")).timestamp() * 1000


def mth(leaves):
    if len(leaves) == 1:
        return leaves[0]
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return hashlib.sha256(b"\x01" + mth(leaves[:k]) + mth(leaves[k:])).digest()


def sdig(rec):
    return rec.get("sessionDigest") or (rec.get("statement") or {}).get("sessionDigest")


def run(R, I, quiet=False):
    res = []

    def out(status, name, detail=""):
        res.append(status)
        if not quiet:
            print(f"{status:<15} {name}" + (f"  ({detail})" if detail else ""))

    def check(name, ok, detail=""):
        out("PASS" if ok else "FAIL", name, detail)

    g = I["gate"]
    pub = g["publicKeyHex"]
    check("gate fingerprint = sha256(public key) = index.json", sha(bytes.fromhex(pub)) == g["fingerprint"])
    recs = [r["record"] for r in R]
    bad = [r["record"]["sequence"] for r in R if not ed25519_ok(pub, jcs(r["record"]), r["signature"]["value"])]
    check(f"{len(R)} records: Ed25519 over JCS(record) under the gate key", not bad, f"bad: {bad}" if bad else "")
    seqs = [r["sequence"] for r in recs]
    check("sequence 1..N, no gap", seqs == list(range(1, len(recs) + 1)))
    brk = [r["sequence"] for i, r in enumerate(recs)
           if r["previousRecordDigest"] != (None if i == 0 else sha(jcs(recs[i - 1])))]
    check("previousRecordDigest = sha256(JCS(previous record))", not brk, f"breaks at {brk}" if brk else "")

    ub = []
    n_user = 0
    for r in recs:
        if "userSignature" in r:
            n_user += 1
            st = r["statement"]
            ok = (sha(bytes.fromhex(r["userPublicKeyHex"])) == st["userKeyFingerprint"]
                  and ed25519_ok(r["userPublicKeyHex"], jcs(st), r["userSignature"]["value"]))
            if not ok:
                ub.append(r["sequence"])
    check(f"{n_user} user statements: Ed25519 over JCS(statement), key fingerprint = userKeyFingerprint", not ub,
          f"bad: {ub}" if ub else "")

    prev_hd = None
    hb = []
    heads = [r for r in recs if r["kind"] == "batch-head"]
    for h in heads:
        hd = h["head"]
        leaves = [hashlib.sha256(b"\x00" + jcs(recs[s - 1])).digest() for s in range(hd["firstSeq"], hd["lastSeq"] + 1)]
        if not ("sha256:" + mth(leaves).hex() == hd["root"] and hd["treeSize"] == len(leaves)
                and h["headDigest"] == sha(jcs(hd)) and hd["previousHeadDigest"] == prev_hd):
            hb.append(h["sequence"])
        prev_hd = h["headDigest"]
    check(f"{len(heads)} batch heads: RFC 9162 root, headDigest = sha256(JCS(head)), previousHeadDigest chain", not hb,
          f"bad: {hb}" if hb else "")

    sd = [s["id"] for s in I["scenarios"] if hashlib.sha256(s["sessionId"].encode()).hexdigest() != s["sessionDigest"]]
    check(f"{len(I['scenarios'])} scenarios: sessionDigest = sha256(utf8(session_id))", not sd, f"bad: {sd}" if sd else "")

    stranger = [k["fingerprint"] for k in I["userKeys"] if "stranger" in k["name"]]
    hits = [r["sequence"] for r in recs if stranger and stranger[0] in json.dumps(r)]
    check("refused attempts left no receipt (no record carries the stranger key)", not hits, f"at {hits}" if hits else "")

    # maintenance intervals from setting-change records
    maint = []
    for r in recs:
        if r["kind"] == "setting-change" and r.get("setting") == "maintenanceUntil":
            if r["value"] is True:
                maint.append([ms(r["issuedAt"]), ms(r["until"]), r["sequence"], None])
            elif maint and maint[-1][3] is None:
                maint[-1][3] = r["sequence"]
                maint[-1][1] = min(maint[-1][1], ms(r["issuedAt"]))

    # marks
    print("== marks (idle rule, override inside maintenance)") if not quiet else None
    for r in recs:
        if r["kind"] != "session-marked-ended":
            continue
        s = r["sequence"]
        le = recs[r["lastEventSeq"] - 1]
        act_before = [x for x in recs[:s - 1] if sdig(x) == r["sessionDigest"] and x["kind"] in ACTIVITY]
        check(f"mark #{s}: lastEventSeq #{r['lastEventSeq']} is the session's latest activity receipt, issuedAt = lastEventAt",
              le["kind"] in ACTIVITY and sdig(le) == r["sessionDigest"] and le["issuedAt"] == r["lastEventAt"]
              and act_before and act_before[-1]["sequence"] == r["lastEventSeq"])
        gap = ms(r["issuedAt"]) - ms(r["lastEventAt"])
        check(f"mark #{s}: issuedAt - lastEventAt >= markIdleMs", gap >= r["markIdleMs"], f"{gap:.0f} ms >= {r['markIdleMs']}")
        if r["by"] == "owner-override":
            t = ms(r["issuedAt"])
            inside = [m for m in maint if m[0] <= t < m[1] and m[2] < s and (m[3] is None or m[3] > s)]
            check(f"mark #{s}: owner override inside a maintenance interval in the chain", bool(inside),
                  f"on #{inside[0][2]}, off #{inside[0][3]}" if inside else "")

    # attestations
    print("== session attestations (recomputed from the signed records)") if not quiet else None
    for r in recs:
        if r["kind"] != "session-attestation":
            continue
        st = r["statement"]
        s, d = r["sequence"], st["sessionDigest"]
        a, b = st["seqFrom"], st["seqTo"]
        mine = [x for x in recs if a <= x["sequence"] <= b and sdig(x) == d]
        check(f"attestation #{s}: chainHeadDigest = its previousRecordDigest", st["chainHeadDigest"] == r["previousRecordDigest"])
        check(f"attestation #{s}: receiptCount = session records in #{a}..#{b}", st["receiptCount"] == len(mine),
              f"{st['receiptCount']} vs {len(mine)}")
        signed = [R[x["sequence"] - 1] for x in mine]
        cands = {
            "sha256(JCS([records]))": sha(jcs(mine)),
            "sha256(JCS([signed receipts]))": sha(jcs(signed)),
            "sha256(JCS([record digests]))": sha(jcs([sha(jcs(x)) for x in mine])),
            "sha256(concat raw record digests)": sha(b"".join(hashlib.sha256(jcs(x)).digest() for x in mine)),
            "sha256(newline-joined JCS records)": sha(b"\n".join(jcs(x) for x in mine)),
            "RFC 9162 root over the session's records": "sha256:" + mth([hashlib.sha256(b"\x00" + jcs(x)).digest() for x in mine]).hex(),
        }
        hit = [k for k, v in cands.items() if v == st["sessionReceiptsDigest"]]
        out("PASS" if hit else "UNDERSPECIFIED", f"attestation #{s}: sessionReceiptsDigest recomputes",
            hit[0] if hit else "none of the obvious readings")
        marks = [{"receipt": x["sequence"], "route": x["by"],
                  "actingKeyFingerprint": x["statement"]["userKeyFingerprint"]} for x in mine if x["kind"] == "session-marked-ended"]
        got = [{k: m.get(k) for k in ("receipt", "route", "actingKeyFingerprint")} for m in st["marks"]]
        check(f"attestation #{s}: marks = every mark in range, in order", got == marks, f"{len(marks)} mark(s)")
        term = None
        for x in mine:
            if x["kind"] == "session-end":
                term = {"route": "agent", "receipt": x["sequence"]}
            elif x["kind"] == "session-marked-ended":
                term = {"route": x["by"], "receipt": x["sequence"]}
            elif x["kind"] in ACTIVITY and term is not None:
                term = None   # activity after an end or mark reopens the session
        t = st["termination"]
        gt = None if t is None else {"route": t.get("route"), "receipt": t.get("receipt")}
        check(f"attestation #{s}: termination (route, receipt) = last end/mark not followed by activity", gt == term,
              f"{term}")
        if t is not None:
            binds = [x for x in mine if x["kind"] == "session-binding"]
            if binds:
                check(f"attestation #{s}: termination.boundKeyFingerprint = the session's bound key",
                      t.get("boundKeyFingerprint") == binds[-1]["statement"]["userKeyFingerprint"])
    return res


def main():
    d = Path(sys.argv[1])
    I = json.loads((d / "index.json").read_text())
    R = [json.loads(l) for l in (d / "receipts.jsonl").read_text().splitlines() if l.strip()]
    res = run(R, I)
    print(f"\nRESULT: {res.count('FAIL')} FAIL, {res.count('UNDERSPECIFIED')} UNDERSPECIFIED, {res.count('PASS')} PASS")
    rc = 1 if "FAIL" in res else 0
    if "--mutants" in sys.argv:
        print("\n== mutants (each must FAIL)")
        muts = []
        m = copy.deepcopy(R)
        s4 = next(s for s in I["scenarios"] if s["id"] == "S4")["attestationSeq"]
        m[s4 - 1]["record"]["statement"]["marks"] = []
        muts.append(("S4 attestation marks emptied", m))
        m = copy.deepcopy(R)
        mk = next(r for r in m if r["record"]["kind"] == "session-marked-ended")
        mk["record"]["markIdleMs"] = 10 ** 9
        muts.append((f"mark #{mk['record']['sequence']} markIdleMs raised", m))
        m = copy.deepcopy(R)
        tu = next(r for r in m if r["record"]["kind"] == "tool-use")
        tu["record"]["decision"] = "refuse" if tu["record"].get("decision") != "refuse" else "allow"
        muts.append((f"tool-use #{tu['record']['sequence']} decision flipped", m))
        for name, mm in muts:
            r_ = run(mm, I, quiet=True)
            ok = "FAIL" in r_
            print(f"{'PASS' if ok else 'FAIL':<15} mutant fails: {name}  ({r_.count('FAIL')} checks fail)")
            rc |= 0 if ok else 1
    sys.exit(rc)


if __name__ == "__main__":
    main()
