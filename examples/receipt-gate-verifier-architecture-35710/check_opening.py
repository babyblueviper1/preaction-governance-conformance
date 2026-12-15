#!/usr/bin/env python3
"""Opening check for a Receipt Gate proof shared OPENED (stdlib + cryptography only).

Usage: python3 -I check_opening.py <proof.json> <profile.json> [--mutants]

Rule (from the pack README, Vertice 2026-12-14):
  commitment = "sha256:" + hex(SHA-256(JCS(opening.content))), content = {domain, schemaVersion, blinding, values}
  values = exactly the profile's fields; inputDigest = hex(SHA-256(opening.toolInputJcs)); toolNameDigest = hex(SHA-256(opening.toolName))
"""
import copy, hashlib, json, re, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from check_bundle import jcs, H, sha, unhex, ed25519_ok, rfc9162_root, b64u  # noqa: E402

def run(p, prof, quiet=False):
    res = []
    def c(name, ok, d=""):
        res.append(ok)
        if not quiet: print(("PASS " if ok else "FAIL ") + name + (f"  ({d})" if d else ""))
    rec, sig = p["receipt"]["record"], p["receipt"]["signature"]
    o = p["opening"]; ct = o["content"]; v = ct["values"]
    pub = p["gate"]["publicKeyHex"]
    c("gate fingerprint = sha256(public key)", p["gate"]["fingerprint"] == sha(bytes.fromhex(pub)))
    c("receipt signature (Ed25519 over JCS(record))", ed25519_ok(pub, jcs(rec), sig["value"]))
    hd = p["batchHead"]["record"]
    c("batch head signature", ed25519_ok(pub, jcs(hd), p["batchHead"]["signature"]["value"]))
    c("headDigest = sha256(JCS(head))", hd["headDigest"] == sha(jcs(hd["head"])))
    m = p["merkle"]; h = hd["head"]
    root = rfc9162_root(H(b"\x00" + jcs(rec)), rec["sequence"] - h["firstSeq"], h["treeSize"], [unhex(x) for x in m["inclusionPath"]])
    c("RFC 9162 inclusion of the receipt in the batch root", root is not None and "sha256:" + root.hex() == h["root"],
      f"leaf {rec['sequence']-h['firstSeq']} of {h['treeSize']}")
    c("commitment = sha256(JCS(opening.content))", rec["commitment"] == sha(jcs(ct)))
    c("domain = profile.domain", ct["domain"] == prof["domain"])
    c("schemaVersion = profile.issueVersion = record.profileVersion", ct["schemaVersion"] == prof["issueVersion"] == rec["profileVersion"])
    c("record.profile = profile.profile", rec["profile"] == prof["profile"])
    c("blinding = 32 bytes, 64 lowercase hex", bool(re.fullmatch(r"[0-9a-f]{64}", ct["blinding"])))
    fields, extra = set(prof["fields"]), set(v) - set(prof["fields"])
    c("values cover every profile field", fields <= set(v), ",".join(sorted(fields - set(v))) or "")
    c("values hold only profile fields", not extra, ("extra: " + ",".join(sorted(extra))) if extra else "")
    c("inputDigest = sha256(toolInputJcs)", v["inputDigest"] == hashlib.sha256(o["toolInputJcs"].encode()).hexdigest())
    c("toolInputJcs is canonical JCS", jcs(json.loads(o["toolInputJcs"])).decode() == o["toolInputJcs"])
    c("toolNameDigest = sha256(toolName)", v["toolNameDigest"] == hashlib.sha256(o["toolName"].encode()).hexdigest(), o["toolName"])
    # 12-15 (Vertice negative vector N6): a value carried in the opening is receipt content only if its digest is committed.
    known = {"content", "toolName", "toolInputJcs"}
    if "toolResultJcs" in o:
        rd = v.get("resultDigest")
        c("carried toolResultJcs has a committed resultDigest", rd is not None, "resultDigest is null" if rd is None else "")
        if rd is not None:
            c("resultDigest = sha256(toolResultJcs)", rd == hashlib.sha256(o["toolResultJcs"].encode()).hexdigest())
        known.add("toolResultJcs")
    c("opening carries nothing else", set(o) <= known, ",".join(sorted(set(o) - known)))
    for k in ("sessionDigest", "toolClass", "event", "decision"):
        c(f"values.{k} = record.{k}", v.get(k) == rec.get(k))
    return all(res)

if __name__ == "__main__":
    p, prof = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
    ok = run(p, prof)
    if "--mutants" in sys.argv:
        def mut(desc, f):
            q = copy.deepcopy(p); f(q); print(("caught   " if not run(q, prof, quiet=True) else "MISSED   ") + desc)
        mut("tool input changed by one character", lambda q: q["opening"].__setitem__("toolInputJcs", q["opening"]["toolInputJcs"].replace("README", "README2")))
        mut("blinding changed", lambda q: q["opening"]["content"].__setitem__("blinding", "0" * 64))
        mut("tool name swapped", lambda q: q["opening"].__setitem__("toolName", "Bash"))
        mut("uncommitted result carried", lambda q: q["opening"].__setitem__("toolResultJcs", "{}"))
        mut("decision flipped in the opening", lambda q: q["opening"]["content"]["values"].__setitem__("decision", "deny"))
    sys.exit(0 if ok else 1)
