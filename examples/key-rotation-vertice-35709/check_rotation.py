"""check_rotation.py -- independent check of a Receipt Gate key rotation (Vertice Criativo, rotation record #35709, 2026-12-13).

Python 3 standard library only (ed25519.py next to this file). No network.

  python3 -I check_rotation.py <evidence-pack dir> <rotation-35709.json>

Inputs, pinned by SHA-256 (the script refuses others):
  rotation-35709.json  from verticecriativo/receipt-gate-evidence, notices/2026-12-12-key-exposure/ (commit ec592c2 / 240e348)
  bundle.json          from evidence-pack-2026-12-12_2026-12-13-2026-12-13T164401.zip (zip sha256 ce692914...45a5),
                       sent by the gate owner on 2026-12-13

What it checks (each line prints PASS/FAIL):
  R1 the rotation record's Ed25519 signature verifies over JCS(record) under newPublicKeyHex, and sha256(newPublicKeyHex) is the new pin
  R2 one changed field (cutoff.sequence 33377 -> 33378) makes R1 fail
  C1 the pack's chain is contiguous #33164..#36577 and every previousRecordDigest = sha256(JCS(previous record))
  C2 every record's signature verifies: old key for #33164..#35708, new key from #35709 on; no old-key signature after #35708
  C3 the pack's #35709 is byte-for-byte the published rotation record (record and signature)
  C4 sha256(JCS(#35708)) = gapStatement.chainHeadDigest = the rotation's previousRecordDigest; sha256(JCS(#33377)) = cutoff.headDigest
  C5 the gap statement covers exactly cutoff.sequence+1 .. rotation.sequence-1
  M1 batch-001274's RFC 9162 root (records #35687..#35709, which include the rotation) recomputes to head #35710's root
  H1 the old key's continuity signature verifies over JCS of the six handover fields (definition: the notice at 240e348), and fails with cutoff 33378

What it does NOT check: Bitcoin. check_ots.py does that (needs python-opentimestamps and a bitcoind you trust). Nor who held the
old key after the exposure: a record the old key signed after 10:30:40 UTC counts here only through the new key's gap statement."""
import hashlib, json, os, sys, base64
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ed25519

PINS = {"rotation": "936f8735d1036c94fadaff8ddc955ca5907a88ac15e54b6acbaadac3dd81ea2b",
        "bundle": "16ea13dd6d2471cf505da7ca124e62be146e9ae6b258f9b2b83b846d03464ec7"}
OLD = bytes.fromhex("c161386c63d2f55f0a32be329fb603507b1dbec9661925041a10c0f39830912a")   # 12 Dec notice
HANDOVER = ("gateId", "oldFingerprint", "newFingerprint", "newPublicKeyHex", "cutoff")


def jcs(o):
    def chk(x):
        if isinstance(x, float): raise SystemExit("float in a record: this checker's JCS does not handle numbers beyond integers")
        if isinstance(x, dict): [chk(v) for v in x.values()]
        if isinstance(x, list): [chk(v) for v in x]
    chk(o)
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def b64u(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
def dg(r): return "sha256:" + hashlib.sha256(jcs(r)).hexdigest()


def main():
    pack, rotf = sys.argv[1], sys.argv[2]
    for name, path in (("rotation", rotf), ("bundle", os.path.join(pack, "bundle.json"))):
        h = hashlib.sha256(open(path, "rb").read()).hexdigest()
        if h != PINS[name]: raise SystemExit(f"{name} sha256 {h} is not the pinned input")
    rot = json.load(open(rotf)); rec = rot["record"]
    chain = json.load(open(os.path.join(pack, "bundle.json")))["chain"]
    NEW = bytes.fromhex(rec["newPublicKeyHex"]); res = {}
    sig = b64u(rot["signature"]["value"])
    res["R1"] = ed25519.verify(NEW, jcs(rec), sig) and "sha256:" + hashlib.sha256(NEW).hexdigest() == rec["newFingerprint"]
    bad = json.loads(json.dumps(rec)); bad["cutoff"]["sequence"] = 33378
    res["R2"] = not ed25519.verify(NEW, jcs(bad), sig)
    seqs = [e["record"]["sequence"] for e in chain]
    links = all(chain[i]["record"]["previousRecordDigest"] == dg(chain[i - 1]["record"]) for i in range(1, len(chain)))
    res["C1"] = seqs == list(range(33164, 36578)) and links
    print(f"   checking {len(chain)} signatures (pure-Python Ed25519, about a minute)", flush=True)
    c2 = True
    for e in chain:
        s = e["record"]["sequence"]; key = OLD if s <= 35708 else NEW
        if not ed25519.verify(key, jcs(e["record"]), b64u(e["signature"]["value"])): c2 = False; print(f"   C2 fails at #{s}")
    res["C2"] = c2
    by = {e["record"]["sequence"]: e for e in chain}
    res["C3"] = by[35709] == rot
    res["C4"] = (dg(by[35708]["record"]) == rec["gapStatement"]["chainHeadDigest"] == rec["previousRecordDigest"]
                 and dg(by[33377]["record"]) == rec["cutoff"]["headDigest"])
    g = rec["gapStatement"]
    res["C5"] = g["fromSequence"] == rec["cutoff"]["sequence"] + 1 and g["toSequence"] == rec["sequence"] - 1
    H = lambda x: hashlib.sha256(x).digest()
    def mth(v):
        if len(v) == 1: return v[0]
        k = 1
        while k * 2 < len(v): k *= 2
        return H(b"\x01" + mth(v[:k]) + mth(v[k:]))
    hd = by[35710]["record"]["head"]
    leaves = [H(b"\x00" + jcs(by[s]["record"])) for s in range(hd["firstSeq"], hd["lastSeq"] + 1)]
    res["M1"] = hd["firstSeq"] <= 35709 <= hd["lastSeq"] and "sha256:" + mth(leaves).hex() == hd["root"]
    ho = {k: rec[k] for k in HANDOVER}; ho["rotationPreviousRecordDigest"] = rec["previousRecordDigest"]
    cs = b64u(rec["continuity"]["value"]); ho2 = json.loads(json.dumps(ho)); ho2["cutoff"]["sequence"] = 33378
    res["H1"] = ed25519.verify(OLD, jcs(ho), cs) and not ed25519.verify(OLD, jcs(ho2), cs)
    for k, v in res.items(): print(f"{k} {'PASS' if v else 'FAIL'}")
    print("ALL PASS" if all(res.values()) else "FAILURES")
    sys.exit(0 if all(res.values()) else 1)


if __name__ == "__main__":
    main()
