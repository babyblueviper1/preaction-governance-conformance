"""check_ots.py -- the Bitcoin leg of the rotation check: three heads' OpenTimestamps proofs against your own bitcoind.

Needs python-opentimestamps (pip install opentimestamps) and `bitcoin-cli` for a node you trust. Reads each proof, checks it commits
to the head file, checks the head file is the canonical record in the pack, and compares each attested message with that block's
merkle root on your node.

  python3 -I check_ots.py <evidence-pack dir>

  #33164  the pack's start checkpoint (all earlier history rests on it)
  #33377  the old key's cutoff head
  #35710  the batch head that commits to the rotation record #35709"""
import json, hashlib, subprocess, sys, datetime as D
from opentimestamps.core.timestamp import DetachedTimestampFile
from opentimestamps.core.serialize import StreamDeserializationContext
from opentimestamps.core.notary import BitcoinBlockHeaderAttestation


def cli(*a): return subprocess.check_output(["bitcoin-cli", *a]).decode().strip()
def jcs(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


P = sys.argv[1]; ok = True
chain = {e["record"]["sequence"]: e["record"] for e in json.load(open(P + "/bundle.json"))["chain"]}
for n in (33164, 33377, 35710):
    raw = open(f"{P}/anchors/head-{n}.json", "rb").read()
    d = DetachedTimestampFile.deserialize(StreamDeserializationContext(open(f"{P}/anchors/head-{n}.json.ots", "rb")))
    good = raw == jcs(chain[n]) and d.file_digest == hashlib.sha256(raw).digest()
    blocks = []
    for msg, att in d.timestamp.all_attestations():
        if isinstance(att, BitcoinBlockHeaderAttestation):
            hdr = json.loads(cli("getblockheader", cli("getblockhash", str(att.height))))
            match = msg[::-1].hex() == hdr["merkleroot"]; good &= match
            blocks.append(f"{att.height} ({D.datetime.fromtimestamp(hdr['time'], D.UTC):%Y-%m-%d %H:%M:%S}Z) {'MATCH' if match else 'MISMATCH'}")
    good &= bool(blocks); ok &= good
    print(f"#{n} {'PASS' if good else 'FAIL'}: " + ("; ".join(sorted(blocks)) or "no Bitcoin attestation yet"))
print("ALL PASS" if ok else "FAILURES"); sys.exit(0 if ok else 1)
