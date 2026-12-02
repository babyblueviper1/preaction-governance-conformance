"""Check the two ERC-8183 jobs in run.json from public data only: a Base Sepolia RPC and the signed verdict events.
Standard library + this folder's bip340.py. No call to invinoveritas.  usage: python3 check.py [--rpc https://sepolia.base.org]

For each job: (1) the evaluator's terminal log (JobCompleted / JobRejected) carries reason == the verdict's decision_ref;
(2) the money followed it (PaymentReleased to the provider / Refunded to the client) in the same transaction; (3) the provider's
JobSubmitted deliverable == sha256(deliverable_text) == the verdict's signed artifact_hash; (4) the verdict event id is the
NIP-01 hash and its BIP-340 signature verifies under the event pubkey (our published verdict key); (5) the evaluator is a
different address from client and provider (separation only: all three accounts are ours, see README)."""
import hashlib, json, os, sys, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import bip340

RPC = sys.argv[sys.argv.index("--rpc") + 1] if "--rpc" in sys.argv else "https://sepolia.base.org"
run = json.load(open(os.path.join(HERE, "run.json")))
ok = True
def check(name, cond):
    global ok; ok &= bool(cond); print(("PASS " if cond else "FAIL ") + name)
def rpc(m, p):
    q = json.dumps({"jsonrpc": "2.0", "id": 1, "method": m, "params": p}).encode()
    return json.loads(urllib.request.urlopen(urllib.request.Request(RPC, data=q, headers={"Content-Type": "application/json", "User-Agent": "c/1"}), timeout=30).read())["result"]
# keccak topic hashes of the ERC-8183 events are in topics.json (stdlib has no keccak; recompute with any keccak tool)
TOPICS = {
 "JobSubmitted(uint256,address,bytes32)": None, "JobCompleted(uint256,address,bytes32)": None, "JobRejected(uint256,address,bytes32)": None,
 "PaymentReleased(uint256,address,uint256)": None, "Refunded(uint256,address,uint256)": None}
TOPICS.update(json.load(open(os.path.join(HERE, "topics.json"))))
inv = {v: k for k, v in TOPICS.items()}
acc = run["accounts"]
check("evaluator differs from client and provider (separation, not independence)", len({a.lower() for a in acc.values()}) == 3)
for j in run["jobs"]:
    print(f"== job {j['jobId']} {j['label']}: verdict {j['verdict']} ({j['confidence']})")
    steps = {s["step"]: s for s in j["steps"] if "tx" in s}
    term = steps.get("complete") or steps.get("reject")
    logs = rpc("eth_getTransactionReceipt", [term["tx"]])["logs"]
    by = {inv.get(l["topics"][0]): l for l in logs if l["topics"][0] in inv}
    kind = "JobCompleted(uint256,address,bytes32)" if "complete" in steps else "JobRejected(uint256,address,bytes32)"
    lg = by.get(kind)
    check(f"{kind.split('(')[0]} emitted for job {j['jobId']}", lg is not None and int(lg["topics"][1], 16) == j["jobId"])
    check("reason == the verdict's decision_ref", lg is not None and lg["data"][2:66] == j["decision_ref"].split(":")[1])
    if "complete" in steps:
        pr = by.get("PaymentReleased(uint256,address,uint256)")
        check("PaymentReleased to the provider in the same tx", pr is not None and pr["topics"][2][-40:] == acc["provider"].lower()[2:])
    else:
        rf = by.get("Refunded(uint256,address,uint256)")
        check("Refunded to the client in the same tx", rf is not None and rf["topics"][2][-40:] == acc["client"].lower()[2:])
    dh = hashlib.sha256(j["deliverable_text"].encode()).hexdigest()
    sub = steps.get("submit")
    if sub:
        sl = [l for l in rpc("eth_getTransactionReceipt", [sub["tx"]])["logs"] if inv.get(l["topics"][0]) == "JobSubmitted(uint256,address,bytes32)"]
        check("JobSubmitted deliverable == sha256(deliverable_text)", sl and sl[0]["data"][-64:] == dh)
    else:
        check("JobSubmitted deliverable == sha256(deliverable_text) (submitted before a resume; compare run.json deliverable)", j["deliverable"][2:] == dh)
    ev = j["verdict_event"]; content = json.loads(ev["content"])
    check("verdict signs artifact_hash == sha256(deliverable_text)", content.get("artifact_hash") == dh)
    check("verdict decision_ref == run decision_ref", content.get("decision_ref") == j["decision_ref"])
    ser = json.dumps([0, ev["pubkey"], ev["created_at"], ev["kind"], ev["tags"], ev["content"]], separators=(",", ":"), ensure_ascii=False)
    eid = hashlib.sha256(ser.encode()).hexdigest()
    check("verdict event id == NIP-01 hash", eid == ev["id"])
    check("verdict BIP-340 signature verifies", bip340.verify(bytes.fromhex(ev["pubkey"]), bytes.fromhex(eid), bytes.fromhex(ev["sig"])))
print("ALL PASS" if ok else "SOME CHECKS FAILED"); sys.exit(0 if ok else 1)
