import json, sys, time, urllib.request, collections
C = "0x0963fd33df80c94360f2dc22e5c09517aee7ed5c"; T0 = "0xdca60c2087041cbb12d9a57628c6cad28ecbd0437e47c7ab6c3aa6e162bf4497"
API = "https://base-sepolia.blockscout.com/api"
def get(q):
    r = urllib.request.Request(API + "?" + q, headers={"User-Agent": "conformance-check/1"})
    return json.loads(urllib.request.urlopen(r, timeout=60).read())
logs, frm = [], 0
while True:
    d = get(f"module=logs&action=getLogs&fromBlock={frm}&toBlock=latest&address={C}")
    res = d.get("result") or []
    if not isinstance(res, list): print("api:", d); break
    logs += res
    if len(res) < 1000: break
    frm = int(res[-1]["blockNumber"], 16); logs = [l for l in logs if int(l["blockNumber"], 16) < frm]
    time.sleep(0.6)
seen = {}; [seen.setdefault((l["transactionHash"], l["logIndex"]), l) for l in logs]; logs = list(seen.values())
ok3 = [l for l in logs if len([t for t in l["topics"] if t]) == 3 and l["topics"][0].lower() == T0]
com = collections.Counter("0x" + l["topics"][2][-40:] for l in ok3)
dig = {l["topics"][1].lower() for l in ok3}
bn = sorted(int(l["blockNumber"], 16) for l in logs)
ts = sorted(int(l["timeStamp"], 16) for l in logs)
fmt = lambda t: time.strftime("%Y-%m-%d", time.gmtime(t))
print(f"logs {len(logs)} | 3 topics + canonical topic0: {len(ok3)} | other: {len(logs)-len(ok3)}")
print(f"blocks {bn[0]}..{bn[-1]} | dates {fmt(ts[0])}..{fmt(ts[-1])} | distinct digests {len(dig)}")
for a, n in com.most_common(): print(f"  committer {a}: {n}")
json.dump({"logs": len(logs), "canonical": len(ok3), "first_block": bn[0], "last_block": bn[-1], "digests": len(dig), "committers": dict(com)}, open(sys.argv[1], "w"))
