"""Run checker.verify over every vector in vectors.json and compare with `expect` as the vectors README defines it.
usage: python3 run_vectors.py <vectors.json> [--json out.json]"""
import hashlib, json, sys
from checker import verify

path = sys.argv[1]
raw = open(path, "rb").read()
doc = json.loads(raw)
rows, fails = [], 0
for v in doc["vectors"]:
    try:
        got = verify(v["inputs"])
    except Exception as e:
        got = {"result": "error", "conditions": [], "error": repr(e)}
    exp = v["expect"]
    ok = got.get("result") == exp.get("result") and set(got.get("conditions", [])) == set(exp.get("conditions", []))
    for k in ("disposition", "reason", "policy_refusal"):
        ok = ok and ((k in exp and got.get(k) == exp[k] and k in got) or (k not in exp and k not in got))
    fails += not ok
    rows.append({"id": v["id"], "pass": ok, "expect": exp, "got": got})
    if not ok:
        print("FAIL", v["id"], "| expect", json.dumps(exp, sort_keys=True), "| got", json.dumps(got, sort_keys=True))
print(f"vectors.json sha256 {hashlib.sha256(raw).hexdigest()}: {len(rows) - fails}/{len(rows)} pass")
if "--json" in sys.argv:
    json.dump({"vectors_sha256": hashlib.sha256(raw).hexdigest(), "pass": len(rows) - fails, "total": len(rows), "rows": rows},
              open(sys.argv[sys.argv.index("--json") + 1], "w"), indent=1)
sys.exit(1 if fails else 0)
