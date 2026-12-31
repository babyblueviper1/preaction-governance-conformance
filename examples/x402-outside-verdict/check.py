"""Checks the two fields of an x402 `outside-verdict` that say WHAT was judged and WHY: deliverableHash and reasonCode.
Python 3, standard library only. `python3 check.py` runs cases.json; exit code 1 if any case comes out other than expected."""
import hashlib, json, os, sys

NOTHING = "0x" + hashlib.sha256(b"outside-verdict/v1/no-deliverable").hexdigest()
sha = lambda b: "0x" + hashlib.sha256(b).hexdigest()


def judged_bytes(delivered, part):
    """None = nothing arrived. With a part named in the agreed criteria: that member's canonical JSON, or no bytes if it is not there."""
    if delivered is None: return None
    raw = delivered.encode()
    if part is None: return raw
    body = json.loads(raw)
    return json.dumps(body[part], sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode() if part in body else b""


def check(case, codes, order):
    """The list of broken rules; empty = the verdict's two fields are right."""
    v, bad = case["verdict"], []
    if v["reasonCode"] not in codes: return ["unknown_code"]
    level = lambda c: codes[c]["level"]; arrival = codes[v["reasonCode"]]["arrival"]
    want = next(l for l in ("fail", "undecided", "pass") if any(level(c) == l for c in case["reasons"]))
    if v["reasonCode"] != min((c for c in case["reasons"] if level(c) == want), key=order.index): bad.append("not_the_deciding_code")
    j = judged_bytes(case["delivered"], case.get("part"))
    if v["deliverableHash"] != (NOTHING if j is None else sha(j)): bad.append("wrong_digest")
    # these three need only the signed struct, not the delivery
    if arrival == "none" and v["deliverableHash"] != NOTHING: bad.append("code_says_nothing_arrived")
    if arrival == "some" and v["deliverableHash"] == NOTHING: bad.append("code_says_something_arrived")
    if v["reasonCode"] == "judgment_empty" and v["deliverableHash"] != sha(b""): bad.append("empty_without_the_empty_digest")
    if case.get("first_deliverableHash") == v["deliverableHash"]: bad.append("redelivery_has_the_first_digest")
    return bad


if __name__ == "__main__":
    d = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "cases.json"), encoding="utf-8")); wrong = 0
    for c in d["cases"]:
        got = check(c, d["codes"], d["order"]); ok = got == c["broken_rules"]; wrong += not ok
        print("ok   " if ok else "WRONG", c["name"], "->", ", ".join(got) or "right")
    print(f"{len(d['cases']) - wrong} of {len(d['cases'])} as expected"); sys.exit(wrong > 0)
