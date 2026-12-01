"""Adapter: the checks our deployed POST /payment-receipt + /verify-execution apply, with OUR recipes, run over a
vectors-x402-evidence-join case (the record's modelled ledger read stands in for the chain read we do ourselves).
Rules we do not evaluate never fire. --recipe suite uses the suite's offer digest ({accepted, resource}); default ours."""
import hashlib, json, sys
canon = lambda o: json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
sha = lambda b: hashlib.sha256(b).hexdigest()
def g(r, p):
    for k in p.split("."):
        if not isinstance(r, dict) or k not in r: return None
        r = r[k]
    return r
r = json.load(open(sys.argv[1])); suite = "--recipe" in sys.argv and sys.argv[sys.argv.index("--recipe") + 1] == "suite"
mode = sys.argv[sys.argv.index("--recipe") + 1] if "--recipe" in sys.argv else "ours"
if mode == "deployed":   # ask the deployed POST /payment-receipt for offer_digest (Exhibit 3 verdict as the carrier)
    import os, urllib.request
    fx = json.load(open(os.environ["EX3_FIXTURE"]))
    q = json.dumps({"event": fx["review_response"]["proof"]["event"], "args": fx["args"],
                    "accepted": g(r, "offer.accepted"), "resource": g(r, "offer.resource")}).encode()
    rq = urllib.request.Request(os.environ.get("RECEIPT_URL", "https://api.babyblueviper.com/payment-receipt"), data=q,
                                headers={"content-type": "application/json", "User-Agent": "x402join-run/1"})
    resp = json.loads(urllib.request.urlopen(rq, timeout=60).read())
    terms = (resp.get("receipt") or resp).get("offer_digest")
else:
    terms = sha(canon({"accepted": g(r, "offer.accepted"), "resource": g(r, "offer.resource")})) if suite else sha(canon(g(r, "offer.accepted")))
L = g(r, "settlement.ledger"); fac = g(r, "settlement.facilitator.transaction")
checks = [
  ("offer_digest_mismatch", "R", terms != g(r, "offer.digest")),                       # terms_hash recompute
  ("payment_not_for_offer", "R", g(r, "payment.offer_digest") != g(r, "offer.digest")),  # verdict args carry terms_hash
  ("payee_not_offer_payee", "R", g(r, "payment.authorization.to") != g(r, "offer.accepted.payTo")),
  ("amount_not_offer_amount", "R", g(r, "payment.authorization.value") != g(r, "offer.accepted.amount")),
  ("settlement_reference_missing", "I", not g(r, "receipt.transaction") and L is None),
  ("settlement_conflict", "R", bool((g(r, "receipt.transaction") and g(r, "receipt.transaction") != fac) or
      (L is not None and ((g(r, "settlement.facilitator.success") is True and g(r, "settlement.ledger.status") != "success") or g(r, "settlement.ledger.transaction") != fac)))),
  ("ledger_transfer_not_offer_terms", "R", L is not None and any(g(r, a) != g(r, b) for a, b in (
      ("settlement.ledger.network", "offer.accepted.network"), ("settlement.ledger.asset", "offer.accepted.asset"),
      ("settlement.ledger.to", "offer.accepted.payTo"), ("settlement.ledger.value", "offer.accepted.amount"),
      ("settlement.ledger.from", "payment.authorization.from")))),
  ("settlement_asserted_by_facilitator_only", "I", L is None),
  ("delivery_digest_mismatch", "R", g(r, "delivery.body_sha256") != sha(str(g(r, "delivery.body")).encode()) or g(r, "receipt.delivery_digest") != g(r, "delivery.body_sha256")),
]
for code, kind, fires in checks:
    if fires:
        d = "indeterminate" if kind == "I" else "rejected"
        print(json.dumps({"decision": d, "reason": code})); sys.exit(2 if kind == "I" else 1)
print(json.dumps({"decision": "accepted", "reason": "join_holds"})); sys.exit(0)
