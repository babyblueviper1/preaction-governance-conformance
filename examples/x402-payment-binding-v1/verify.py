#!/usr/bin/env python3
"""x402-payment-binding/v1 verifier (invinoveritas, 2026-11-26; x402-foundation/tsc#21, probityai/agent-evidence-vectors v0.39.0).

An independent implementation written from the suite's stated semantics (README + profile.json), not from its reference
checker. Two verdicts per record, each in the Evidence Chain RFP's four states:
  authorization: does the record identify ONE EIP-3009 authorization by its full scope (network, asset, payer, nonce)?
  settlement:    does the chain read identify the Transfer log that settled that authorization?
Contract: x402_payment_binding_verify.py <case.json> --json  -> {"authorization": {state, reason}, "settlement": {state, reason}}
exit 0 = both verified, 1 = either contradicted, 2 = otherwise. Stdlib only, offline (judges the chain read the record carries).
"""
import json, re, sys

V1 = {"abstract": "eip155:2741", "abstract-testnet": "eip155:11124", "avalanche": "eip155:43114", "avalanche-fuji": "eip155:43113",
      "base": "eip155:8453", "base-sepolia": "eip155:84532", "celo": "eip155:42220", "educhain": "eip155:41923", "ethereum": "eip155:1",
      "flare": "eip155:14", "hemi": "eip155:43111", "hemi-testnet": "eip155:743111", "iotex": "eip155:4689", "megaeth": "eip155:4326",
      "monad": "eip155:143", "monad-testnet": "eip155:10143", "peaq": "eip155:3338", "polygon": "eip155:137", "polygon-amoy": "eip155:80002",
      "sei": "eip155:1329", "sei-testnet": "eip155:1328", "skale-base-sepolia": "eip155:324705682", "stable": "eip155:988",
      "stable-testnet": "eip155:2201", "story": "eip155:1514"}   # x402 v1 names, from the suite's profile.json at v0.39.0
CAIP2 = re.compile(r"^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}$")


def net(x):
    """Served form -> canonical CAIP-2, or None when no mapping names it (the comparison stays unresolved)."""
    if not isinstance(x, str): return None
    if x in V1: return V1[x]
    return x if CAIP2.match(x) else None


def lc(x): return x.lower() if isinstance(x, str) else x
def v(state, reason): return {"state": state, "reason": reason}


def authorization(rec):
    b = rec.get("binding") or {}
    if b.get("kind") == "accepted_option":
        o = (rec.get("offer") or {}).get("accepted") or {}
        logs = ((rec.get("chain_read") or {}).get("logs")) or []
        fits = [l for l in logs if l.get("event") == "Transfer" and lc(l.get("address")) == lc(o.get("asset"))
                and lc(l.get("to")) == lc(o.get("payTo")) and str(l.get("value")) == str(o.get("amount"))]
        # an option never names one authorization; more than one fitting payment is the sharper reason
        return v("indeterminate", "option_fits_more_than_one_payment" if len(fits) > 1 else "bound_by_accepted_option_only"), None
    a = b.get("authorization") or {}
    if not all(a.get(k) for k in ("network", "asset", "payer", "nonce")):
        return v("indeterminate", "authorization_scope_incomplete"), None
    n = net(a["network"])
    if n is None:
        return v("indeterminate", "binding_network_unknown"), None
    pa = (rec.get("payment") or {}).get("authorization") or {}
    if lc(pa.get("from")) != lc(a["payer"]) or lc(pa.get("nonce")) != lc(a["nonce"]):
        return v("contradicted", "binding_not_record_authorization"), None
    return v("verified", "authorization_identified"), {"network": n, "asset": lc(a["asset"]), "payer": lc(a["payer"]),
                                                       "nonce": lc(a["nonce"]), "pay": pa}


def settlement(rec, auth):
    if auth is None:
        return v("indeterminate", "authorization_not_identified")
    cr = rec.get("chain_read")
    if not cr:
        return v("not_evaluated", "no_chain_read")
    if cr.get("status") != "ok":
        return v("indeterminate", "chain_read_failed")
    if net(cr.get("network")) != auth["network"]:
        return v("indeterminate", "chain_read_not_bound_network")
    logs = cr.get("logs") or []
    mine = lambda l: lc(l.get("address")) == auth["asset"] and lc(l.get("authorizer")) == auth["payer"] and lc(l.get("nonce")) == auth["nonce"]
    if any(l.get("event") == "AuthorizationCanceled" and mine(l) for l in logs):
        return v("contradicted", "authorization_canceled")
    used = [l for l in logs if l.get("event") == "AuthorizationUsed" and mine(l)]
    st = (rec.get("binding") or {}).get("settlement") or {}
    pay = auth["pay"]
    if not used:
        state = cr.get("authorization_state") or {}
        if state.get("used") is True:
            return v("indeterminate", "authorization_use_not_read")      # chain says used, but the read holds no event to pair
        head = cr.get("head") or {}
        try: expired = head.get("finalized") is True and int(head["timestamp"]) >= int(pay["validBefore"])
        except (KeyError, TypeError, ValueError): expired = False
        # transferWithAuthorization needs block.timestamp < validBefore: unused at a FINAL head past it can never settle
        return v("contradicted", "authorization_expired_unused") if expired else v("indeterminate", "authorization_not_yet_used")
    tx = lc(used[0].get("transaction"))
    if st.get("transaction") and lc(st["transaction"]) != tx:
        return v("contradicted", "transaction_did_not_use_authorization")
    transfers = [l for l in logs if l.get("event") == "Transfer" and lc(l.get("transaction")) == tx and lc(l.get("address")) == auth["asset"]]
    if st.get("log_index") is not None:
        pick = [l for l in transfers if l.get("log_index") == st["log_index"]]
        if not pick:
            return v("contradicted", "transfer_not_authorization_terms")
    elif len(transfers) == 1:
        pick = transfers
    elif not transfers:
        return v("indeterminate", "authorization_use_not_read")
    else:
        return v("indeterminate", "transaction_carries_more_than_one_transfer")   # EIP-3009 fixes no log order: never pair by position
    t = pick[0]
    if lc(t.get("from")) != auth["payer"] or lc(t.get("to")) != lc(pay.get("to")) or str(t.get("value")) != str(pay.get("value")):
        return v("contradicted", "transfer_not_authorization_terms")
    return v("verified", "transfer_identified")


def judge(rec):
    a, auth = authorization(rec)
    return {"authorization": a, "settlement": settlement(rec, auth)}


def main(argv):
    if not argv:
        print(__doc__); return 2
    out = judge(json.load(open(argv[0])))
    print(json.dumps(out, sort_keys=True))
    s = {out["authorization"]["state"], out["settlement"]["state"]}
    return 0 if s == {"verified"} else 1 if "contradicted" in s else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
