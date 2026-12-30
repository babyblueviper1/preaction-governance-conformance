#!/usr/bin/env python3
"""Checks cases.json: when does an attestation in x402's draft agent-trust extension (PR #4868, v0.6) count?

  pip install cryptography
  python3 check.py

Attesters here are Ed25519 did:key identifiers. The members of the signed object are plain strings, so sorted-key JSON is their
RFC 8785 form. Every rule in decide() quotes a sentence of sections 3.3 and 3.4; where the draft gives no answer, `criteria` is null."""
import hashlib, json, os, sys
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
SIGNED = ("attestationResult", "attester", "contentHash", "criteriaHash", "interactionId", "requestNonce", "settleTx")


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def did_key(raw):
    n, out = int.from_bytes(b"\xed\x01" + raw, "big"), ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return "did:key:z" + out


def public_key(did):
    if not did.startswith("did:key:z"):
        raise ValueError("not a did:key")
    n = 0
    for c in did[9:]:
        n = n * 58 + B58.index(c)
    raw = n.to_bytes(34, "big")
    if raw[:2] != b"\xed\x01":
        raise ValueError("not an Ed25519 key")
    return Ed25519PublicKey.from_public_bytes(raw[2:])


def signature_holds(proof, interaction):
    try:
        signed = canon({k: {**proof, "interactionId": interaction}[k] for k in SIGNED})
        public_key(proof["attester"]).verify(bytes.fromhex(proof["attesterSignature"][2:]), signed)
        return True
    except (InvalidSignature, KeyError, ValueError, OverflowError):
        return False


def decide(payment, settlement):
    proof, interaction = settlement["deliveryProof"], settlement["interactionId"]
    no = lambda criteria: {"usable": False, "counts_as_independent": False, "criteria": criteria}
    published = payment["paymentRequired"].get("criteriaHash")
    if published is None:
        return no("verifier_absent")        # "unusable if criteriaHash is missing from PaymentRequired"
    if not signature_holds(proof, interaction):
        return no("unverified")             # "attesterSignature MUST verify under the key identified by attester"
    if proof["criteriaHash"] != published:
        return no("unverified")             # "... or differs from the value there"
    if interaction != payment["interactionId"]:
        return no("unverified")             # "unusable if interactionId is not the one for this payment"
    if proof["settleTx"] != payment["settleTx"] or proof["requestNonce"] != payment["requestNonce"]:
        return no("unverified")             # "refer to a different payment or a different request is unusable"
    if proof["contentHash"] != "0x" + hashlib.sha256(payment["deliveredBody"].encode()).hexdigest():
        return no("unverified")             # contentHash "equals the hash of the delivered bytes"
    independent = proof["attester"] not in (payment["server"], payment["payTo"])    # "MUST NOT count self-attestations"
    met = proof["attestationResult"] == "met"
    return {"usable": True, "counts_as_independent": independent, "criteria": "verified" if independent and met else None}


def main():
    fails = 0
    cases = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "cases.json")))["cases"]
    for c in cases:
        got = decide(c["payment"], c["settlement"])
        ok = got == c["expect"]
        fails += not ok
        print("ok  " if ok else "FAIL", c["name"], "" if ok else f"got {got}, expected {c['expect']}", "(open in v0.6)" if "open_in_v0.6" in c else "")
    print(f"{len(cases) - fails} of {len(cases)} as expected")
    return fails


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
