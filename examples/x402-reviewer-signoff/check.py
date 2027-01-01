#!/usr/bin/env python3
"""Checks cases.json: when does a reviewer's sign-off reach level 4 in x402's draft agent-trust extension (PR #4868, v0.8)?

  pip install cryptography
  python3 check.py

Reviewers are Ed25519 did:key identifiers. The signed members are ASCII strings, integers and lists of strings, so sorted-key JSON is their
RFC 8785 form. The first four rules in reaches_level_4() are in section 3.1 of the draft. The last two are proposed."""
import json, os, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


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


def signature_holds(signoff, did):
    try:
        signed = canon({k: v for k, v in signoff.items() if k != "signature"})
        public_key(did).verify(bytes.fromhex(signoff["signature"][2:]), signed)
        return True
    except Exception:                           # a signature that can't be read is not a signature that holds
        return False


def reaches_level_4(c, proposed=True):
    s, client = c["signoff"], c["client"]
    published = client["keysFetched"].get(s["reviewerKeyUrl"])
    if published != s["reviewer"] or not signature_holds(s, published):
        return False                            # "MUST verify under the key published by the reviewer at reviewerKeyUrl"
    if s["agentWallet"].lower() != c["agent"]["wallet"].lower():
        return False                            # "a sign-off naming another wallet is unusable"
    if s["levelConfirmed"] != 4:
        return False                            # level 4 is what the sign-off has to confirm
    if client["now"] > s["validUntil"]:
        return False                            # "After validUntil the sign-off expires"
    if proposed:
        if s["reviewer"] in (c["agent"]["key"], c["agent"]["operator"], c["server"]):
            return False                        # proposed: the reviewer MUST NOT be the agent, its operator or the server
        if s["reviewer"] not in client["acceptedReviewers"]:
            return False                        # proposed: only a reviewer the client already accepts
    return True


def level(c, proposed=True):
    if reaches_level_4(c, proposed):
        return 4
    other = c["otherEvidence"]                  # "the highest level the remaining evidence supports"
    if "key-control" not in other:
        return 0
    return 3 if "independent-attestation" in other else 2 if "domain-binding" in other else 1


def main():
    fails = 0
    cases = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "cases.json")))["cases"]
    for c in cases:
        got = {"level": level(c), "level_by_v0_8": level(c, proposed=False)}
        ok = got == c["expect"]
        fails += not ok
        print("ok  " if ok else "FAIL", c["name"], "" if ok else f"got {got}, expected {c['expect']}")
    print(f"{len(cases) - fails} of {len(cases)} as expected")
    return fails


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
