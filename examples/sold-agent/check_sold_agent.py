#!/usr/bin/env python3
"""Checks hcs14_cases.json (identifiers before and after a sale) and erc8373_cases.json (key records after it).

The HCS-14 part is computed here. The ERC-8373 part is decided by the checker published with that ERC, unmodified:

  curl -sO https://raw.githubusercontent.com/ethereum/ERCs/ceb9c40e2f788b61ae8e4bf2f508f4d7d5844fff/assets/erc-8373/successor_paths_check.py
  python3 check_sold_agent.py successor_paths_check.py

Standard library only."""
import hashlib, importlib.util, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
CHECKER_SHA256 = "bc36fface2ae8d2660395ac2b84d012ebdb92d50c6a9b70c478f1129811c1b9c"
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58(raw):
    n, out = int.from_bytes(raw, "big"), ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + out


def aid(a):
    """HCS-14, Hash Generation: six fields, normalized, sorted keys, SHA-384, Base58."""
    c = {"registry": a["registry"].lower().strip(), "name": a["name"].strip(), "version": a["version"].strip(),
         "protocol": a["protocol"].lower().strip(), "nativeId": a["nativeId"].strip(), "skills": sorted(a["skills"])}
    return base58(hashlib.sha384(json.dumps(c, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).digest())


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    fails = 0
    for c in json.load(open(os.path.join(HERE, "hcs14_cases.json")))["cases"]:
        before, after = aid(c["before"]), aid(c["after"])
        ok = c["expected"] == ("same_aid" if before == after else "different_aid")
        fails += not ok
        print(f"{'OK ' if ok else 'BAD'} {c['name']}\n      before {before}\n      after  {after}")
    raw = open(sys.argv[1], "rb").read()
    if hashlib.sha256(raw).hexdigest() != CHECKER_SHA256:
        sys.exit("the ERC-8373 checker is not the pinned one: not run")
    spec = importlib.util.spec_from_file_location("successor_paths_check", sys.argv[1])
    checker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checker)
    fails += checker.run(os.path.join(HERE, "erc8373_cases.json"))
    print("all as expected" if not fails else f"{fails} not as expected")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
