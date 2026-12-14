#!/usr/bin/env python3
"""flyai_8547_check.py (2026-12-14) -- outside check of fly.ai's ERC-8547 anchored days, our own code (not their verify.mjs).
Per day file: every log's ML-DSA-65 signature (dilithium_py), every log/look leaf recomputed, the ERC-8547 root rebuilt
(leaf = keccak(0x00||d), node = keccak(0x01||l||r), odd last node moves up), root == FlyLogRootsV2.rootOf(uint32 day) on Robinhood
Chain (eth_call), the anchor tx's receipt carries a log from FlyLogRootsV2 containing this root, and every validatorSignatures
entry is a secp256k1 signature that recovers to its own "key" over the EIP-712 digest of AnchorDay(day, root, agents) under
domain FlyLogRoots v2 (chainId 4663, verifyingContract V2) -- per Alex (fly.ai), 2026-12-14.
NOT evaluated: whether the on-chain DayAnchored event's own validator-wallet list matches these keys, entries roots vs trade
lines, completeness reports, /looks proofs.
usage: python3 -I flyai_8547_check.py <dir with days/*.json> [RPC]"""
import glob, json, os, sys, urllib.request
from Crypto.Hash import keccak
from dilithium_py.ml_dsa import ML_DSA_65
from eth_account import Account
from eth_account.messages import encode_typed_data

V2 = "0x934410886bad7f8060813b42153eae6914539c30"; LEAF_V2_FROM_DAY = 20793
AGENT_REGISTRY = "eip155:4663:0x8004a169fb4a3325136eb29fa0ceb6d2e539a432"
EIP712_DOMAIN = {"name": "FlyLogRoots", "version": "2", "chainId": 4663, "verifyingContract": V2}
EIP712_TYPES = {"AnchorDay": [{"name": "day", "type": "uint32"}, {"name": "root", "type": "bytes32"},
                              {"name": "agents", "type": "uint32"}]}
k = lambda b: keccak.new(digest_bits=256, data=b).digest()
hb = lambda h: bytes.fromhex(h[2:] if h.startswith("0x") else h)

def merkle(leaves):
    lvl = leaves or [k(b"\x00" + b"fly.ai empty day")]
    while len(lvl) > 1:
        lvl = [lvl[i] if i + 1 == len(lvl) else k(b"\x01" + lvl[i] + lvl[i + 1]) for i in range(0, len(lvl), 2)]
    return "0x" + lvl[0].hex()

def look_msg(l):
    w = sorted({x.lower() for x in l["wallets"]})
    o = {"v": 1, "kind": "pq-agent-wallet-look", "agentRegistry": AGENT_REGISTRY, "agentId": l["agentId"], "at": l["at"],
         "owner": l["owner"].lower(), "agentWallet": l["agentWallet"].lower() if l.get("agentWallet") else None,
         "fileHash": l["fileHash"].lower() if l.get("fileHash") else None, "wallets": w}
    return json.dumps(o, separators=(",", ":"), ensure_ascii=False)

def rpc(url, method, params):
    req = urllib.request.Request(url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
                                 {"content-type": "application/json", "user-agent": "outside-check/1.0"})
    return json.load(urllib.request.urlopen(req, timeout=30))["result"]

def main():
    d = sys.argv[1]; url = sys.argv[2] if len(sys.argv) > 2 else "https://rpc.mainnet.chain.robinhood.com"
    sel = k(b"rootOf(uint32)")[:4].hex(); allok = True
    for f in sorted(glob.glob(os.path.join(d, "days", "*.json"))):
        day = json.load(open(f)); n = day["dayNumber"]; fails = []; leaves = []; nsig = nlook = 0
        for L in day["leaves"]:
            if L.get("kind") == "look" or "look" in L:
                lk = L.get("look", L); msg = look_msg(lk)
                if "message" in L and L["message"] != msg: fails.append(f"look msg differs agent {lk.get('agentId')}")
                lf = k(b"\x04" + k(msg.encode()))
                nlook += 1
            else:
                msg, sig, pk = L["message"], L["signature"], L["public_key"]
                if not ML_DSA_65.verify(hb(pk), msg.encode(), hb(sig)): fails.append(f"ML-DSA sig fly {L.get('fly')}")
                nsig += 1
                lf = k(b"\x03" + k(msg.encode()) + k(hb(sig))) if n >= LEAF_V2_FROM_DAY else k(b"\x00" + msg.encode())
            if "0x" + lf.hex() != L["leaf"].lower(): fails.append(f"leaf {L.get('fly', L.get('look', {}).get('agentId'))}")
            leaves.append(lf)
        root = merkle(leaves)
        if root != day["root"].lower(): fails.append(f"root {root[:12]} != file {day['root'][:12]}")
        onchain = rpc(url, "eth_call", [{"to": V2, "data": "0x" + sel + format(n, "064x")}, "latest"])
        if onchain.lower() != day["root"].lower(): fails.append(f"rootOf({n}) on chain {onchain[:14]}")
        rc = rpc(url, "eth_getTransactionReceipt", [day["anchorTx"]])
        hit = rc and rc["status"] == "0x1" and any(lg["address"].lower() == V2 and day["root"][2:].lower() in (lg["data"] + "".join(lg["topics"])).lower() for lg in rc["logs"])
        if not hit: fails.append("anchor tx receipt has no FlyLogRootsV2 log with this root")
        vsigs = day.get("validatorSignatures", []); nval = len(vsigs); valok = 0
        for v in vsigs:
            msg = encode_typed_data(domain_data=EIP712_DOMAIN, message_types=EIP712_TYPES,
                                     message_data={"day": n, "root": v["root"], "agents": day["agents"]})
            try:
                rec = Account.recover_message(msg, signature=v["signature"])
            except Exception as e:
                fails.append(f"validator sig {v.get('key')} unrecoverable ({e})"); continue
            if rec.lower() == v["key"].lower(): valok += 1
            else: fails.append(f"validator sig {v.get('key')} recovers to {rec}, not its own key")
        print(f"{day['day']} day#{n} logs {nsig} sigs OK {nsig - sum('ML-DSA' in x for x in fails)} looks {nlook} root {day['root'][:14]} on-chain {'=' if not any('on chain' in x for x in fails) else '!='} anchor-tx {'OK' if hit else 'FAIL'} validators {valok}/{nval} -> {'PASS' if not fails else 'FAIL ' + '; '.join(fails)}")
        allok &= not fails
    print("ALL PASS" if allok else "FAILURES ABOVE"); sys.exit(0 if allok else 1)

if __name__ == "__main__":
    main()
