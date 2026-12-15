#!/usr/bin/env python3
"""flyai_8547_check.py (2026-12-14) -- outside check of fly.ai's ERC-8547 anchored days, our own code (not their verify.mjs).
Per day file: every log's ML-DSA-65 signature (dilithium_py), every log/look leaf recomputed, the ERC-8547 root rebuilt
(leaf = keccak(0x00||d), node = keccak(0x01||l||r), odd last node moves up), root == FlyLogRootsV2.rootOf(uint32 day) on Robinhood
Chain (eth_call), the anchor tx's receipt carries a log from FlyLogRootsV2 containing this root, and every validatorSignatures
entry is a secp256k1 signature that recovers to its own "key" over the EIP-712 digest of AnchorDay(day, root, agents) under
domain FlyLogRoots v2 (chainId 4663, verifyingContract V2) -- per Alex (fly.ai), 2026-12-14.
Also (2026-12-14, ABI + mapping rule from Alex): the anchor tx's DayAnchored(uint32 indexed day, bytes32 root, uint32 agents,
address[] validators) event carries this day, root and agents, and its wallet list equals the wallets of the validator keys recovered
from the signatures SUBMITTED IN THE ANCHOR TX (calldata) AS OF THE ANCHOR -- key -> wallet replayed from ValidatorSet(wallet indexed, key indexed) events strictly before the anchor
tx (walletOf is mutable: a wallet that later moved to a new key maps to zero today), deduplicated by wallet. Signatures that
are in the day file but not in the anchor tx calldata are reported as "file-only" (the contract never saw them), not failed. When an
entry carries fly.ai's inAnchorTx flag (added 2026-12-14 after we raised the file-only case), it must equal that calldata fact.
NOT evaluated: entries roots vs trade lines, completeness reports, /looks proofs, whether each key was isValidator at the anchor
beyond having a wallet mapped (the replay mirrors walletOf, not a separate validator flag).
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
DAY_ANCHORED = "0x9f365a95ce9d93f15576bb24a2778a94d88c606bff14fae2c6e966e212026e54"
VALIDATOR_SET = "0xae4e8ea4dbc2ca24cbdb325a1b328d6a2401757cb7e2be71fbc628f262771cd5"
LOG_SPAN = 9_000_000   # public RPC caps eth_getLogs at 10M blocks per request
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

def validator_set_logs(url, to_block):
    """every ValidatorSet log of V2 from block 0 to to_block, ordered (block, logIndex)"""
    out, lo = [], 0
    while lo <= to_block:
        hi = min(lo + LOG_SPAN - 1, to_block)
        out += rpc(url, "eth_getLogs", [{"address": V2, "topics": [VALIDATOR_SET], "fromBlock": hex(lo), "toBlock": hex(hi)}])
        lo = hi + 1
    return sorted(out, key=lambda g: (int(g["blockNumber"], 16), int(g["transactionIndex"], 16), int(g["logIndex"], 16)))

def wallets_as_of(vs_logs, block, txi):
    """key -> wallet replayed from ValidatorSet events strictly before (block, txi); a wallet moving to a new key unmaps its old key"""
    key_wallet, wallet_key = {}, {}
    for g in vs_logs:
        if (int(g["blockNumber"], 16), int(g["transactionIndex"], 16)) >= (block, txi): break
        w = "0x" + g["topics"][1][-40:]; kk = "0x" + g["topics"][2][-40:]
        old = wallet_key.get(w)
        if old: key_wallet.pop(old, None)
        if int(kk, 16): key_wallet[kk] = w; wallet_key[w] = kk
        else: wallet_key.pop(w, None)
    return key_wallet

def calldata_sigs(inp):
    """anchorDay(uint32,bytes32,uint32,bytes[]) calldata -> (day, root, agents, [sig hex]); None if the layout differs"""
    try:
        b = bytes.fromhex(inp[2:] if inp.startswith("0x") else inp)[4:]
        w = lambda i: int.from_bytes(b[32 * i:32 * i + 32], "big")
        day, root, agents, off = w(0), "0x" + b[32:64].hex(), w(2), w(3)
        n = int.from_bytes(b[off:off + 32], "big"); base = off + 32; out = []
        for i in range(n):
            o = base + int.from_bytes(b[base + 32 * i: base + 32 * i + 32], "big")
            ln = int.from_bytes(b[o:o + 32], "big"); out.append("0x" + b[o + 32:o + 32 + ln].hex())
        return day, root, agents, out
    except Exception:
        return None

def check_carried(url, day, n, rc, vsigs, vs_logs_fn):
    """(2026-12-15, fly.ai next-day bound, Alex msgs 7967/7977/7978; Pavlo 7972) a signature the day's own anchor did not carry may
    carry `carriedTx`: a LATER anchorDay tx whose calldata holds its bytes. Checks: (1) bytes in that tx's calldata; (2) that tx is
    in a later block than this day's anchor; (3) under the carrying day's own digest it recovers to no key in force there, so it
    cannot count toward that day's quorum; (4) the carrying day's DayAnchored wallets equal the wallets of the signatures that do
    recover to in-force keys under its digest (a key present twice counts once). The upper bound is a block, not receivedAt."""
    fails, notes = [], []
    for v in vsigs:
        ct = v.get("carriedTx")
        if not ct: continue
        tx = rpc(url, "eth_getTransactionByHash", [ct]) or {}; crc = rpc(url, "eth_getTransactionReceipt", [ct]) or {}
        inp = (tx.get("input") or "").lower(); sig = v["signature"].lower().replace("0x", "")[:130]
        if sig not in inp: fails.append(f"carried sig {v['key'][:10]}: not in carriedTx calldata"); continue
        if not crc or crc.get("status") != "0x1": fails.append(f"carried sig {v['key'][:10]}: carriedTx not a successful tx"); continue
        cb, ab = int(crc["blockNumber"], 16), int(rc["blockNumber"], 16)
        if cb <= ab: fails.append(f"carried sig {v['key'][:10]}: carriedTx block {cb} not after day anchor block {ab}")
        dec = calldata_sigs(inp)
        if not dec: fails.append(f"carried sig {v['key'][:10]}: carriedTx calldata is not anchorDay(uint32,bytes32,uint32,bytes[])"); continue
        m, mroot, magents, msigs = dec
        mmsg = lambda r: encode_typed_data(domain_data=EIP712_DOMAIN, message_types=EIP712_TYPES, message_data={"day": m, "root": r, "agents": magents})
        kw = wallets_as_of(vs_logs_fn(cb), cb, int(crc["transactionIndex"], 16))
        rec_m = Account.recover_message(mmsg(mroot), signature=v["signature"]).lower()
        if rec_m in kw: fails.append(f"carried sig {v['key'][:10]}: under day {m}'s digest it recovers to in-force key {rec_m} (would count)")
        counted = []
        for s_ in msigs:
            try: r_ = Account.recover_message(mmsg(mroot), signature=s_).lower()
            except Exception: continue
            if r_ in kw and kw[r_] not in counted: counted.append(kw[r_])
        ev = [lg for lg in crc["logs"] if lg["address"].lower() == V2 and lg["topics"][0].lower() == DAY_ANCHORED and int(lg["topics"][1], 16) == m]
        if len(ev) != 1: fails.append(f"carriedTx has {len(ev)} DayAnchored({m}) events"); continue
        w = [ev[0]["data"][2 + 64 * i: 2 + 64 * (i + 1)] for i in range(len(ev[0]["data"][2:]) // 64)]
        ew = sorted("0x" + x[-40:] for x in w[4:4 + int(w[3], 16)])
        if ew != sorted(counted): fails.append(f"day {m} DayAnchored wallets {ew} != in-force recoveries {sorted(counted)}")
        notes.append(f"carried {v['key'][:10]} -> day {m} block {cb} (+{cb - ab}), recovers to non-validator {rec_m[:10]} there; day {m} wallets {len(ew)}={'match' if ew == sorted(counted) else 'DIFF'} of {len(msigs)} sigs in calldata")
    return fails, notes

def main():
    d = sys.argv[1]; url = sys.argv[2] if len(sys.argv) > 2 else "https://rpc.mainnet.chain.robinhood.com"
    sel = k(b"rootOf(uint32)")[:4].hex(); allok = True
    files = sorted(glob.glob(os.path.join(d, "days", "*.json"))); vs_logs = None
    for f in files:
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
        vsigs = day.get("validatorSignatures", []); nval = len(vsigs); valok = 0; reckeys = []; rsn = {"knif": 0, "after": 0, "none": 0}
        txin = (rpc(url, "eth_getTransactionByHash", [day["anchorTx"]]) or {}).get("input", "").lower(); fileonly = []; nflag = 0
        for v in vsigs:
            msg = encode_typed_data(domain_data=EIP712_DOMAIN, message_types=EIP712_TYPES,
                                     message_data={"day": n, "root": v["root"], "agents": day["agents"]})
            try:
                rec = Account.recover_message(msg, signature=v["signature"])
            except Exception as e:
                fails.append(f"validator sig {v.get('key')} unrecoverable ({e})"); continue
            insub = v["signature"].lower().replace("0x", "")[:130] in txin
            if insub: reckeys.append(rec.lower())
            else: fileonly.append(rec.lower())   # in the day file, not submitted in the anchor tx: the contract never saw it
            if "inAnchorTx" in v:                # fly.ai field since 2026-12-14 (msg 7943): must equal the calldata fact
                nflag += 1
                if bool(v["inAnchorTx"]) != insub: fails.append(f"validator sig {v.get('key')} inAnchorTx={v['inAnchorTx']} but calldata says {insub}")
            if rec.lower() == v["key"].lower(): valok += 1
            else: fails.append(f"validator sig {v.get('key')} recovers to {rec}, not its own key")
        ev = [lg for lg in (rc["logs"] if rc else []) if lg["address"].lower() == V2 and lg["topics"][0].lower() == DAY_ANCHORED
              and int(lg["topics"][1], 16) == n]
        evtag = "event FAIL"
        if len(ev) != 1: fails.append(f"anchor tx has {len(ev)} DayAnchored({n}) events, expected 1")
        else:
            w = [ev[0]["data"][2 + 64 * i: 2 + 64 * (i + 1)] for i in range(len(ev[0]["data"][2:]) // 64)]
            eroot, eagents, nw = "0x" + w[0], int(w[1], 16), int(w[3], 16)
            ewallets = ["0x" + x[-40:] for x in w[4:4 + nw]]
            if eroot != day["root"].lower(): fails.append(f"DayAnchored root {eroot[:14]} != file")
            if eagents != day["agents"]: fails.append(f"DayAnchored agents {eagents} != file {day['agents']}")
            if vs_logs is None:
                vs_logs = validator_set_logs(url, max(int(rpc(url, "eth_getTransactionReceipt", [json.load(open(x))["anchorTx"]])["blockNumber"], 16) for x in files))
            kw = wallets_as_of(vs_logs, int(rc["blockNumber"], 16), int(rc["transactionIndex"], 16))
            exp = []
            for kk in reckeys:
                if kk in kw and kw[kk] not in exp: exp.append(kw[kk])
            unmapped = [kk for kk in reckeys if kk not in kw]
            # (2026-12-14, third package, Alex msg 7953) every inAnchorTx false carries a reason. key-not-in-force is checked
            # here against the same as-of-anchor replay; after-submission rests on fly.ai's own receivedAt, so only its
            # checkable half (the key WAS in force) is checked and the ordering is reported as declared, not verified.
            for v in vsigs:
                r = v.get("reason"); kk = v["key"].lower(); vw = (v.get("wallet") or "").lower()
                if r is None:
                    if "inAnchorTx" in v and not v["inAnchorTx"]: rsn["none"] += 1
                    continue
                if v.get("inAnchorTx") is True: fails.append(f"validator sig {kk} has reason {r!r} but inAnchorTx true"); continue
                if r == "key-not-in-force":
                    if kw.get(kk) == vw: fails.append(f"validator sig {kk}: reason key-not-in-force, but it IS {vw}'s key at the anchor")
                    else: rsn["knif"] += 1
                elif r == "after-submission":
                    if kw.get(kk) != vw: fails.append(f"validator sig {kk}: reason after-submission, but not {vw}'s key at the anchor")
                    else: rsn["after"] += 1
                else: fails.append(f"validator sig {kk}: unknown reason {r!r}")
            if sorted(exp) != sorted(x.lower() for x in ewallets):
                fails.append(f"DayAnchored wallets {sorted(ewallets)} != recovered keys' wallets as of anchor {sorted(exp)} (unmapped keys {unmapped})")
            evtag = (f"inAnchorTx {nflag}/{nval} checked " if nflag else "") + (f"file-only sigs {len(fileonly)} " if fileonly else "") + f"event wallets {len(ewallets)}={'match' if sorted(exp) == sorted(x.lower() for x in ewallets) else 'MISMATCH'}" + (f" reasons: key-not-in-force {rsn['knif']} checked on chain, after-submission {rsn['after']} key-in-force checked / order declared (receivedAt)" if rsn['knif'] or rsn['after'] else "") + (f", {rsn['none']} false flag(s) without a reason" if rsn['none'] else "")
        if any(v.get("carriedTx") for v in vsigs) and rc:
            def _vs(b):
                return validator_set_logs(url, b)
            cf, cn = check_carried(url, day, n, rc, vsigs, _vs); fails += cf
            for x in cn: print("   ", x)
        print(f"{day['day']} day#{n} logs {nsig} sigs OK {nsig - sum('ML-DSA' in x for x in fails)} looks {nlook} root {day['root'][:14]} on-chain {'=' if not any('on chain' in x for x in fails) else '!='} anchor-tx {'OK' if hit else 'FAIL'} validators {valok}/{nval} {evtag} -> {'PASS' if not fails else 'FAIL ' + '; '.join(fails)}")
        allok &= not fails
    print("ALL PASS" if allok else "FAILURES ABOVE"); sys.exit(0 if allok else 1)

if __name__ == "__main__":
    main()
