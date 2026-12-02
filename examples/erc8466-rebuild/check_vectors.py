"""Check Priors' ERC-8466 test vectors (docs/erc-8004-credit/vectors.json) with this folder's own clean-room functions
(rebuild.py: leaf_hash, merkle_root; check_bytes encoding rules). usage: python3 check_vectors.py vectors.json"""
import base64, json, sys, hashlib
import rfc8785
from eth_hash.auto import keccak
from rebuild import leaf_hash, merkle_root, checksum, strict_json, PREFIX

v = json.load(open(sys.argv[1])); ok = True
def check(name, cond, detail=""):
    global ok; ok &= bool(cond); print(("PASS " if cond else "FAIL ") + name + (f"  ({detail})" if detail else ""))

src = v["source"]; agent = int(v["agentId"]); hs = []
for i, L in enumerate(v["leaves"]):
    h = leaf_hash(src["chainId"], checksum(src["contract"]), agent, int(L["loan"]), int(L["amount"]), L["dueAt"], L["closedAt"],
                  L["outcome"], L["tx"], L["log"])
    hs.append(h)
    check(f"leaf {i} (loan {L['loan']}, outcome {L['outcome']}) hash recomputes", "0x" + h.hex() == L["hash"])
    exp_out = 3 if L["outcome"] == 3 else (1 if L["closedAt"] <= L["dueAt"] else 2)
    check(f"leaf {i} outcome fits its dates", L["outcome"] == exp_out or L["outcome"] == 3, f"closedAt-dueAt {L['closedAt']-L['dueAt']}")
order = sorted(range(len(v["leaves"])), key=lambda i: (v["leaves"][i]["block"], v["leaves"][i]["log"]))
check("leaves are in (block, log) order", order == list(range(len(order))))
root = merkle_root(hs)
check("root recomputes from the leaf hashes", "0x" + root.hex() == v["root"], v["root"][:18])
check("empty root is bytes32(0)", "0x" + merkle_root([]).hex() == v["emptyRoot"])
for i, (L, h) in enumerate(zip(v["leaves"], hs)):
    x = h
    for p in L["proof"]:
        p = bytes.fromhex(p[2:]); x = keccak(min(x, p) + max(x, p))
    check(f"leaf {i} proof verifies to the root", x == root)
    forged = keccak(h[::-1]); y = forged
    for p in L["proof"]:
        p = bytes.fromhex(p[2:]); y = keccak(min(y, p) + max(y, p))
    check(f"leaf {i} forged leaf fails the same proof", y != root)
check("ids pass 2^53 (agentId), so float parsing would fail", agent > 2 ** 53, v["agentId"])
check("a loan id passes 2^64", any(int(L["loan"]) > 2 ** 64 for L in v["leaves"]))
for kind in ("statement", "default"):
    f = v[kind]; raw = bytes.fromhex(f["bytes"][2:])
    check(f"{kind}: bytes == canonical JCS of the file", rfc8785.dumps(f["file"]) == raw and rfc8785.dumps(strict_json(raw)) == raw)
    check(f"{kind}: size", len(raw) == f["size"] and len(raw) <= 8192, str(len(raw)))
    check(f"{kind}: feedbackHash == keccak256(bytes)", "0x" + keccak(raw).hex() == f["feedbackHash"])
    check(f"{kind}: feedbackURI is the prefix + canonical base64 of the bytes", f["feedbackURI"] == PREFIX + base64.b64encode(raw).decode())
st = v["statement"]["file"]["credit"]
check("statement: root == vector root and leaves == 5", st["root"] == v["root"] and st["leaves"] == len(v["leaves"]))
check("statement: value == closed.onTime.amount", v["statement"]["file"]["value"] == st["closed"]["onTime"]["amount"])
cd = bytes.fromhex(v["statement"]["giveFeedbackCalldata"][2:])
sel = keccak(b"giveFeedback(uint256,int128,uint8,string,string,string,string,bytes32)")[:4]
check("giveFeedback calldata: selector", cd[:4] == sel, cd[:4].hex())
check("giveFeedback calldata: feedbackHash word", cd[4 + 32 * 7:4 + 32 * 8].hex() == v["statement"]["feedbackHash"][2:])
print("ALL PASS" if ok else "SOME CHECKS FAILED"); sys.exit(0 if ok else 1)
