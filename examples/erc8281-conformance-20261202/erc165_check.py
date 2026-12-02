"""ERC-165 + bytecode check of the ERC-8281 Base Sepolia deployment (standard library only). usage: python3 -I erc165_check.py"""
import hashlib, json, urllib.request
C = "0x0963fd33df80c94360f2dc22e5c09517aee7ed5c"
def rpc(m, p):
    q = json.dumps({"jsonrpc": "2.0", "id": 1, "method": m, "params": p}).encode()
    return json.loads(urllib.request.urlopen(urllib.request.Request("https://sepolia.base.org", data=q,
        headers={"Content-Type": "application/json", "User-Agent": "conformance-check/1"}), timeout=30).read())
for i in ("b5c645bd", "01ffc9a7"):
    r = rpc("eth_call", [{"to": C, "data": "0x01ffc9a7" + i.ljust(64, "0")}, "latest"])
    print(f"supportsInterface(0x{i}):", r.get("result", r.get("error")))
code = rpc("eth_getCode", [C, "latest"])["result"].lower()
print("runtime code", len(code) // 2 - 1, "bytes, sha256", hashlib.sha256(bytes.fromhex(code[2:])).hexdigest())
print("contains Recorded topic-0:", "dca60c2087041cbb12d9a57628c6cad28ecbd0437e47c7ab6c3aa6e162bf4497" in code,
      "| PUSH4 record(bytes32) selector 0xb5c645bd:", "63b5c645bd" in code, "| PUSH4 supportsInterface 0x01ffc9a7:", "6301ffc9a7" in code)
