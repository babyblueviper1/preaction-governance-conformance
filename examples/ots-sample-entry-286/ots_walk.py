"""Walk an OpenTimestamps proof offline, standard library only: from the stamped digest, apply every operation in the proof
down to its Bitcoin attestation(s), and print the block height each claims and the digest the path ends at. That digest must
equal the block's merkle root (shown byte-reversed by explorers). Compare it with any explorer, or with EXPECTED.json.
usage: python3 ots_walk.py entry-286.ots [expected_digest_hex]"""
import hashlib, sys

MAGIC = bytes.fromhex("004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294")
BTC, PENDING = bytes.fromhex("0588960d73d71901"), bytes.fromhex("83dfe30d2ef90c8e")
HASH_LEN = {0x08: 32, 0x02: 20, 0x03: 20}            # sha256, sha1, ripemd160 file-hash ops


class R:
    def __init__(self, b): self.b, self.i = b, 0
    def byte(self): v = self.b[self.i]; self.i += 1; return v
    def bytes(self, n): v = self.b[self.i:self.i + n]; self.i += n; return v
    def varuint(self):
        v = s = 0
        while True:
            c = self.byte(); v |= (c & 0x7f) << s; s += 7
            if not c & 0x80: return v
    def varbytes(self): return self.bytes(self.varuint())


def unary(op, msg):
    if op == 0x08: return hashlib.sha256(msg).digest()
    if op == 0x02: return hashlib.sha1(msg).digest()
    if op == 0x03: return hashlib.new("ripemd160", msg).digest()
    if op == 0x67: return hashlib.new("sha3_256", msg).digest()   # keccak is not sha3; never seen in calendar proofs
    if op == 0xf2: return msg[::-1]
    if op == 0xf3: return msg.hex().encode()
    raise ValueError(f"unknown op {op:#x}")


def walk(r, msg, out):
    while True:
        tag = r.byte()
        if tag == 0xff:                       # fork: a branch, then continue with the rest
            walk(r, msg, out); continue
        if tag == 0x00:                       # attestation
            kind = r.bytes(8); payload = r.varbytes()
            if kind == BTC:
                out.append(("bitcoin", R(payload).varuint(), msg[::-1].hex()))
            elif kind == PENDING:
                out.append(("pending", R(payload).varbytes().decode(), msg.hex()))
            else:
                out.append(("unknown", kind.hex(), msg.hex()))
            return
        if tag == 0xf0: msg = msg + r.varbytes()          # append
        elif tag == 0xf1: msg = r.varbytes() + msg        # prepend
        else: msg = unary(tag, msg)


b = open(sys.argv[1], "rb").read()
r = R(b)
assert r.bytes(len(MAGIC)) == MAGIC, "not an OpenTimestamps proof"
assert r.varuint() == 1, "unsupported version"
op = r.byte(); digest = r.bytes(HASH_LEN[op])
print("stamped digest:", digest.hex())
if len(sys.argv) > 2:
    print("matches expected digest:", digest.hex() == sys.argv[2].lower())
out = []
walk(r, digest, out)
for kind, where, root in out:
    print(f"{kind:8} {where}  path ends at {root}" + ("  (compare with that block's merkle_root)" if kind == "bitcoin" else ""))
