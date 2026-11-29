#!/usr/bin/env python3
"""Recompute the heads of log.json under both head encodings, standard library only.

  python3 check_heads.py [log.json] [erc8434-2.12-heads.json]

log.json was recorded on 2026-10-14 under its own declared head_rule (one hash over
tag, content, supersedes and the previous head). ERC-8434 revision 2.12 made the
commitment-log profile normative with a two-step encoding:

  entryHash_n = H(tag_n || content_n || supersedes_n)
  head_n      = H(head_{n-1} || entryHash_n),   head_0 = 32 zero bytes

This script checks that every stored head matches the v1 rule, recomputes the tag
from the facet envelope fields, and recomputes the 2.12 heads for the same entries
under keccak256 and sha256, comparing them with erc8434-2.12-heads.json.
Exit 0 only when every check passes.
"""
import hashlib
import json
import sys

# keccak256 (Ethereum, original Keccak padding 0x01; hashlib.sha3_256 is NIST SHA3 and differs)
_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
_M = (1 << 64) - 1


def _f(a):
    for rc in _RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ (((c[(x + 1) % 5] << 1) | (c[(x + 1) % 5] >> 63)) & _M) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                r = _ROT[x][y]
                b[y][(2 * x + 3 * y) % 5] = ((a[x][y] << r) | (a[x][y] >> (64 - r))) & _M if r else a[x][y]
        a = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc
    return a


def keccak256(data: bytes) -> bytes:
    rate = 136
    pad = rate - len(data) % rate  # 1..rate bytes of padding
    p = bytearray(data) + (b"\x81" if pad == 1 else b"\x01" + b"\x00" * (pad - 2) + b"\x80")
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(p), rate):
        blk = p[off:off + rate]
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(blk[8 * i:8 * i + 8], "little")
        a = _f(a)
    return b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


def b32(h):
    return bytes(32) if h is None else bytes.fromhex(h[2:] if h.startswith("0x") else h)


def abi_tag(subject: str, facet_type: str, frm: int, until: int) -> bytes:
    """keccak256(abi.encode(string, string, uint64, uint64)) without a library."""
    def enc_str(s):
        raw = s.encode()
        return len(raw).to_bytes(32, "big") + raw + b"\x00" * ((-len(raw)) % 32)
    s1, s2 = enc_str(subject), enc_str(facet_type)
    head = (128).to_bytes(32, "big") + (128 + len(s1)).to_bytes(32, "big")
    head += frm.to_bytes(32, "big") + until.to_bytes(32, "big")
    return keccak256(head + s1 + s2)


H = {"keccak256": keccak256, "sha256": lambda d: hashlib.sha256(d).digest()}


def main():
    log_path = sys.argv[1] if len(sys.argv) > 1 else "log.json"
    vec_path = sys.argv[2] if len(sys.argv) > 2 else "erc8434-2.12-heads.json"
    log = json.load(open(log_path))
    vec = json.load(open(vec_path))
    fails = 0

    def check(name, ok):
        nonlocal fails
        fails += not ok
        print(("ok   " if ok else "FAIL ") + name)

    check("keccak256 self-test (empty input)",
          keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
    t = vec["tagInputs"]
    tag = "0x" + abi_tag(t["subject"], t["facetType"], t["from"], t["until"]).hex()
    for e in log["entries"]:
        check(f"entry {e['position']}: tag recomputes from the facet envelope", e["tag"] == tag)
    prev = bytes(32)
    for e in log["entries"]:
        v1 = keccak256(b32(e["tag"]) + b32(e["content"]) + b32(e["supersedes"]) + prev)
        check(f"entry {e['position']}: stored head matches the log's declared v1 head_rule", "0x" + v1.hex() == e["head"])
        prev = b32(e["head"])
    for alg, fn in H.items():
        prev = bytes(32)
        for e, want in zip(log["entries"], vec["heads212"][alg]):
            entry_hash = fn(b32(e["tag"]) + b32(e["content"]) + b32(e["supersedes"]))
            prev = fn(prev + entry_hash)
            check(f"entry {e['position']}: 2.12 entryHash ({alg})", "0x" + entry_hash.hex() == want["entryHash"])
            check(f"entry {e['position']}: 2.12 head ({alg})", "0x" + prev.hex() == want["head"])
        check(f"2.12 {alg} heads differ from the stored v1 heads",
              all(w["head"] != e["head"] for e, w in zip(log["entries"], vec["heads212"][alg])))
    print("ALL PASS" if not fails else f"{fails} FAILED")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
