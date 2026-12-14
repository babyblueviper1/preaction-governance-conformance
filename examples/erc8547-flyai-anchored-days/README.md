# ERC-8547: an outside check of fly.ai's anchored days (2026-12-04 .. 2026-12-11)

Our own code, not fly.ai's `verify.mjs`: Python, `pycryptodome` (keccak) and `dilithium-py` (ML-DSA-65).

Input: `erc8547-anchored-days.zip` as fly.ai shared it on 2026-12-13
(sha256 `ea57164e31c313d02cdc3423f9556e7e99daf7e8a4e20af23fac96da5741b1bb`).

    unzip erc8547-anchored-days.zip && python3 check_days.py erc8547-anchored-days [RPC]

Per day it checks:
- every log's ML-DSA-65 signature over its message, under the public key in the file;
- every leaf: pq-leaf-v1 = keccak256(0x00 || message); pq-leaf-v2 (from day 20793) = keccak256(0x03 || keccak256(message) || keccak256(signature)); looks = keccak256(0x04 || keccak256(lookMessage)), with lookMessage rebuilt from the look record;
- the ERC-8547 root over the leaves in file order (leaf = keccak256(0x00 || d), node = keccak256(0x01 || l || r), an odd last node moves up);
- that root equals `FlyLogRootsV2.rootOf(uint32 day)` at `0x934410886bad7f8060813b42153eae6914539c30` on Robinhood Chain (eth_call);
- the anchor transaction succeeded and carries a FlyLogRootsV2 log containing that root.

Not checked here: the validators' EIP-712 `AnchorDay` signatures, each log's entries root against its trade lines, the /looks
proofs, and the completeness reports (fly.ai's own check of its own logs, which the root does not cover).

## Result (2026-12-14 01:3x UTC, public RPC)

| day | logs (ML-DSA-65 OK) | looks | root | on chain | anchor tx |
|---|---|---|---|---|---|
| 2026-12-04 | 24 / 24 | 0 | 0xecf21339c70a… | equal | OK |
| 2026-12-05 | 10 / 10 | 0 | 0x56358362b2b3… | equal | OK |
| 2026-12-06 | 10 / 10 | 0 | 0x605c002ed9d9… | equal | OK |
| 2026-12-07 | 9 / 9 | 0 | 0x925f989845ce… | equal | OK |
| 2026-12-08 | 12 / 12 | 0 | 0x6815917b96fe… | equal | OK |
| 2026-12-09 | 6 / 6 | 0 | 0x788a0f97d7c5… | equal | OK |
| 2026-12-10 | 15 / 15 | 9 | 0x3aa82ba2660c… | equal | OK |
| 2026-12-11 | 14 / 14 | 12 | 0xaaa74f8ce059… | equal | OK |

ALL PASS: 100 signatures, 21 looks, 8 roots. Mutation: changing `"fly":85` to `86` in one 12-11 message fails that
signature, that leaf and the day root (the on-chain root no longer matches the file).

What a pass does not say: that the trade logs are complete (the root commits to what was logged, not to what was left out),
or anything about the 12-10/12-11 completeness reports, which are fly.ai checking its own logs.
