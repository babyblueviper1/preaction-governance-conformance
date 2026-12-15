# ERC-8547: an outside check of fly.ai's anchored days (2026-12-04 .. 2026-12-11)

Our own code, not fly.ai's `verify.mjs`: Python, `pycryptodome` (keccak) and `dilithium-py` (ML-DSA-65).

Input: `erc8547-anchored-days.zip` as fly.ai shared it on 2026-12-14 (third package, with exclusion reasons)
(sha256 `2f3802f97a1696938c9c3f3d90756c4c94709c1e5adee4ca90aae98c11a1a651`; the first, 2026-12-13, was
`ea57164e31c313d02cdc3423f9556e7e99daf7e8a4e20af23fac96da5741b1bb`). Leaves, roots and signatures are unchanged between them.

    unzip erc8547-anchored-days.zip && python3 check_days.py erc8547-anchored-days [RPC]

Per day it checks:
- every log's ML-DSA-65 signature over its message, under the public key in the file;
- every leaf: pq-leaf-v1 = keccak256(0x00 || message); pq-leaf-v2 (from day 20793) = keccak256(0x03 || keccak256(message) || keccak256(signature)); looks = keccak256(0x04 || keccak256(lookMessage)), with lookMessage rebuilt from the look record;
- the ERC-8547 root over the leaves in file order (leaf = keccak256(0x00 || d), node = keccak256(0x01 || l || r), an odd last node moves up);
- that root equals `FlyLogRootsV2.rootOf(uint32 day)` at `0x934410886bad7f8060813b42153eae6914539c30` on Robinhood Chain (eth_call);
- the anchor transaction succeeded and carries a FlyLogRootsV2 log containing that root;
- (added 2026-12-14, Alex/fly.ai named the digest) every `validatorSignatures` entry is a secp256k1 signature that recovers
  to its own `key`, over the EIP-712 digest of `AnchorDay(uint32 day,bytes32 root,uint32 agents)` under domain
  `EIP712Domain(name="FlyLogRoots",version="2",chainId=4663,verifyingContract=0x9344…c30)`, with `day`/`root` from the file
  and `agents` from the file's own `agents` count.

- (added 2026-12-14, Alex/fly.ai gave the ABI and the mapping rule) the anchor tx's `DayAnchored(uint32 indexed day, bytes32
  root, uint32 agents, address[] validators)` event carries the file's day, root and agents, and its wallet list equals the
  wallets of the validator keys recovered from the signatures **submitted in that transaction's calldata**, each key mapped
  to its wallet **as of the anchor**: replayed from `ValidatorSet(address indexed wallet, address indexed key)` events before
  the anchor tx (`walletOf` is mutable; a wallet that later moved to a new key maps to zero today), deduplicated by wallet.
  `eth_getLogs` is read in 9M-block spans (public RPC caps a request at 10M blocks).
- (added 2026-12-14, second package) where a `validatorSignatures` entry carries fly.ai's `inAnchorTx` flag, the flag equals
  whether that signature is actually in the anchor transaction's calldata.
- (added 2026-12-14, third package) where an `inAnchorTx: false` entry carries a `reason`:
  `key-not-in-force` must hold on chain (the key is not its wallet's key in the as-of-anchor replay above);
  `after-submission` has only its checkable half checked (the key WAS its wallet's key at the anchor). The ordering itself
  (the signature arrived after the ones the anchor tx carries) rests on fly.ai's own `receivedAt` and the anchor block's
  one-second timestamp, so it is reported as declared, not verified. A reason on a `true` flag, or an unknown reason, fails.
  Falsification: swapping the two reasons (12-04 -> after-submission, 12-08 -> key-not-in-force) fails both days.

Not checked here: `receivedAt` (fly.ai's server record), each log's entries root against its trade lines, the /looks proofs, the completeness reports (fly.ai's
own check of its own logs, which the root does not cover), and any validator condition beyond having a wallet mapped
(the replay mirrors `walletOf`, not a separate validator flag).

## Result (2026-12-14, public RPC)

| day | logs (ML-DSA-65 OK) | looks | validators OK | root | on chain | anchor tx |
|---|---|---|---|---|---|---|
| 2026-12-04 | 24 / 24 | 0 | 4 / 4 | 0xecf21339c70a… | equal | OK |
| 2026-12-05 | 10 / 10 | 0 | 3 / 3 | 0x56358362b2b3… | equal | OK |
| 2026-12-06 | 10 / 10 | 0 | 3 / 3 | 0x605c002ed9d9… | equal | OK |
| 2026-12-07 | 9 / 9 | 0 | 3 / 3 | 0x925f989845ce… | equal | OK |
| 2026-12-08 | 12 / 12 | 0 | 5 / 5 | 0x6815917b96fe… | equal | OK |
| 2026-12-09 | 6 / 6 | 0 | 3 / 3 | 0x788a0f97d7c5… | equal | OK |
| 2026-12-10 | 15 / 15 | 9 | 3 / 3 | 0x3aa82ba2660c… | equal | OK |
| 2026-12-11 | 14 / 14 | 12 | 3 / 3 | 0xaaa74f8ce059… | equal | OK |

ALL PASS: 100 signatures, 21 looks, 24 validator signatures, 8 roots, 8 DayAnchored events (wallet lists match on all 8).

Two day files carry one validator signature each that is **not in the anchor transaction** (12-04 key `0x77511b76…`,
12-08 key `0x73c80e2d…`): the signature is valid over the day's digest, but the contract never saw it, so it is not counted
on chain. The checker reports these as `file-only`, not as failures. A first version that counted every file signature
failed 12-08 (5 keys vs 4 event wallets) and passed 12-04 only because `0x77511b76…` had no wallet yet: our model was wrong,
not the anchor.

Control: for 12-11 (anchor block 136,694,401) key `0x655615b3…` maps to wallet `0x6fb52f9c…` as of the anchor and to nothing
with today's mapping, which is the rotation case fly.ai named; a checker that used today's `walletOf` would fail that day. Mutations that must fail (both run, both do):
changing `"fly":85` to `86` in one 12-11 message fails that signature, that leaf and the day root (the on-chain root no
longer matches the file); flipping a byte inside one validator signature, or changing its `key` field to an address it
doesn't recover to, fails that one validator check without touching the other two or the day's own PASS/FAIL on logs/root.

What a pass does not say: that the trade logs are complete (the root commits to what was logged, not to what was left
out); that the on-chain `DayAnchored` event counted the same validator set (not checked here); or anything about the
12-10/12-11 completeness reports, which are fly.ai checking its own logs.

New dependency for the validator check: `eth_account` (EIP-712 structured-data encode + ECDSA recover), alongside the
existing `pycryptodome` and `dilithium_py`.

## Re-run on the second package (2026-12-14)

fly.ai added `inAnchorTx` to every validator signature after we reported the two file-only signatures
(`erc8547-anchored-days.zip`, sha256 `0301a80045143487a18719f0c3660bcfb746c465dda19886e14768444db262c4`).

- ALL PASS, 8/8 days; all 24 `inAnchorTx` flags equal the calldata (12-04 `0x7751…` and 12-08 `0x73c8…` false, the rest true).
- Against the first package: every root and leaf is identical, every validator signature is identical apart from the new field, and
  nothing else in the day files changed.
- fly.ai's account of the 12-04 signature checks out on chain: wallet `0xb7d4…` set key `0x7751…` at block 131,427,617 and replaced it at
  131,443,902, before that day's anchor (133,214,783), so it is an old-key signature the contract would not count.
- Mutation: setting the 12-08 `0x73c8…` flag to true fails, naming that key ("inAnchorTx=True but calldata says False").

Third package (2026-12-14): ALL PASS again; 27 validator signatures, 25 in the anchor transactions and 2 not:
12-04 `0x7751…` key-not-in-force (confirmed on chain), 12-08 `0x73c8…` after-submission (key in force confirmed;
order declared by fly.ai's receivedAt, not checkable on chain).

## Next-day bound (15 Dec 2026)

Package `erc8547-anchored-days.zip` sha256 `2534bfbf9cac2bf2c0e69eedea148220a65042b91a4e434f3d7bd085cda2698e` (fly.ai, pinned by hash).
Two validator signatures the day's own anchor did not carry (12-04 key 0x7751…, 12-08 key 0x73c8…) now name `carriedTx`, the 12-13
anchor (day 20800, block 138,251,920). `check_days.py` now checks, for each: its bytes are in that tx's calldata; the tx is in a later
block than the day's own anchor (+5,037,137 and +3,957,941 blocks); under day 20800's own digest it recovers to an address that is no
validator key there, so it cannot count toward that quorum (Pavlo's point); and day 20800's DayAnchored wallets equal the wallets of
the calldata signatures that do recover to in-force keys (3 of 5; key 0x73c8… appears twice and its wallet counts once, through the
fresh signature). What it bounds: the block is an upper bound on when fly.ai held the signature; `receivedAt` stays fly.ai's claim.
Result: all 8 days PASS. A copy with `carriedTx` pointed at an earlier anchor fails (`not in carriedTx calldata`).
Output: `runs/package-2534bfbf-carriedtx.txt`.
