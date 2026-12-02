# ERC-8281 conformance run: the Base Sepolia reference deployment (2026-12-02)

An independent run against the ERC-8281 deployment that two implementers cited as evidence for Review on the Magicians thread
(t/28399/25 and /26): contract `0x0963Fd33DF80c94360F2DC22e5c09517AeE7ED5c` on Base Sepolia (chain 84532).
Spec: ethereum/ERCs `ERCS/erc-8281.md` at 0986f3ad (sha256 4bbc331b…933b). Suite: `assets/erc-8281` at the same commit,
file digests in SHA256SUMS.txt (test-vectors.json 850b2c96…, verify.mjs 3554e16f…).

| check | how | result |
|---|---|---|
| merged suite | `cd suite && node run_vectors.mjs` | 33 passed, 0 failed (`run_suite.txt`) |
| live envelope | `node live_verify.mjs .`: the reference `verify()` over the public example (observation bytes + envelope, tx 0xf2e1f6c0…, block 41,658,348) with a live RPC | valid on sepolia.base.org; a one-bit tampered observation fails `digest_mismatch` (`run_live.txt`) |
| full log history | `python3 -I scan_logs.py scan.json`: every log the contract emitted (Blockscout API) | 642 logs, all with exactly three topics and the canonical topic-0; committers: 0x85fa…bf1a 641 (442 distinct digests, first block 41,731,493, 2026-05-19), 0xdb06…b0d3 1; 443 distinct digests overall (`run_scan.txt`) |
| ERC-165 (SHOULD, spec line 64) | `python3 -I erc165_check.py` | `supportsInterface(0xb5c645bd)` and `(0x01ffc9a7)` both revert; the 279-byte runtime code has the topic-0 and the `record(bytes32)` selector and no `supportsInterface` selector (`run_erc165.txt`) |

Reading: the log history reproduces the implementer's published counts exactly (642 / 641 / 442 / first block 41,731,493). The
deployment does not implement ERC-165; the spec makes that a SHOULD (the merged reference contract `ObservationCommitment.sol` does
implement it), so it is a gap in on-chain discovery, not a MUST failure. A relying party can still verify every commitment.

Not evaluated: the observation bytes behind the gateway's 641 commitments (not public; only the one example envelope was checked
end to end); the Ethereum mainnet anchor named on the thread (full address not published there); whether the contract is the one
compiled from `ObservationCommitment.sol` (no source verification run); any RPC other than sepolia.base.org for the receipt
(publicnode returned `receipt_not_found` for this old block, a pruned node, not a verifier result).
The scan reads `latest`, so a rerun after 2026-12-01 may show more logs; the counts above cover blocks 41,658,348..66,054,934.
