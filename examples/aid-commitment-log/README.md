# ERC-8434 commitment log (Sepolia worked example)

A third-party issuer's commitment log for ERC-8434 (Agent Identity), recorded on Sepolia on 2026-10-14. The resolver run that uses it is in [garyyang-finchip/aid-standard `examples/sepolia-commitment-log`](https://github.com/garyyang-finchip/aid-standard/tree/main/examples/sepolia-commitment-log). Entry 1 is a `final` verdict written before the facet's `subjectWindow.until`. Entry 2 supersedes it after `until`. Both heads are OpenTimestamps-anchored in Bitcoin blocks 971924 and 971967.

## Head encoding: recorded before revision 2.12

`log.json` follows its own declared `head_rule`, which is a single hash over the entry and the previous head:

```
head_n = keccak256(tag_n || content_n || supersedes_n || head_{n-1})
```

ERC-8434 revision 2.12 (ethereum/ERCs#2044 at `4ae32d76`, section 7) made the commitment-log profile normative with a two-step encoding:

```
entryHash_n = H(tag_n || content_n || supersedes_n)
head_n      = H(head_{n-1} || entryHash_n),   head_0 = 32 zero bytes
```

So the stored heads in `log.json`, and the head signatures and OTS proofs over them, do not recompute under 2.12. The tags do follow the 2.12 tag rule. The anchored heads are left as recorded. Re-anchoring them now would date both entries after `until`, which would destroy the timing this example exists to show.

`erc8434-2.12-heads.json` gives the 2.12 `entryHash` and `head` for the same two entries, under both `keccak256` and `sha256`. These are test vectors for the normative encoding. They were not signed or anchored at the time.

## Check

```
python3 check_heads.py
```

Standard library only (keccak-256 is implemented in the file; `hashlib.sha3_256` is NIST SHA3, not keccak). It checks the following:
- each tag recomputes from the facet envelope (CAIP-10 subject, `facetType`, `subjectWindow`)
- each stored head matches the v1 rule
- the 2.12 entry hashes and heads match the vector file

It prints `ALL PASS` and exits 0 only when every check passes.

## Files

- `log.json`: the log (entries, heads, head signatures, OTS proofs with block headers).
- `facet-1.json`, `facet-2.json`, `envelope-1.json`, `envelope-2.json`: facet contents (`sha256` of JCS content = `digest`) and their envelopes.
- `aid-document.json`: the issuer's Document declaring the log.
- `build.py`, `recorder/`: how the log and the RPC replay were produced.
- `erc8434-2.12-heads.json`, `check_heads.py`: the revision 2.12 head vectors and their checker.
