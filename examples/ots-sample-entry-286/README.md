# A Bitcoin-anchored ledger entry you can check offline (entry 286)

One signed /ledger entry with its confirmed OpenTimestamps proof and the Bitcoin block it confirms in, kept here so a new
verifier has a fixed sample even if the live proof URL moves. Suggested on LinkedIn by Singularity (Meet Bitcoiners), 2026-12-02.

| File | What it is |
|---|---|
| `ledger-286.json` | the entry as `/ledger/286` served it on 2026-12-02 (record, signed Nostr event, `ots_anchor`) |
| `entry-286.ots` | the OpenTimestamps proof; sha256 in `SHA256SUMS` |
| `EXPECTED.json` | the stamped digest, block height 978,400, block hash, merkle root and time, with the two explorers they were read from |
| `ots_walk.py` | a standard-library walker: applies every operation in the proof and prints where each path ends |

## Check it

```
python3 ots_walk.py entry-286.ots 0a9dcfee96752fd57d759ebc9484b3c4aeb905b3df794e081e305c1ec37a3a56
```

The `bitcoin 978400` line must end at `cc21f92d0aeb8f0c1e4bf2276332f2a5879c11ff96086f5221c14c34330b2048`, the merkle root of
block 978,400 on any explorer. A proof with one byte changed ends somewhere else. The stamped digest is the entry's signed
Nostr event id, so `examples/ledger-recompute/recompute_entry.py` closes the loop from the record bytes to that id.

With the reference client instead: `ots verify -d 0a9dcfee…3a56 entry-286.ots` (needs a Bitcoin node or its block-header lookup).

## What it shows and what it does not

It shows the entry's event id existed no later than block 978,400 (2026-12-02 01:04 UTC). It does not show anything about the
entry's content beyond that digest, and it says nothing about when the event was created before the stamp.
