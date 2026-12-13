# key-rotation-check: Receipt Gate rotation #35709 (Vértice Criativo, 2026-12-13)

An independent check of a published signing-key rotation, run with our own code and our own Bitcoin node, not the gate owner's tools.

    python3 -I check_rotation.py <evidence-pack dir> <rotation-35709.json>   # stdlib only, no network -> ALL PASS (9/9)
    python3 -I check_ots.py <evidence-pack dir>                              # needs python-opentimestamps + your bitcoind -> ALL PASS (3/3)

`ed25519.py` is a stdlib Ed25519 verifier (RFC 8032; passes the RFC's test vectors). Nothing here signs anything.

## What happened

The gate's signing key `rg-hook-gate-2026-11-21` (pin `sha256:76973bc0…4c6a6fab`) was exposed on 2026-12-12 at 10:30:40 UTC; the owner published a notice and, on 2026-12-13 at 14:27:51 UTC, a rotation record (#35709) in the same hash chain. Notice and record: [verticecriativo/receipt-gate-evidence, notices/2026-12-12-key-exposure](https://github.com/verticecriativo/receipt-gate-evidence/tree/main/notices/2026-12-12-key-exposure).

## Inputs (pinned)

| input | sha256 | from |
| --- | --- | --- |
| `rotation-35709.json` | `936f8735…dd81ea2b` | the notice folder above (commit `ec592c2`; the handover definition is in the notice at `240e348`) |
| evidence pack zip | `ce692914…d2f745a5` | `evidence-pack-2026-12-12_2026-12-13-2026-12-13T164401.zip`, sent by the gate owner 2026-12-13 |
| its `bundle.json` | `16ea13dd…3464ec7` | inside the zip; the checker refuses any other bytes |

## Result (2026-12-13)

| id | check | result |
| --- | --- | --- |
| R1 | rotation record signed by the new key over JCS(record); sha256(new key) = the new pin `9115f435…2b156aac` | PASS |
| R2 | cutoff.sequence 33377 → 33378 breaks R1 | PASS |
| C1 | chain #33164–#36577 contiguous, every link = sha256(JCS(previous record)) | PASS (3,414 records) |
| C2 | old key signs #33164–#35708, new key from #35709; no old-key signature after #35708 | PASS (2,545 old / 869 new) |
| C3 | the pack's #35709 is the published rotation record, byte for byte | PASS |
| C4 | #35708's digest = gap chainHeadDigest = rotation previousRecordDigest (`055d827c…`); #33377's = cutoff.headDigest (`47e01f99…`) | PASS |
| C5 | the vouched gap is exactly #33378–#35708 | PASS |
| M1 | batch-001274's RFC 9162 root over #35687–#35709 (rotation included) = head #35710's root | PASS |
| H1 | old key's continuity signature over the six named handover fields; fails with cutoff 33378 | PASS |
| B  | Bitcoin: #33164 in block 979742 (02:22:56Z 12 Dec); #33377 in 979802 (10:38:48Z, 8 min after the exposure); #35710 in 979989 (14:39:29Z 13 Dec) | PASS (merkle roots read from our node) |

Two mutated packs (one byte changed in #34500; an old-key signature copied onto #36000) each fail C1/C2 as expected.

## What a pass does not say

- **Up to #33207 the order rests on Bitcoin alone** (block 979782, 07:43:47 UTC, 2 h 47 min before the exposure). #33208–#33377 rely on the OpenTimestamps calendars' receipt time (10:24) plus the chain: #33377's block is 8 minutes after the exposure, as the owner's corrected notice says.
- **#33378–#35708 count only through the new key's gap statement.** Their old-key signatures verify, but after 10:30:40 anyone holding the leaked seed could make one; what fixes them is that they sit on the chain the rotation record (signed by the new key, Bitcoin-stamped through #35710) names.
- **The continuity signature proves nothing on its own** (H1 is checked because the record carries it, not because anything rests on it).
- **The new pin itself** must reach a relying party through a channel other than this record. That is outside what bytes can prove.
- **Coverage:** the pack holds signed records only; it says nothing about actions that never passed through the gate.
