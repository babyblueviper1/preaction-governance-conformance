# mutual-head-witness (MHW-0)

Two hash-chained logs hold each other's heads every day; anyone can check both directions from public bytes, offline.

    python3 -I check_mhw.py              # the real window: 30 holds, 2026-12-01..12-13 -> ALL PASS
    python3 -I check_mhw.py --vectors    # P1 + 8 failing mutations -> ALL VECTORS AS EXPECTED

Python 3 standard library only (`bip340.py` is a stdlib BIP-340 verifier/signer), no network. Spec: [SPEC.md](SPEC.md).

## Data (taken 2026-12-13, 09:13-09:15 UTC)

| file | source |
| --- | --- |
| `data/jidec_entries_400_505.jsonl` | `GET https://ledger.horizonshield.dev/ledger/{n}?format=json`, n = 400..505, each response's exact bytes in `served_bytes` |
| `data/invinoveritas_holds_of_jidec.jsonl` | invinoveritas's 13 signed `witnessed_claim` events over JIDEC's `/ledger/head`, as nos.lol and relay.primal.net returned them (ids in invinoveritas's `data/jidec_head_witness.jsonl`) |
| `data/invinoveritas_chain_281_561.jsonl` | the `chain` block of every entry 281..561 in `GET https://api.babyblueviper.com/ledger` (2,057,789 bytes, sha256 `4cd61fb5ea6d1df70a28e9dc731c3035d56a51a8d0753e7d917b05aa39037d9b`), both records of entry 366 included |

Keys: invinoveritas `6786e18a864893a900bd9858e650f67ccc3513f248fed374b591e2ff6922fbb7`. The JIDEC side's holds are checked through invinoveritas's signatures inside them and through JIDEC's own chain recipe (published in its `/ledger/head`).

## What the real window shows

- Every one of invinoveritas's 12 later holds of JIDEC's head reproduces from JIDEC's entries, recomputed forward from the 12-01 hold: JIDEC's chain 417..505 is anchored by an outside party.
- Every JIDEC entry holding an invinoveritas head (423..505) lies inside that anchored range, and every held head is one invinoveritas's ledger serves for that entry.
- One hold per UTC day in each direction, no gaps.
- invinoveritas's 2026-12-06 entry-number collision (366) is held on both sides and declared by invinoveritas; see SPEC.md.
