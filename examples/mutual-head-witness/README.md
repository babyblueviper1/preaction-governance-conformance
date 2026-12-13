# mutual-head-witness (MHW-0)

Two hash-chained logs hold each other's heads every day; anyone can check both directions from public bytes, offline.

    python3 -I check_mhw.py              # the real window: 30 holds, 2026-12-01..12-13 -> ALL PASS
    python3 -I check_mhw.py --vectors    # P1 + 9 failing mutations -> ALL VECTORS AS EXPECTED
    python3 -I retake_data.py            # (network) fetch every input again; SAME / CHANGED / MISSING per input

Python 3 standard library only (`bip340.py` is a stdlib BIP-340 verifier/signer). The checker needs no network. Spec: [SPEC.md](SPEC.md) (log A / log B); the peers of this window are in [peers.json](peers.json).

Draft 0.1 (2026-12-13) folds in Toshikatsu Oga's read of draft 0: he ran the checker in a sandbox with no network (30 holds, all vectors as expected) and wrote a second reader from SPEC.md alone. Changes: the declared-collision set is read from A's signed checkpoint event in `data/` instead of a constant (new vector F9); L2/M1 are range checks only, chain agreement is B3 alone; C1's window is stated; the SPEC lists every fine id; the held-as-event wording no longer claims A signs B's exact served bytes; peer names moved out of the SPEC body; `retake_data.py`; a list of what a pass cannot say; and the date note on the 366 declaration.

Follow-up (2026-12-13): HORIZON SHIELD's second reader, brought up to 0.1 from SPEC.md and `peers.json` (written after its author had read `check_mhw.py`; no code taken from it, his words), reports the same ids as `check_mhw.py` on all ten vectors and passes the 30 holds. His one open point, the canonical form behind the declaration's `record_sha256`, is now named in SPEC check D and `peers.json` (sorted keys, no whitespace, ASCII).

Peers of this window: log A = the invinoveritas verdict ledger, log B = the HORIZON SHIELD JIDEC ledger.

## Data (taken 2026-12-13, 09:13-09:15 UTC)

| file | source |
| --- | --- |
| `data/jidec_entries_400_505.jsonl` | `GET https://ledger.horizonshield.dev/ledger/{n}?format=json`, n = 400..505, each response's exact bytes in `served_bytes` |
| `data/invinoveritas_holds_of_jidec.jsonl` | invinoveritas's 13 signed `witnessed_claim` events over JIDEC's `/ledger/head`, as nos.lol and relay.primal.net returned them (ids in invinoveritas's `data/jidec_head_witness.jsonl`) |
| `data/log_a_declaration_checkpoint_448.event.json` | invinoveritas's signed checkpoint-448 event (id `3eb3dea24c5c898196be8a63adcfca2d6f7db3dfc5f60552acd255bf477fc4e4`, from nos.lol), whose record lists the entry-366 collision; its record hash is invinoveritas's chained content hash for entry 448 |
| `data/invinoveritas_chain_281_561.jsonl` | the `chain` block of every entry 281..561 in `GET https://api.babyblueviper.com/ledger` (2,057,789 bytes, sha256 `4cd61fb5ea6d1df70a28e9dc731c3035d56a51a8d0753e7d917b05aa39037d9b`), both records of entry 366 included |

Keys: invinoveritas `6786e18a864893a900bd9858e650f67ccc3513f248fed374b591e2ff6922fbb7`. The JIDEC side's holds are checked through invinoveritas's signatures inside them and through JIDEC's own chain recipe (published in its `/ledger/head`).

## What the real window shows

- Every one of invinoveritas's 12 later holds of JIDEC's head reproduces from JIDEC's entries, recomputed forward from the 12-01 hold: JIDEC's chain 417..505 is anchored by an outside party.
- Every JIDEC entry holding an invinoveritas head (423..505) lies inside that anchored range, and every held head is one invinoveritas's ledger serves for that entry.
- One hold per UTC day in each direction, no gaps, from the first hold to the last.
- Retaken 2026-12-13 from the public sources: every input SAME (`retake_data.py`).
- invinoveritas's 2026-12-06 entry-number collision (366) is held on both sides and declared by invinoveritas; see SPEC.md.
