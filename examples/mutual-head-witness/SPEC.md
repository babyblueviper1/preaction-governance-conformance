# MHW-0: mutual head witness between two hash-chained logs (draft 0.1)

Status: draft for the OVAIC test bed. Authors: Federico Blanco (invinoveritas) and Toshikatsu Oga (HORIZON SHIELD / NENRIN).
This text speaks of **log A** and **log B** only. Keys, chain ids, schemas, chain recipes and data sources for the peers of a given window are in `peers.json`; the first window's peers and data provenance are in README.md.

## Why

A log that only its own operator holds can be rewritten and re-served whole: every link still checks. VLC-1 (`--expect-prefix-head`) grades a log against a head held somewhere else. MHW-0 makes two logs that somewhere for each other, every day, in a form a third party can check from public bytes without trusting either operator.

## The exchange

Each peer publishes its current head. Each day, each peer records the other's head as a **hold**:

| form | who writes it | what it is |
| --- | --- | --- |
| held in a log | B, for A's head | B writes A's signed head event, byte for byte, into one of B's own chained entries (`record_canonical.heads[].event`). The entry is then part of B's chain and B's Bitcoin timestamp covers it. |
| held as an event | A, for B's head | A signs a body presented as B's head document (`witnessed_claim`, `body` + `body_hash`) and broadcasts the event to public relays. A's signature says only that A saw this body; B2 and B3 tie the body to B's chain. |

A peer may use either form; a peer with a chained log SHOULD use the first, because then the hold is itself held by the other side's next hold.

A peer whose daily job finds the other side's head unchanged still writes a hold (a **no-change** hold: same entry number and head as its previous hold). A quiet day and a missed day then look different on the record, and C1 can stay strict.

## Checks (a hold passes only if every applicable check passes)

Each check reports one or more fine ids (third column); a second reader must report the same ids for the same fault.

| check | what it checks | fine ids |
| --- | --- | --- |
| B1 | the held-as-event hold: NIP-01 id recomputes; BIP-340 signature verifies; signer is the holding peer's published key; schema is the witnessed-claim schema | `B1_ID` `B1_SIG` `B1_KEY` `B1_SCHEMA` |
| B2 | `sha256(body) == body_hash`; the body parses as B's head document and its marker recomputes by B's published recipe | `B2_BODY_HASH` `B2_MARKER` |
| B3 | the head in the body equals B's running head at that entry number, recomputed forward from the earliest hold of B (the anchor) | `B3_POSITION` (head differs) `B3_OUT_OF_RANGE` (entry number not in B's exported range) |
| B4 | the hold is not older than the B entry it holds | `B4_ORDER` |
| L1 | the held-in-a-log entry's `record_canonical` hashes to its `claim_sha256` | `L1_CLAIM` |
| L2 | the holding entry's number n is not below the earliest hold of B (it lies in B's range as anchored by A's holds) | `L2_OUT_OF_RANGE` |
| L3 | each held event: NIP-01 id, BIP-340 signature by A's published key, kind 30078, A's head schema tag | `L3_ID` `L3_SIG` `L3_KEY` `L3_SCHEMA` |
| L4 | the event names A's chain; its `head_hash` recomputes from its own fields; the entry number the wrapper claims is the one the event signs; that head is one A serves for that entry | `L4_CHAIN` `L4_RECOMPUTE` `L4_CLAIMED_ENTRY` `L4_NOT_IN_A_CHAIN` |
| L5 | the holding entry is not older than the event it holds | `L5_ORDER` |
| M1 | the holding entry's number n is not above the latest hold of B (every B entry that holds A's head is itself held by A) | `M1_NOT_YET_ANCHORED` |
| C1 | cadence, each direction: every UTC day from the day of the first hold through the day of the last hold carries at least one hold (no-change holds count) | `C1_MISSED_DAY` |
| A | A's own continuity: every head recomputes by A's recipe; each `prev_head_hash` is a head of the previous entry number; two rows with one entry number only where A declares the collision | `A_CHAIN_RECOMPUTE` `A_CHAIN_LINK` `A_UNDECLARED_COLLISION` |
| D | a collision declaration counts only if it is an event signed by A's key whose record hashes to its stated `record_sha256` (hash = sha256 of the record's canonical JSON: sorted keys, no whitespace, non-ASCII as `\u` escapes, the same form spelled out in B's chain recipe), to the event's `sha256` tag, and to A's chained `content_hash` for the entry the event names (the declaration is itself inside A's chain) | `A_DECLARATION_ID` `A_DECLARATION_SIG` `A_DECLARATION_KEY` `A_DECLARATION_CONTENT` `A_DECLARATION_NOT_IN_CHAIN` |

L2 and M1 are range checks only. Whether B's chain matches the heads A held is B3 alone, so one fault shows up under one id.

## What a pass shows

On every day in the window, each log's head was signed by its own key and recorded by the other, and neither log could have been rewritten and re-served after a hold without the other side's record disagreeing.

## What a pass cannot say

- Anything about the entries' truth or completeness, or whether refused or dropped requests were counted. That is a separate completeness declaration (for example a ledger checkpoint).
- Anything before the first hold. The first hold of B is the anchor B3 recomputes from; nothing checks the anchor itself.
- Anything after the last hold: C1 judges the days from the first hold to the last, not the days after.
- That a relay kept every event. A relay can drop an event; it then cannot be retaken, and the input reads MISSING on retake.
- A past head document of B byte for byte as B served it. B's /ledger/head bytes change with every entry. Since 2026-12-18 B also serves a compact head for each n at a fixed address (`peers.json` B.sources.head_fixed); `retake_data.py` refetches it for every hold and checks that each field it carries (n, head, prev_entry_sha256, entry_sha256, root, chain, schema) equals the body in A's hold. The 13 holds of this window predate the fixed address and hold the longer /ledger/head document, so they agree field for field, not byte for byte; holds A takes from the fixed address can be retaken byte for byte.
- Anything about a declaration before it was made. A declaration is visible only from the time it is signed (see below).

## Declared collision in the first window

Log A's entry 366 has two records: two writers were given one number, and their two head events were signed 18 s apart on 2026-12-06 (00:26:58Z and 00:27:16Z). B's entry 452 (created 02:54:59Z that day) holds both heads, both with the same previous head, so the fork is on an outside, Bitcoin-stamped record too. A declares the collision in its checkpoint entry 448, signed 2026-12-08 09:19:33Z (`data/log_a_declaration_checkpoint_448.event.json`; also `GET /ledger` `chain_spec.entry_number_collisions`). The checker reads the declared set only from that signed event, never from a constant.

"Declared, therefore pass" is the answer from after 2026-12-08 09:19:33Z. Run on 2026-12-06 or 12-07, the same check would have reported `A_UNDECLARED_COLLISION` for 366, and that was the correct finding then. The vectors keep 366 as a declared case; F8 shows the same shape without a declaration failing, and F9 shows a declaration not signed by A not counting.

## Vectors

`vectors.json`: P1 is the real window. F1..F9 are mutations of it: tampered head, a hold claiming a different entry, a back-dated hold, a missed day, a tampered body, a wrong key, a hold carrying another entry's head, an undeclared collision, a declaration not signed by A. Each must fail with exactly the listed fine ids. Mutations that need a signature use a test key derived from a public string; no case is signed with a real key.

## Retaking the inputs

`retake_data.py` fetches every input again from the sources in `peers.json`, writes `data_retaken/` with `TAKEN.json` (sha256, size, source and time of each file) and reports, per input, SAME, CHANGED or MISSING against `data/`.
