# MHW-0: mutual head witness between two hash-chained logs (draft 0)

Status: draft for the OVAIC test bed. Authors: invinoveritas (Federico Blanco) with Toshikatsu Oga (HORIZON SHIELD / NENRIN).
First peers: the invinoveritas verdict ledger (A) and the HORIZON SHIELD JIDEC ledger (B), daily since 2026-12-01.

## Why

A log that only its own operator holds can be rewritten and re-served whole: every link still checks. VLC-1 (`--expect-prefix-head`) grades a log against a head held somewhere else. MHW-0 makes two logs that somewhere for each other, every day, in a form a third party can check from public bytes without trusting either operator.

## The exchange

Each peer publishes its current head. Each day, each peer records the other's head as a **hold**:

| form | who writes it | what it is |
| --- | --- | --- |
| held in a log | B, for A's head | B writes A's signed head event, byte for byte, into one of B's own chained entries (`record_canonical.heads[].event`). The entry is then part of B's chain and B's Bitcoin timestamp covers it. |
| held as an event | A, for B's head | A signs the exact bytes B serves at its head URL (`witnessed_claim`, `body` + `body_hash`) and broadcasts the event to public relays. |

A peer may use either form; a peer with a chained log SHOULD use the first, because then the hold is itself held by the other side's next hold.

## Checks (a hold passes only if every applicable check passes)

| id | check |
| --- | --- |
| B1 | the held-as-event hold: NIP-01 id recomputes; BIP-340 signature verifies; signer is the holding peer's published key; schema is the witnessed-claim schema |
| B2 | `sha256(body) == body_hash`; the body is the other peer's head document and its marker recomputes by that peer's published recipe |
| B3 | the head in the body equals the other log's running head at that entry number, recomputed forward from an earlier hold of the same log |
| B4 | the hold is not older than the entry it holds |
| L1 | the held-in-a-log entry's `record_canonical` hashes to its `claim_sha256` |
| L2 | that entry lies inside the holder's chain range anchored by the other peer's holds |
| L3 | each held event: NIP-01 id, BIP-340 signature by the held peer's published key, kind 30078, head schema tag |
| L4 | the event names the held log; its `head_hash` recomputes from its own fields; the entry number the wrapper claims is the one the event signs; that head is a head the held log serves for that entry |
| L5 | the holding entry is not older than the event it holds |
| C1 | cadence: at least one hold per UTC day in each direction; a gap of more than one day is a finding |
| M1 | mutual: every entry of B that holds A's head lies inside B's chain as A's own holds anchor it |
| A_* | the held log's own continuity: every head recomputes, each `prev_head_hash` is a head of the previous entry number, and two rows with one entry number are allowed only where that log declares the collision itself |

## What a pass shows, and what it does not

A pass shows that, on every day in the window, each log's head was signed by its own key and recorded by the other, and that neither log could have been rewritten and re-served after a hold without the other side's record disagreeing. It does not show that a log's entries are true, complete, or that refused or dropped requests were counted (that is a separate completeness declaration, e.g. a ledger checkpoint), and it does not show anything about the period before the first hold.

## Declared collision in the first window

A's entry 366 has two records (two writers were given one number on 2026-12-06, 14 s apart). A declares it in its checkpoint entry 448 and in `GET /ledger` `chain_spec.entry_number_collisions`. B's entry 452 holds both of A's 366 heads, so the fork is on an outside, Bitcoin-stamped record too. The vectors keep it as a passing case (declared), and F8 shows that the same shape without a declaration fails.

## Vectors

`vectors.json`: P1 is the real window (13 holds of B by A, 17 holds of A inside 15 B entries, 2026-12-01..12-13). F1..F8 are mutations of it: tampered head, a hold claiming a different entry, a back-dated hold, a missed day, a tampered body, a wrong key, a hold carrying another entry's head, an undeclared collision. Each must fail with exactly the listed check ids. Mutations that need a signature use a test key derived from a public string; no case is signed with a real key.
