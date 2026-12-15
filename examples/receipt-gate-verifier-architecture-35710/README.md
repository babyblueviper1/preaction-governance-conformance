# receipt-gate-verifier-architecture-check: Receipt Gate's Verifier side (Vértice Criativo, bundle #35710, 2026-12-13/14)

An independent check of Receipt Gate's Verifier-side claims (proof bundle, offline verifier, head chain, both anchors), written from the
gate owner's own Verifier-side notes alone (`VERIFIER-NOTES.md` v2) — without the gate's code or its `verify-receipt.html` — and run
with our own code and our own Bitcoin node, not theirs.

    python3 -I check_bundle.py <bundle dir> --pin sha256:<fingerprint from a second channel> \
        --btc-cli bitcoin-cli --rotation <notice folder>    # stdlib + cryptography (Ed25519), no network -> ALL PASS, 1 finding

`<bundle dir>` is a `proof.json` + `anchors/` export from the gate (ask the gate owner for one, or export your own). `<notice folder>`
is the public rotation notice below. Nothing here signs anything.

## Second round (2026-12-14): an action receipt and the session attestations

The first run left two claims unexercised (see "What a pass does not say" below). The gate owner then sent one real action receipt
and the synthetic session-lifecycle pack built for another reviewer. Both are pinned here by hash and **not republished**; ask the
gate owner for them. The same `check_bundle.py` runs on the receipt (one generalisation: the head-to-head link is only checked when
the bundle's receipt is itself a batch head, as #35710 was; otherwise it reports SKIP), and a new `check_sessions.py`, written from
the pack's README and its signed data alone (the pack's own `verify-synthetic.mjs` was not read or run), checks the attestations.

| input | sha256 | from |
| --- | --- | --- |
| `receipt-38585-proof-2026-12-14T171236.zip` | `d501813c…cf53f11` | sent by the gate owner 2026-12-14 |
| its `proof.json` | `f6e16a79…96110347` | inside that zip |
| `head-38641.json` (= the `.ots` stamped digest) | `95fcd222…ffb246462` | inside that zip |
| `receipt-gate-session-lifecycle-review-v2-fa6d6a8.zip` | `91d0edb7…cb63fdd5` | sent by the gate owner 2026-12-14; pack at gate commit `fa6d6a8a2a44f9b05a39f037311a165cf4cf9bcf` |
| its `synthetic/index.json` | `817b5c43…f622b9` | inside that zip |
| its `synthetic/receipts.jsonl` | `f36fa7de…a230c9` | inside that zip |

Full zip hashes: `d501813cfad5938e322bba04a0efda193c5a38097643590b39aa3e948cf53f11` (receipt) and
`91d0edb761860f64e3d7d2de4a34a6d6fa0fdcd6e359d8a4a5051d33cb63fdd5` (pack).

**Action receipt #38585** (`runs/2026-12-14-action-receipt-38585.txt`): 22 PASS, 1 SKIP, 1 UNDERSPECIFIED, 0 FAIL. Five Ed25519
signatures under the current key; RFC 9162 inclusion at index 7; `headDigest = sha256(JCS(head))`; the `.ots` walks to Bitcoin block
980155 and its merkle root matches our own node; Sepolia `head(1352)` holds the headDigest. The SKIP is the head-to-head link (a
`tool-use` record is not a batch head). The sealed-content claim, as far as a public proof can carry it: the `commitment` is a field
of the signed record, so the signature, inclusion and both anchors fix it. Whether it **opens** to a given content is UNDERSPECIFIED:
the notes give no preimage rule and the bundle carries no plaintext, by design.

**Session attestations** (`runs/2026-12-14-sessions-fa6d6a8.txt`): 51 PASS, 0 FAIL, 0 UNDERSPECIFIED. 45 records signed and chained;
10 user statements verify under their own keys; 6 batch heads recompute; every scenario's `sessionDigest = sha256(utf8(session_id))`;
no record carries the stranger key (the refused attempts left no receipt). For the three marks: `lastEventSeq` is the session's
latest activity receipt, its `issuedAt` equals `lastEventAt`, and the idle gap (1,817 / 1,823 / 1,819 ms) is at least `markIdleMs`
(1,500); the owner override (#18) sits inside the maintenance interval turned on at #17 and off at #19. For all six attestations,
`receiptCount`, `marks`, `termination` (route, receipt, bound key) and `chainHeadDigest` recompute from the signed records alone.
Three tampered copies (S4's `marks` emptied, a mark's `markIdleMs` raised, a tool-use decision flipped) each fail.

Findings from this round, both for the notes rather than the data:
- **`sessionReceiptsDigest` has no stated preimage** in the pack. The checker tries the obvious readings and all six match one:
  `sha256(JCS([sha256(JCS(record)) for each record of the session in seqFrom..seqTo, in order]))`, digests as `sha256:<hex>`
  strings. Worth one line in the notes so a reader does not have to search for it.
- **The pack's README says batches are hourly "so none in this run"**, while the chain holds six batch heads, each `closedBy:
  "session attested"`. That matches the Verifier notes (batches also close on attestation); the README line is the one out of step.

What this round still does not say: a mark shows the owner's key declared the session over, not that the agent stopped; times are the
gate's own clock; the session pack is synthetic, on a throwaway gate with throwaway keys.

The first-round run below was made without a Sepolia endpoint (41 PASS, 1 SKIP). The same run with `--sepolia-rpc` is
`runs/2026-12-14-bundle-35710-with-sepolia.txt`: 42 PASS, 1 FINDING, 0 FAIL. An identical copy of the first-round checker (same
sha256) and that run were also published at
[babyblueviper1/invinoveritas `examples/receipt-gate-check` (f0e9a2192)](https://github.com/babyblueviper1/invinoveritas/tree/f0e9a2192/examples/receipt-gate-check);
this folder is the one we keep up to date. The first round ran `check_bundle.py` sha256 `ef31ac84…63063d`; the second-round
version (`ef2a3e84…640c288`, the only change is the SKIP above plus the commitment lines) reproduces it, as the with-Sepolia run shows.

## Context

Same request as our [`key-rotation-vertice-35709`](../key-rotation-vertice-35709) check: could someone holding only a bundle, the
gate's public pin, and the Verifier-side notes recompute everything the notes claim, with their own code? The gate owner's architecture
page named the Verifier side (proof bundle, offline verifier, session attestation) as the part worth an outside eye. The notes went
through one round themselves first: a second reader at the gate (Tiago Pinto) found four claims the v1 notes overstated, and the v2
notes sent here already carry that correction (cutoff basis, block-time precision, "compare with your own node" instead of an
explorer, and the offline verifier's pin provenance). This check is against v2.

## Inputs (pinned)

| input | sha256 | from |
| --- | --- | --- |
| `VERIFIER-NOTES.md` v2 | `d00225…b840d39` | sent directly by the gate owner, 2026-12-14 |
| proof bundle `proof.json` (receipt #35710) | `6fcb4a…80cd9b22` | `receipt-35710-proof-2026-12-13T221004.zip`, sent by the gate owner 2026-12-13 |
| `rotation-35709.json` | `936f87…dd81ea2b` | [verticecriativo/receipt-gate-evidence, notices/2026-12-12-key-exposure](https://github.com/verticecriativo/receipt-gate-evidence/tree/main/notices/2026-12-12-key-exposure), commit `240e348` |
| `head-33377.json` | `47e01f…87488d16` | same notice folder (cutoff head) |
| `head-33207.json` | `314c76…61f1d415` | same notice folder (last head that holds on Bitcoin alone) |
| pin (current) | `sha256:9115f4…2b156aac` | the gate owner's channel, a second time, out of band from the bundle |

## Result (2026-12-14)

41 PASS, 1 SKIP (Sepolia — no RPC endpoint supplied this run), 1 FINDING, 0 FAIL.

| area | checks | result |
| --- | --- | --- |
| pin + keyring | fingerprint = sha256(raw public key); bundle fingerprint == out-of-band pin; keyring agrees with the bundle's gate key | PASS |
| signatures | receipt #35710, batch head #35777, both anchor receipts (#35778 OTS, #35779 EVM), confirmed receipt #35918 — Ed25519 over JCS(record), all under the new key | PASS (5/5) |
| head digest | previousHeadDigest(#35777) == headDigest(#35710); headDigest recomputes as `sha256(JCS(head))` (the notes don't say which candidate — this is the one that matches); anchor #35778's previousRecordDigest == sha256(JCS(head #35777)) | PASS |
| inclusion | RFC 9162 path from JCS(receipt #35710), index 0 of 67, reaches head #35777's root | PASS |
| Bitcoin anchor | head-35777.json == JCS(record); stampedDigest == sha256(head file) and != headDigest (two different values, as the notes warn); .ots walks to block 979990, merkle root matches our own node | PASS |
| Sepolia anchor | not run this pass (no `--sepolia-rpc` given) | SKIP |
| rotation #35709 | signed by the new key over JCS(record); old key's continuity signature over the 671-byte handover verifies, fails with cutoff+1; rotation record sits on the chain (its digest == #35710's previousRecordDigest); gapStatement names #35708 | PASS |
| cutoff head #33377 | canonical; headDigest == sha256(JCS(head)); **the NOTICE defines `cutoff.headDigest` as the record digest, not a head's own headDigest** — recomputes correctly as such | PASS, 1 FINDING (naming) |
| cutoff head #33377, Bitcoin | earliest attestation = block 979802 (10:38:48 UTC), 488 s **after** the exposure (10:30:40 UTC) — confirms the gate owner's own v2 correction (the old "10:24" cutoff time was a calendar submission stamp, not Bitcoin-backed) | PASS |
| bitcoinOnly head #33207, Bitcoin | attestation = block 979782 (07:43:47 UTC), 10,013 s (2 h 47 min) **before** the exposure — this is the last head that holds on Bitcoin alone, as v2 says | PASS |

Four tampered copies of the bundle (flipped byte in the receipt's signature; leaf index off by one; the Merkle root; a flipped byte in
the head file) each fail — 1, 1, 4, and 2 checks respectively, depending on how far downstream the tamper propagates.

## The one finding

`cutoff.headDigest` (in the rotation record) and `cutoffHeadDigest` (in the keyring) hold `sha256(JCS(record))` — the **record**
digest — while a record's own `headDigest` field holds `sha256(JCS(head))`. Same name, two different preimages. This is exactly the
mix-up the v2 notes already warn readers about; the checker confirms it's real by trying both candidates and reporting which one the
field actually holds, rather than taking the field's name at face value. The gate owner's plan (per the same conversation this check
was requested in) is to keep the signed #35709 record as published — correctly, since rewriting a signed record would be worse than a
naming gap — document the meaning next to the field, and use `cutoffRecordDigest` for this value from the next rotation on.

## What a pass does not say

- **This bundle is a batch head, not an action receipt.** It exercises inclusion, the head chain and both anchors, not the
  sealed-content claim a real action receipt would carry, and not a session attestation. Both are covered by the second round above.
- **The new pin itself must reach a relying party through a channel other than this bundle.** This check received it a second time,
  directly from the gate owner over Telegram — a second channel, but still a channel the gate owner controls. It is not a
  cross-reader attestation.
- **Up to #33207 the order rests on Bitcoin alone**; #33208–#33377 rely on the gate's own OpenTimestamps calendar receipt time plus
  the chain, same caveat as the `key-rotation-vertice-35709` check.
- **Coverage:** the bundle holds signed records only; it says nothing about actions that never passed through the gate.

Independent of [Vértice Criativo](https://github.com/verticecriativo)'s own code; written from their notes and a bundle they sent,
checked against our own Bitcoin node.

## Third round: opening check (14 Dec 2026)

Input (pinned by hash, not republished): `receipt-gate-opened-receipt-for-fede-183e81f.zip`
SHA-256 `70567f933c3dbe1c7142b2e6e4ce857edbfc221e8f97632135b8ea55a38d2ce8`, a synthetic tool call on a throwaway gate
at commit 183e81f, shared opened by its owner, with the profile `claude-code.tool-use` 0.2.0.

`check_opening.py <proof.json> <profile.json> --mutants`, from the rule in the pack README:
19 PASS, 0 FAIL (signatures, RFC 9162 inclusion, commitment = sha256(JCS(opening.content)), values = exactly the
profile's fields, inputDigest and toolNameDigest recomputed from the opening, opening values = signed record fields).
4 of 4 tampered copies fail. Output: `runs/opened-receipt-183e81f.txt`.

This closes round 2's UNDERSPECIFIED: the commitment can be opened and checked when the owner shares the opening. A public
proof still carries no opening, by design (the blinding stays with the owner). Not checked here: the OTS anchor of head 20.

## Negative openings (Vertice 13b0fab, 2026-12-15)

Seven cases Vertice built from opened receipt #16, each changing only the unsigned opening (zip sha256
`8a277fa0385cebff62fe44c8fa00d47222e081cea4749ae2c1c8ac04e374a194`). Expected verdicts are theirs, written from the rule.
`negative-13b0fab/` holds the proofs, their `cases.json`, and `profile_from_control.json` (domain, version, profile and field list
read from the N0 control, whose values passed "values cover / hold only profile fields" against the real profile on 12-14).

Result (`runs/negative-openings-13b0fab.txt`): our check_opening.py agrees on 7 of 7. Before this commit it agreed on 6: like Vertice's
verifier at 183e81f, it never looked at a carried `toolResultJcs`, so N6 (a result carried with `resultDigest: null`) passed. Fixed:
a carried result needs a committed `resultDigest` equal to its hash, and the opening may carry nothing else.
Rerun: `for f in negative-13b0fab/N*.proof.json; do python3 -I check_opening.py $f negative-13b0fab/profile_from_control.json; done`
