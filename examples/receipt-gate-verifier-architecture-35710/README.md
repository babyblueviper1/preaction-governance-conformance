# receipt-gate-verifier-architecture-check: Receipt Gate's Verifier side (Vértice Criativo, bundle #35710, 2026-12-13/14)

An independent check of Receipt Gate's Verifier-side claims (proof bundle, offline verifier, head chain, both anchors), written from the
gate owner's own Verifier-side notes alone (`VERIFIER-NOTES.md` v2) — without the gate's code or its `verify-receipt.html` — and run
with our own code and our own Bitcoin node, not theirs.

    python3 -I check_bundle.py <bundle dir> --pin sha256:<fingerprint from a second channel> \
        --btc-cli bitcoin-cli --rotation <notice folder>    # stdlib + cryptography (Ed25519), no network -> ALL PASS, 1 finding

`<bundle dir>` is a `proof.json` + `anchors/` export from the gate (ask the gate owner for one, or export your own). `<notice folder>`
is the public rotation notice below. Nothing here signs anything.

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
  sealed-content claim a real action receipt would carry, and not a session attestation. Neither was in scope for this run.
- **The new pin itself must reach a relying party through a channel other than this bundle.** This check received it a second time,
  directly from the gate owner over Telegram — a second channel, but still a channel the gate owner controls. It is not a
  cross-reader attestation.
- **Up to #33207 the order rests on Bitcoin alone**; #33208–#33377 rely on the gate's own OpenTimestamps calendar receipt time plus
  the chain, same caveat as the `key-rotation-vertice-35709` check.
- **Coverage:** the bundle holds signed records only; it says nothing about actions that never passed through the gate.

Independent of [Vértice Criativo](https://github.com/verticecriativo)'s own code; written from their notes and a bundle they sent,
checked against our own Bitcoin node.
