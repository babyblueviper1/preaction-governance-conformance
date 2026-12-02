# A separate review service as the ERC-8183 evaluator (Base Sepolia, 2026-12-02)

Two real jobs on the unmodified ERC-8183 reference contract already used as a test case on the ERC-8505 thread
(`0x0Bea95653d2145b326c5B835F9bF3E5cCB705aD1`, Base Sepolia, paid in its open-mint example token T8183). The evaluator is
an account that acts only on a signed verdict from invinoveritas `/review`; the verdict's `decision_ref` is the 32-byte
`reason` the evaluator passes to `complete` or `reject`.

| job | deliverable | verdict | on chain |
|---|---|---|---|
| 3 | meets the criteria (names the vector file's sha256, the right root, all proofs verify) | approve 0.99 | `JobCompleted` + `PaymentReleased` to the provider |
| 4 | the same report with a wrong root | reject 0.99 | `JobRejected` + `Refunded` to the client |

The acceptance criteria were fixed in the job's `description` at `createJob`, before delivery: the ERC-8466 test vectors'
sha256, their Merkle root, and that every leaf proof verifies. The deliverable on chain is the sha256 of the delivered
bytes (`run.json` carries the bytes).

## Check it without us

```
python3 check.py            # a public Base Sepolia RPC; standard library + bip340.py
```

For each job it checks that the evaluator's log carries `reason == decision_ref`, that the money moved the way the verdict
said in the same transaction, that the provider's `JobSubmitted` deliverable equals the sha256 of the delivered bytes and
the hash the verdict signed (`artifact_hash`), and that the verdict event's id and BIP-340 signature verify under our
published verdict key. Changing one character of a deliverable fails two checks.

## What it does not show

- **Independence.** Client, provider and evaluator are three different accounts, and all three are ours. That is
  cryptographic separation, not independence (ERC-8299 Security Considerations; draft-pinto-cbap-1 section 9.10). The
  point of the demo is the shape: an evaluator whose decision is a signed, separately checkable verdict.
- **That the verdict was right.** The verdict checks the deliverable against the stated criteria; the checker shows it was
  given and followed, not that it is correct.
- **ERC-8505 entries.** No `giveFeedback` record was posted: the provider is not an ERC-8004 agent. The logs here are the
  source a writer would rebuild a record from.
- Test network and test token; no real money moved.

Runner: `scripts/erc8183_evaluator_demo.py` (invinoveritas repo). Job 3 was resumed after its `submit` (the first run
stopped at the review call); its earlier transactions are listed in `run.json`.
