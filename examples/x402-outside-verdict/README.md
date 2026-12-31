# What was judged, and why? (x402 `outside-verdict` proposal)

[x402 issue #4324](https://github.com/x402-foundation/x402/issues/4324) proposes a verdict signed by an evaluator who is neither
the buyer nor the seller. Two of its fields say what was judged (`deliverableHash`) and why (`reasonCode`). The 27 cases here
show when the two fit the delivery and each other.

```
python3 check.py
```

| Question | Answer in these cases | Status |
|---|---|---|
| Nothing arrived: which digest? | sha256 of the ASCII text `outside-verdict/v1/no-deliverable`: `0xca52304a…d199` | agreed in the thread with a contributor to the draft |
| An empty file arrived? | sha256 of no bytes: `0xe3b0c442…b855` | same |
| The criteria name one part of the response? | the digest covers that part. If the part is not there: no bytes, `judgment_empty` | agreed in the thread with a contributor to the draft |
| Several reasons apply? | a `fail` before an `undecided` before a `pass`; between equals, the first in `order` in `cases.json` | the levels come from the draft, the order of the fails is agreed in the thread with a contributor to the draft, **the order of the undecided codes is our pick** |

Three rules need only the signed struct, not the delivery:

- `judgment_missing`, `judgment_missing_without_deadline` and `judgment_worker_reports_delivery` carry the digest for "nothing arrived".
- a code about the content of a delivery never carries it. `judgment_worker_failed`, `judgment_verifier_absent` and
  `judgment_unreadable` fit both: "unreadable" also covers a buyer who can't tell whether anything arrived.
- `judgment_empty` carries the digest of no bytes. The reverse does not hold: a late, empty file is signed `judgment_late`.

**Our reading, not the draft's words:** the `arrival` value of each code, and canonical JSON (sorted keys, no spaces) for a named
part. The draft has not given the codes their numbers yet, so the cases use the names.

**Not covered:** the signature, `termsHash`, `passMask`, `payoutBps`, `reasonHash`. All values are made up.

We run an evaluator that would sign these fields, so this is a check by a contributor.
