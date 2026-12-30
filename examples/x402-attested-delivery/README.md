# When does a delivery attestation count? (x402 agent-trust, draft v0.6)

[x402 pull request #4868](https://github.com/x402-foundation/x402/pull/4868) lets a server show that somebody else checked
the delivery. A client then has to decide two things: can I use this attestation, and does it count as independent?

`cases.json` has 14 signed cases for that decision, written against
[draft v0.6 at `9987e6a`](https://github.com/otion3c-debug/x402/blob/9987e6af7a09e6944a5526029344b2546df24fb9/specs/extensions/extension-agent-trust.md).

```
pip install cryptography
python3 check.py
```

| Case | Usable | Counts as independent | `criteria` |
|---|---|---|---|
| `met`, also with the members in another order | yes | yes | `verified` |
| result changed after signing; signed by another key | no | no | `unverified` |
| no `criteriaHash` before payment | no | no | `verifier_absent` |
| other criteria, interaction, settle transaction, nonce or bytes | no | no | `unverified` |
| the attester is the server, or the `payTo` party | yes | no | open |
| the attester signed `not-met` | yes | yes | open |
| the attester signed `not-evaluated` | yes | yes | open |

**Open** means the draft doesn't say which state applies. Those four cases carry the question instead of an answer, and get an
expected state once the text has one.

**Our reading, not the draft's words:** the draft calls a wrong binding "unusable" and separately says that an attestation
that did not verify is `unverified`. We read the first as an instance of the second.

**Not covered:** `serverSignature`, reading the chain to confirm `settleTx` and the nonce, and attesters named by an address
(the draft doesn't say how those sign). Attesters here are Ed25519 `did:key` identifiers, and so is `payTo` in the one case
that compares the two. All values are made up.

We proposed the attester rule and the criteria hash in that draft's section 3.3, so this is a check by a contributor.
