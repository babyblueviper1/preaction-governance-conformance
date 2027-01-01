# When does a delivery attestation count? (x402 agent-trust, draft v0.8)

[x402 pull request #4868](https://github.com/x402-foundation/x402/pull/4868) lets a server show that somebody else checked
the delivery. A client then has to decide two things: can I use this attestation, and does it count as independent?

`cases.json` has 17 signed cases for that decision, written against
draft v0.7 and checked again against
[draft v0.8 at `c8ec74b`](https://github.com/otion3c-debug/x402/blob/c8ec74b12e63e9c9eddab83499d41cb784619643/specs/extensions/extension-agent-trust.md).
The cases did not change between the two.

```
pip install cryptography eth-account
python3 check.py
```

| Case | Usable | Counts as independent | `criteria` |
|---|---|---|---|
| `met`: by a `did:key`, also with the members in another order; by an address with EIP-191 | yes | yes | `verified` |
| result changed after signing; signed by another key; an address that signed without the EIP-191 prefix | no | no | `unverified` |
| no `criteriaHash` before payment | no | no | `verifier_absent` |
| other criteria, interaction, settle transaction, nonce or bytes | no | no | `unverified` |
| the attester is the server, or the `payTo` party, also when the address is written in another case | yes | no | `verifier_absent` |
| the attester signed `not-met` | yes | yes | `not_met` |
| the attester signed `not-evaluated` | yes | yes | `verifier_absent` |

Four cases had no expected `criteria` state against v0.6, because the draft didn't say. v0.7 answers all four.

Two cases were our reading of v0.7 and are in the text since v0.8: `other_bytes` (a `contentHash` mismatch makes the attestation
unusable) and `address_is_pay_to_in_lower_case` (addresses are compared as 20 bytes).

**Still our reading in v0.8:** `no_criteria_before_payment`. 3.3 calls that attestation unusable and gives an unusable one `unverified`;
the table of states in 3.4 gives `verifier_absent` when no `criteriaHash` was published. We follow 3.4.

**Not covered:** `serverSignature`, reading the chain to confirm `settleTx` and the nonce, contract accounts as attesters
(ERC-1271), and one party holding both a DID and an address. All values and keys are made up.

We proposed the attester rule, the criteria hash and the `not_met` state in that draft, so this is a check by a contributor.
