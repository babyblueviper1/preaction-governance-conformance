# x402-payment-binding/v1: an independent two-verdict verifier

`verify.py` judges an x402 evidence record against [`x402-payment-binding/v1`](https://github.com/probityai/agent-evidence-vectors/tree/f56db3de7388444ba6177e340861fe5f902ae7c3/corpora/vectors-x402-payment-binding) and returns two verdicts, each in the Evidence Chain RFP's four states:

- **authorization:** does the record identify one EIP-3009 authorization by its full scope (network, asset contract, payer, nonce)?
- **settlement:** does the chain read identify the Transfer log that settled that authorization?

It was written from the suite's README and `profile.json`, not from its reference reader, so agreement between them is a second-implementation result. It needs only the Python standard library, runs offline, and judges the `chain_read` the record carries. It makes no RPC calls of its own.

## Result

Corpus `agent-evidence-vectors` v0.39.0 at `f56db3de`, corpus digest `787d9eda…8de8`: **21 of 21 cases match the expected verdicts**, scored by the suite's own `check_vectors.py`. The suite's checker exits 0 for this verifier and exits 1 for a negative-control verifier that answers `verified` on everything.

```bash
pip install agent-evidence-vectors==0.39.0
git clone https://github.com/probityai/agent-evidence-vectors && cd agent-evidence-vectors && git checkout f56db3de
python corpora/vectors-x402-payment-binding/check_vectors.py --verifier "python3 /path/to/verify.py"
```

Per-case verdicts: [`results.md`](results.md). Cases A and C (x402-foundation/tsc#21):

| case | authorization | settlement |
| --- | --- | --- |
| A: `a-option-only-two-payments-fit` | indeterminate `option_fits_more_than_one_payment` | indeterminate `authorization_not_identified` |
| C: `c-authorization-not-yet-used` | verified `authorization_identified` | indeterminate `authorization_not_yet_used` |

## What it does not do

- It does not read a chain. A live run needs an RPC read that fills `chain_read` (logs for the transaction, `authorizationState(payer, nonce)`, and the head with its finality) before judging.
- It does not check signatures on the EIP-3009 authorization. Suite v1 does not ask for that.
- Pairing a Transfer with its authorization uses the record's log index, or the only asset Transfer in the transaction. It never uses log position, because EIP-3009 fixes no order.
