# x402-evidence-join/v1 run: the checks our deployed verifier applies

Run of `agent-evidence-vectors` **0.38.0** `corpora/vectors-x402-evidence-join` (17 cases keyed to the Evidence Chain RFP, sections 4.4.1-4.4.3), for x402-foundation/tsc#21.

Release pinned by distribution digest:
- `agent_evidence_vectors-0.38.0.tar.gz` sha256 `ce32f15b3798fd8fbdb6f18e7054fa3fc905c9f3983692f59ba11e9ea2db3948` (the run used this sdist)
- `agent_evidence_vectors-0.38.0-py3-none-any.whl` sha256 `248628defbad6220a3af34b9be2dc223787fa658adc9c4b390f7e3d323edc8da`

## What was run

Our deployed verifier (`POST /payment-receipt`, `POST /verify-execution` at api.babyblueviper.com) reads the Base transaction itself and never takes a record's ledger field as proof, so the synthetic cases cannot be sent to it as they are. `deployed_checks.py` applies the checks those endpoints apply, in the suite's rule order, with the record's modelled ledger read standing in for our chain read. A rule the deployed verifier does not apply never fires.

```
PYTHONPATH=packaging python3 corpora/vectors-x402-evidence-join/check_vectors.py --verifier ./verifier_ours.sh    # our terms_hash recipe
PYTHONPATH=packaging python3 corpora/vectors-x402-evidence-join/check_vectors.py --verifier ./verifier_suite.sh   # the suite's offer digest
```

Output: `run_ours.txt`, `run_suite.txt`.

## Rerun 2026-12-01 against the deployed endpoint

`POST /payment-receipt` now also takes the `accepted` requirement and `resource` object and returns `offer_digest` (the suite's `{accepted, resource}` recipe) next to `accepted_terms_hash` (ours), deployed at invinoveritas f827c149. `verifier_deployed.sh` asks the live endpoint for the offer digest of each case (Exhibit 3's signed verdict is only the carrier the endpoint requires) and applies the other checks as before.

**Deployed: 12 of 17 match** (`run_deployed.txt`). The 5 that do not are the same five requirements the verifier does not evaluate (table below), answered `accepted` by the three-output contract, so they read as not evaluated.

## First run (before the endpoint change)

**With our deployed recipe: 0 of 17 match.** Every case stops at `offer_digest_mismatch`. Our `terms_hash` is sha256 over the canonical accepted requirement alone; the suite's offer digest covers `{accepted, resource}`. We bind the resource URL separately (in the verdict's bound args and in `request_hash`), so the binding exists, but the digest does not interoperate with this suite as deployed.

**With the suite's offer digest: 12 of 17 match.** The 5 that do not are exactly the requirements the deployed verifier does not evaluate:

| requirement (suite rule) | deployed verifier | case | ours |
| --- | --- | --- | --- |
| offer digest recomputes | evaluated (recipe differs, above) | offer-terms-edited | match |
| payment names the offer | evaluated | payment-for-other-offer | match |
| payee = offer payTo | evaluated | payee-swapped | match |
| amount = offer amount | evaluated | amount-short | match |
| settlement reference present | evaluated | no-transaction-reference | match |
| facilitator vs ledger conflict | evaluated | facilitator-success-ledger-reverted | match |
| ledger transfer = offer terms | evaluated | ledger-pays-other-address | match |
| facilitator assertion alone is not proof (4.4.2) | evaluated | facilitator-only-settlement | match |
| delivered body = bound digest | evaluated | delivered-body-differs | match |
| accepted joins | evaluated | evm-exact-join, solana-exact-join, evm-exact-join-fulfilment-met | match |
| seller key bound to the seller domain | **not evaluated** | seller-key-outside-domain | answered accepted |
| payer = authorization signer (record field) | **not evaluated** (EIP-3009 enforces signer = from on chain; the record's `payment.signature.signer` is not read) | payer-not-signer | answered accepted |
| seller receipt names this offer | **not evaluated** (our receipts are buyer-side) | receipt-names-other-offer | answered accepted |
| seller receipt carries an offer digest | **not evaluated** | receipt-omits-offer-digest | answered accepted |
| fulfilment against declared criteria | **not evaluated** | fulfilment-not-met | answered accepted |

The verifier contract has three outputs, so a requirement we do not evaluate comes back as `accepted`. In those 5 cases that is a false accept, not a pass: read our deployed verifier as **not evaluated** on those five requirements.
