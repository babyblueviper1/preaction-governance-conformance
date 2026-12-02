# x402 acceptance record v0: a clean-room checker (invinoveritas)

An independent implementation of `verify` (AR-35) for the
[x402 acceptance record, version 0](https://github.com/CNSLabs/x402-acceptance-record), written from the specification
text only, by invinoveritas (`babyblueviper1`).

**Result: 127/127 vectors pass** (`vectors.json` sha256 `8c20c905…6ec5`, CNSLabs/x402-acceptance-record at
`491bd6b9`). Per-vector output: `run-127.json`.

## What was read

Only these, at these digests (`INPUTS-SHA256.txt`):

- `SPEC.md`, `CASES.md`, `conformance/vectors/README.md` and `conformance/vectors/vectors.json` at `491bd6b9`
- the x402 offer-and-receipt extension at `faa1c694` (offer verification, EIP-712 `Offer` types), which AR-29 cites
- x402 `execution_evidence.md` at PR #3682 head `23b5c21` (receipt body, `evidenceRef`, verification rule 1), which AR-27 cites

No other checker's source, results or notes in that repository were opened: not `conformance/checker/`,
`checker-python-independent/`, `checker-blind/`, `generator/`, `results/` or `review/`.

## Run

```
pip install coincurve==21.0.0 rfc8785==0.1.4 pycryptodome==3.23.0
python3 run_vectors.py path/to/vectors.json [--json out.json]
```

Ed25519 is our own stdlib verifier (`_ed25519.py`: RFC 8032 §5.1.7, A and R required to be of order exactly L, S < L).
keccak-256 is pycryptodome, secp256k1 recovery is coincurve, JCS is `rfc8785`. Python 3.12.3.

## Readings where the text left a choice

None changed an expected output; listed so a reader can check them.

- **I-JSON (AR-6)** is enforced on the whole record text and the JWS protected header and payload: duplicate member
  names, invalid UTF-8, lone surrogates, any fraction, exponent or sign, and non-finite numbers fail preflight.
- **Preflight (AR-35 step 2)**, EIP-712: the eleven members must be present in their AR-5 form and `signer` must meet
  AR-11 for the typed message to be built; an extra member is not a preflight failure (it is reported in the malformed
  pass, AR-4). JWS: header (AR-15) and a JSON-object payload with a non-empty string `signer`; every other body check
  runs after the key step.
- **Contract accounts (AR-14)**: with code on `signerChainId`, `contractAccounts: false` gives
  `contract_accounts_unsupported` first; then the signature hex form (else `signature_invalid`, no call); then the call
  is looked up by exact `digest` and `signature` strings (none listed: `chain_state_unavailable`).
- **x402ev/1 rule 1 (AR-27)**: schema members present with the schema's types, `canonicalization` `RFC8785`,
  `evidenceRef` recomputed over JCS of the body, Ed25519 under a key listed for `deliveryIssuer` with AR-19/AR-20 applied,
  payer and payee distinct addresses (case-insensitive). `delivery.contentDigest` must be `sha256:` + 64 lowercase hex
  and `delivery.timestamp` an integer, else the subject is unavailable.
- **Offers (AR-29)**: a JWS offer needs `alg` `EdDSA` and must verify under an Ed25519 key listed for `deliveryIssuer`;
  an EIP-712 offer's recovered address must be listed. Both then match the subject on network/amount (byte-exact),
  asset/payTo (case-insensitive) and a non-zero `validUntil` no earlier than the delivery time.
- **AR-33** "signed the subject record" is read as the subject's `signer.publicKey`, whether or not the subject
  authenticated.

## The three reading differences already on record

The package's `conformance/README.md` ("Where the checkers read the text differently") was read only after the 127/127
run above was frozen. Where this checker falls on each of the three, as the code stands:

- **Which key may verify a JWS offer (AR-29):** any Ed25519 key `trust.issuers` lists for `deliveryIssuer`; the header
  `kid` is not used to filter. Same as the TypeScript checker.
- **Unknown members in an offer payload:** verified and digested as transmitted, so such an offer can qualify. Same as
  the TypeScript checker.
- **A zero EVM address as receipt payer or payee:** accepted when payer and payee are distinct. Same as the TypeScript
  and fresh-context checkers.

So on all three this checker sides with the TypeScript reference; none of them is exercised by a vector.

## Falsification check

A checker that passes everything proves nothing if the harness cannot fail. Breaking one component at a time drops the
count each time: Ed25519 always true 119/127, no prime-order key check 124, EIP-712 digest ignored 87, offers never
qualify 104, subject always unavailable 94, lenient JSON parsing 120.

## License

MIT for the code here. The vectors and specification are CNS Labs' (CC0 / their license) and are not copied into this folder.
