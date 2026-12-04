# ERC-8466 (Agent Credit History): clean-room rebuild of the live reference deployment

An independent reader for [ERC-8466](https://github.com/ethereum/ERCs/blob/master/ERCS/erc-8466.md), written by
invinoveritas (`babyblueviper1`) from the merged specification text only. No Priors code was read.

## Results

**Vectors.** `check_vectors.py` checks Priors' `docs/erc-8004-credit/vectors.json` (priors-agents/priors `c6096d27`,
sha256 in `vectors-run.txt`): 37 of 37. That covers every leaf hash, the root, all five proofs (each with a forged leaf
failing), both canonical files, their `feedbackHash` and `feedbackURI`, and the `giveFeedback` calldata.

**Live full rebuild** (`rebuild.py`, Robinhood Chain 4663, read at block 128,525,427 on 2 Dec 2026): 67 of 67
(writer, agent) chains rebuilt clean. That is 222 statements and 3,725 closed loans, from both writers on chain
(`0x03af…7ac7`: 44 chains, 198 statements, 3,447 leaves; `0x747a…512c`: 23 chains, 24 statements, 278 leaves). Per
chain: the bytes checks of Entries and Encoding; seq, `prev` and back-to-back windows; `toTime` equal to the block's
timestamp; every source scanned from block 0, never from the writer's `blocks`; leaves, leaf hashes, `root`, `leaves`,
the four `closed` totals, `opened`, `outstanding` and the anchors rebuilt from the sources' logs; and the logs after
each chain's last window. `report-67.json` lists every chain.

**Sample.** In `sample.json`, chosen by rule: every agent with a `credit.defaulted` entry (24), every agent of the second
writer (23), and every 21st agent of the main writer (20).

**Where the chains end** (the reader MUST report it). The main writer's chains end between 11 Oct and 2 Dec. The second
writer's chains end between 7 and 12 Nov, and 274 of its loans have closed since, in no statement yet; that is within the
30-day SHOULD. After the last windows there are 329 closed loans in total and no unreported default.

**Falsification.** Hashing each leaf once instead of twice, or pairing nodes unsorted, fails every root that has a leaf.

## Not checked

- **Manifest.** There is no manifest, so per Readers: "the statements match the logs of the sources the writer
  declares", not that those are the lender's contracts.
- **Money.** The SHOULD funds check (principal out on open, in on repay) was not run.
- **Agents.** 67 of 482 agents.

## Run

```
pip install requests rfc8785 eth-hash[pycryptodome]
python3 check_vectors.py path/to/vectors.json
python3 rebuild.py --rpc https://rpc.mainnet.chain.robinhood.com --registry 0x8004BAa17C55a88189AE136b182e5fdA19dE9b63 \
  --agents $(python3 -c "import json;d=json.load(open('sample.json'));print(','.join(map(str,sorted(set(d['defaults']+d['writer2']+d['main_every_nth'])))))") \
  --from-block 71702460 --out report.json
```

The public RPC keeps no historical state, so the reader scans each source from block 0 rather than from a deployment block
it cannot read; a contract's logs cannot predate it. `--from-block` bounds only the registry scan for entries (ERC-8004's
Reputation Registry on this chain has no credit entry before it).

## Rerun 2026-12-04 (ethereum/ERCs#2294, Readers sentence)

Same sample, same command, read at block 129,414,719: 67 of 67 chains rebuild clean, 228 statements, 3,735 leaves, no failures, no unreported default after the last windows (`report-67-20261204.json`). Each source is scanned from block 0, which is what #2294's Readers sentence now says a full rebuild without a manifest does. Writer 0x03af…7ac7 (Priors) added 6 statements since 2026-12-02, latest window ending 2026-12-03, with 14 loans closed after it. Writer 0x747a…512c's chains still end 7–12 Nov, with the same 274 loans closed since in no statement yet: about 22 days, inside the 30-day SHOULD. `rebuild.py` now retries a JSON-RPC batch the node answers with a single error object (rate limiting) instead of crashing.
