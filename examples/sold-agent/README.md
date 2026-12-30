# An agent is sold: what can a checker still see?

An agent changes owner. Someone who checked it last month comes back. Two drafts describe parts of what they see:
[HCS-14](https://github.com/hiero-ledger/hiero-consensus-specifications/blob/ae4af42191705696095c41b02ab3f2d66fa0dc5c/docs/standards/hcs-14/index.md)
(the identifier) and [ERC-8373](https://eips.ethereum.org/EIPS/eip-8373) (the key record). This is one sale, run through both.

## The identifier (HCS-14)

An AID is a hash of six fields: registry, name, version, protocol, nativeId, skills.

| The agent is identified by | After the sale | What a returning checker sees |
|---|---|---|
| its web domain, sold with it | same AID | nothing changed |
| its owner's account, and the buyer uses another account | new AID | a different agent, unless old and new are linked |

For the second row HCS-14 says implementations "should maintain linkage between prior and new identifiers" and "may record
state transitions" in HCS-11 profiles or HCS-19 audit topics. We found no field or message for a change of owner in HCS-14,
its ANS profile or HCS-27. HCS-27 leaves per-agent lifecycle indexing to HCS-28, which is not in that repository at the
commit above.

## The key record (ERC-8373)

The agent's ID is a token in an on-chain registry, so the registry's own transfer log shows the sale.

| # | What happens | Result |
|---|---|---|
| 1 | The buyer links to the seller's key record and names the sale; new work is signed with the buyer's key | admitted, valid |
| 2 | Same, but new work is signed with the seller's old key | that signature is refused |
| 3 | The buyer starts a fresh key record with no link | refused |
| 4 | An incident was recorded before the sale and never cleared; the buyer only links | refused until a recovery lifts it |
| 5 | The seller replaces the key after the sale | refused |
| 6 | The list of ownership changes cannot be read in full | refused, reported as "cannot be verified" |

## What a checker needs to be able to read

1. Every key record for the ID, each linked to the one before, with a time its author could not backdate.
2. The sale itself, from the registry's own log, placed between the seller's last key record and the buyer's first.
3. Proof that the list of ownership changes is complete. If it is not, the answer is "cannot be verified", never "no other sale".
4. Earlier revocations and incidents, still attached after the sale.

## What this does not settle

- Between the sale and the buyer's first key record, ERC-8373 does not say whether the seller's key still speaks for the
  agent. It leaves that to the standard that defines the identity.
- An agent whose ID is in no on-chain registry has no transfer log, so none of the sale checks apply to it.
- A verified sale is not evidence that the seller's key was never compromised.

## Run it

```
curl -sO https://raw.githubusercontent.com/ethereum/ERCs/ceb9c40e2f788b61ae8e4bf2f508f4d7d5844fff/assets/erc-8373/successor_paths_check.py
python3 check_sold_agent.py successor_paths_check.py
```

The identifiers are computed here from HCS-14's stated steps. The key-record results are decided by the checker published
with ERC-8373, unmodified and pinned by hash. Keys, addresses and block positions are illustrative. We co-author ERC-8373;
both specifications are drafts. Corrections are welcome as an issue.
