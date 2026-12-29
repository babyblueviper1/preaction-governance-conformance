# ERC-8183: an evaluator that stops at `settleBy`

ThoughtProof measured what happens when a job contract lets a Submitted job settle after `expiredAt` but the evaluator
contract stops at `expiredAt`: from 100 to 104 neither settlement nor refund works
([package](https://github.com/ThoughtProof/recompute-kit/tree/6a0bb6de8f3f05b8f9fb2820bcc08c8645afefc8/evidence/erc8183-ba3ec88)).

This patch to that package adds the third case: an evaluator that reads `settleBy(jobId)` from the job contract and stops
there. Where the call gives no value, or a time before `expiredAt`, it stops at `expiredAt`.

| Submitted job, verdict accepted at 95 | Settlement | Refund |
|---|---|---|
| Reference of [ethereum/ERCs#2439](https://github.com/ethereum/ERCs/pull/2439) at `ba3ec88`, no `settleBy()` getter | reject from 98, complete at 98 and 99 waits for the challenge window; both blocked from 100 | from 100 |
| ThoughtProof's local variant, `settleBy` = 105 | reject 98 to 104, complete 100 to 104; both blocked from 105 | from 105 |

68 tests. 60 of them: `complete`, `reject` and `refund` at each second from 98 to 107, on both contracts, each on a fresh job. From 100
on, exactly one of settlement and refund is open at every second tested. A verdict's own expiry still applies.

The other 8: the getter answers 0, or a time before `expiredAt`. `settleBy` is never earlier than `expiredAt`, so that counts
as no answer: the job settles at 99, is closed to the evaluator at 100 and can be refunded from 100. achemperety
[pointed this out](https://github.com/ethereum/ERCs/pull/2439#issuecomment-8191974933); the version at `584aec3` could never settle a job
whose getter answers 0.

The fallback is a choice for the evaluator, which must not act late. It is not evidence for a reader: a failed
`settleBy` read does not show that the contract has no later deadline.

## Run

With the package's ZIP extracted, and the Forge 1.7.1 and solc 0.8.28 binaries its `ENV.txt` names:

    cd TP8183-REV-02-ba3ec88/TP8183-REV-02
    patch -p1 < settleby.patch
    forge test --offline --use /absolute/path/to/solc

The patch replaces the package's 115 tests with these 68, so apply it to a copy.
