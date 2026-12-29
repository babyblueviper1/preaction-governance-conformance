# ERC-8183: a later settlement deadline does not apply to a Funded job

`settleBy(jobId)` is the deadline of a **Submitted** job. A Funded job, where nothing was delivered, closes at `expiredAt`.
A reader or evaluator that applies `settleBy` to every job gets the Funded case wrong.

The 60 tests [one directory up](../README.md) and ThoughtProof's
[32 failed-read tests](https://github.com/ThoughtProof/recompute-kit/tree/bf090b038baf2a3657db80bfd576d65385e6c765/evidence/erc8183-ba3ec88/failed-read)
only use Submitted jobs. This patch adds 82.

## A Funded job, `expiredAt` = 100

80 tests: `reject` by the designated evaluator and `claimRefund` by a third party, each second from 98 to 107, each on a fresh job.

| Contract | `settleBy(jobId)` | `reject` succeeds | Refund succeeds |
|---|---|---|---|
| Reference at `ba3ec88` | no getter | 98 to 107 | from 100 |
| Local variant of `ba3ec88`, five seconds later for Submitted jobs | returns 105 | 98 to 107 | from 100 |
| Reference of [ethereum/ERCs#2439](https://github.com/ethereum/ERCs/pull/2439) at `9c6e8dd` | no getter | 98, 99 | from 100 |
| Same local variant of `9c6e8dd` | returns 105 | 98, 99 | from 100 |

At `ba3ec88` the evaluator's rejection and the refund are both open from 100. `9c6e8dd` closes the rejection there; the
two reference contracts differ in that one line. In the fourth row the getter returns 105 while the Funded job is already
closed to its evaluator at 100. The result depends on the job's status as well as on the getter.

## A read that recovers too late

A Submitted job, `settleBy` = 105, an `ALLOW` accepted at 95 that expires at 102, and a `settleBy` read that fails at 100.

| Read recovers at | Next completion attempt | Ending |
|---|---|---|
| 101 | succeeds at 101 | provider paid |
| 103 | refused at 103, `VerdictExpired` | client refunded at 105 |

Getting the deadline back does not renew the permission. In both tests the clock is at the recovery time before the getter answers again.

## Results

- 174 of 174 pass: the 60, the 32 and these 82. With the 8 later tests of the current [`settleby.patch`](../settleby.patch), 182 of 182.
- The 60 and the 32 also pass with every job on the `9c6e8dd` contracts, with the same recorded observations and signed inputs.
- With `ba3ec88`'s rejection rule restored in both `9c6e8dd` contracts, 16 of the 82 fail: every `reject` from 100 to 107 in the last two rows.
  An earlier version of this page said 13. That run gave the local variant one deadline of 105 for both statuses, so its rejections at 105, 106 and 107 still failed as expected. ThoughtProof found the difference.

Local tests on synthetic timestamps. #2439 is an open proposal, and the contracts with a later deadline are test variants, not part of it.

## Run

Extract ThoughtProof's `TP8183-544.zip`, then the `TP8183-REV-02-ba3ec88.zip` inside it. With the Forge 1.7.1 and solc 0.8.28
binaries its `ENV.txt` names, in a copy of `TP8183-REV-02-ba3ec88/TP8183-REV-02`:

    patch -p1 < settleby.patch
    patch -p1 < failed-read.patch
    patch -p1 < funded-boundary.patch
    forge test --offline --use /absolute/path/to/solc

To run the 60 and the 32 on `9c6e8dd`, change `bool head;` to `bool head=true;` in `test/Composition.t.sol`.
