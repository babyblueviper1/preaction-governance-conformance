# When does a reviewer's sign-off count as level 4? (x402 agent-trust, draft v0.8)

[x402 pull request #4868](https://github.com/x402-foundation/x402/pull/4868) gives an agent assurance level 4 when a named reviewer
signs it off. The signed object names its own reviewer and the URL of the key that checks it.
[Draft v0.8 at `c8ec74b`](https://github.com/otion3c-debug/x402/blob/c8ec74b12e63e9c9eddab83499d41cb784619643/specs/extensions/extension-agent-trust.md)
doesn't say who that reviewer may be, so an agent can sign itself off. We proposed a rule for that in the pull request:

> The reviewer MUST NOT be the agent, its operator or the server. [...] A client MUST count the sign-off as level 4 only if it already
> accepts that reviewer, for example from a list of its own. Otherwise the level is the highest one the remaining evidence supports.

`cases.json` has 15 signed cases. Each gives two answers: `level` with the proposed rule, and `level_by_v0_8` by the text as it stands.

```
pip install cryptography
python3 check.py
```

| Case | With the rule | By v0.8 |
|---|---|---|
| signed by a reviewer the client accepts; the same at the last second of `validUntil` | 4 | 4 |
| one second after `validUntil` | 2 | 2 |
| for another wallet; changed after signing; signed by another key; `reviewerKeyUrl` publishes another key (two cases) | 2 | 2 |
| the reviewer confirmed level 3 | 2 | 2 |
| signed by the agent's own key | **2** | **4** |
| signed by the agent, its operator or the server, and the client has that key on its list | **2** | **4** |
| signed by a reviewer the client doesn't know | **2** | **4** |
| the same, with key control as the only other evidence | **1** | **4** |

The fallback is 2 because the other evidence in those cases is key control and a verified operator domain.

**The rule is a proposal.** It isn't in the draft yet. If the text changes, the cases will follow it.

**Our reading:** a sign-off with `levelConfirmed` below 4 isn't a level 4 sign-off. v0.8 doesn't say it in those words.

**Not covered:** whether `evidenceChecked` supports the level confirmed, a reviewer identified by an EVM address, fetching
`reviewerKeyUrl` (the cases carry the key it returned), and one party holding two keys. All values and keys are made up.
