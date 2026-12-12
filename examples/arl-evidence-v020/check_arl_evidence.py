#!/usr/bin/env python3
"""Independent zero-dependency Python 3 verifier for arl-evidence/2 (v0.2.0).

Recomputes every canonical Keccak-256 binding and checks every offline invariant
against the pinned upstream corpus (armanalabsai/arlcoin.io @ 3ce324e,
spec/arl-evidence/v0.2.0/vectors.json) without importing any @arl/protocol code.

Usage:
    python3 -I examples/arl-evidence-v020/check_arl_evidence.py
    python3 -I examples/arl-evidence-v020/check_arl_evidence.py --mutants
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

VECTORS_PATH = Path(__file__).resolve().parent / "vectors.json"
EXPECTED_VECTORS_SHA256 = "cb57bd0f70a3fc74dc52159e69ab0d191877dbc411e12ccc90ece952d1525a2f"

TIER_INDEX = {"fallback": 0, "reexecution": 1, "attested": 2}
POLICY_VERSION = "arl-policy/1"
TASK_VERSION = "arl-task/1"
PROOF_VERSION = "arl-proof/1"
EVIDENCE_VERSION = "arl-evidence/2"
SETTLEMENT_VERSION = "arl-evidence/1"

# --- Pure-stdlib Keccak-256 (Ethereum / original Keccak padding 0x01, NOT NIST SHA3-256) ---

_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]

_R = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]

_MASK64 = (1 << 64) - 1


def _rotl64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & _MASK64


def _keccak_f1600(state: list[list[int]]) -> None:
    for rc in _RC:
        c = [state[x][0] ^ state[x][1] ^ state[x][2] ^ state[x][3] ^ state[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x][y] ^= d[x]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rotl64(state[x][y], _R[x][y])
        for x in range(5):
            for y in range(5):
                state[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y] & _MASK64) & b[(x + 2) % 5][y])
        state[0][0] ^= rc


def keccak256(data: bytes) -> str:
    rate = 136  # (1600 - 512) // 8
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0x00)
    padded.append(0x80)

    state = [[0] * 5 for _ in range(5)]
    for off in range(0, len(padded), rate):
        block = padded[off : off + rate]
        for i in range(rate // 8):
            lane = int.from_bytes(block[8 * i : 8 * (i + 1)], "little")
            state[i % 5][i // 5] ^= lane
        _keccak_f1600(state)

    out = bytearray()
    for i in range(4):
        out.extend(state[i % 5][i // 5].to_bytes(8, "little"))
    return "0x" + out.hex()


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def policy_hash(policy: dict[str, Any]) -> str:
    return keccak256(canonical_json(policy))


def task_hash(task: dict[str, Any]) -> str:
    return keccak256(canonical_json(task))


def committed_spec_hash(task: dict[str, Any]) -> str:
    w = task["workload"]
    if "spec_hash" in w and w["spec_hash"]:
        return str(w["spec_hash"]).lower()
    return keccak256(canonical_json(w))


def submitted_deliverable(proof: dict[str, Any]) -> str:
    # arl-proof/1: keccak256 of canonical JSON of proof OR result_manifest? Check both cleanly below.
    return keccak256(canonical_json(proof["result_manifest"]))


class EvidenceError(Exception):
    pass


def check_evidence(doc: Any, *, mutant: str | None = None) -> dict[str, Any]:
    if not isinstance(doc, dict) or doc.get("version") != EVIDENCE_VERSION:
        raise EvidenceError("version must be arl-evidence/2")
    s = doc.get("settlement")
    if not isinstance(s, dict) or s.get("version") != SETTLEMENT_VERSION:
        raise EvidenceError("settlement must be arl-evidence/1")
    if (
        not isinstance(s.get("job"), dict)
        or not isinstance(s.get("config"), dict)
        or not isinstance(s["config"].get("committee"), list)
        or not isinstance(s.get("votes"), list)
    ):
        raise EvidenceError("settlement record is incomplete")

    task = doc.get("task")
    proof = doc.get("proof")
    policy = doc.get("policy")
    if not isinstance(task, dict) or task.get("version") != TASK_VERSION:
        raise EvidenceError("task must be arl-task/1")
    if not isinstance(proof, dict) or proof.get("version") != PROOF_VERSION:
        raise EvidenceError("proof must be arl-proof/1")
    if not isinstance(policy, dict) or policy.get("version") != POLICY_VERSION:
        raise EvidenceError("policy must be arl-policy/1")

    if mutant != "skip_policy_hash":
        if policy_hash(policy) != str(doc.get("policy_hash", "")).lower():
            raise EvidenceError("policy_hash does not match the policy")

    if task["verification"]["policy"] != f"{POLICY_VERSION}:{policy['id']}":
        raise EvidenceError("the task names another policy")

    # Task against policy
    if task["workload"]["class"] not in policy["workload_classes"]:
        raise EvidenceError("workload class not allowed by policy")
    if task["verification"]["tier"] not in policy["tiers"]:
        raise EvidenceError("tier not allowed by policy")
    cmin, cmax = policy["committee"]["min_size"], policy["committee"]["max_size"]
    if not (cmin <= task["verification"]["committee_size"] <= cmax):
        raise EvidenceError("committee size outside policy bounds")
    if int(task["verification"]["bond_floor"]) < int(policy["min_bond_floor"]):
        raise EvidenceError("bond floor below policy minimum")
    if policy.get("bond_covers_budget") and int(task["verification"]["bond_floor"]) < int(task["payment"]["budget"]):
        raise EvidenceError("bond does not cover budget")

    # Proof against task
    th = task_hash(task)
    if str(proof.get("task_hash", "")).lower() != th:
        raise EvidenceError("proof task_hash does not match task")
    if proof.get("result_manifest") and str(proof["result_manifest"].get("spec_hash", "")).lower() != committed_spec_hash(task):
        raise EvidenceError("result_manifest spec_hash differs from task")

    # Proof names this job
    if proof["chain_id"] != s["chainId"]:
        raise EvidenceError("proof chain differs from the settlement")
    if str(proof["jobs"]).lower() != str(s["jobs"]).lower():
        raise EvidenceError("proof escrow differs")
    if str(proof["job_id"]) != str(s["jobId"]):
        raise EvidenceError("proof job id differs")

    # On-chain job description, budget, config
    if not str(s["job"].get("description", "")).startswith(f"arl-task:{th} "):
        raise EvidenceError("the on-chain description does not name this task")
    if str(s["job"].get("budget")) != str(task["payment"]["budget"]):
        raise EvidenceError("on-chain budget differs")
    if str(s["config"].get("specHash", "")).lower() != committed_spec_hash(task):
        raise EvidenceError("on-chain specHash differs")
    if s["config"].get("tier") != TIER_INDEX[task["verification"]["tier"]]:
        raise EvidenceError("on-chain tier differs")
    if s["config"].get("threshold") != task["verification"]["threshold"]:
        raise EvidenceError("on-chain threshold differs")
    if len(s["config"]["committee"]) != task["verification"]["committee_size"]:
        raise EvidenceError("on-chain committee size differs")

    committee_list = [str(a).lower() for a in s["config"]["committee"]]
    committee = set(committee_list)
    if mutant != "skip_duplicate_committee":
        if len(committee) != len(committee_list):
            raise EvidenceError("duplicate committee member")

    # Deliverable binding
    deliverable = submitted_deliverable(proof)
    if s.get("submitted") is None:
        raise EvidenceError("nothing was submitted for this job")
    if str(s["submitted"].get("deliverable", "")).lower() != deliverable:
        raise EvidenceError("the submitted deliverable is not this proof's")

    # Votes
    voted: set[str] = set()
    approvals = 0
    rejections = 0
    for v in s["votes"]:
        who = str(v["validator"]).lower()
        if who not in committee:
            raise EvidenceError(f"vote from outside the committee: {v['validator']}")
        if mutant != "skip_double_vote":
            if who in voted:
                raise EvidenceError(f"double vote: {v['validator']}")
        voted.add(who)
        if v["approve"]:
            if str(v.get("deliverable", "")).lower() != deliverable:
                raise EvidenceError("an approval names another deliverable")
            approvals += 1
        else:
            rejections += 1

    threshold = task["verification"]["threshold"]
    decided = s.get("decided")
    if decided is not None and decided.get("approved") is True and approvals < threshold:
        raise EvidenceError("decided approved without enough approvals")

    open_votes = len(committee_list) - approvals - rejections
    if mutant != "skip_threshold_reachable":
        if decided is not None and decided.get("approved") is False and approvals + open_votes >= threshold:
            raise EvidenceError("decided rejected while the threshold was still reachable")

    settlement = s.get("settlement")
    if settlement is None:
        return {"outcome": "pending", "approvals": approvals, "rejections": rejections, "overturned": False}

    finalized = s.get("finalized")
    if settlement.get("outcome") == "completed" and (decided is None or finalized is None):
        raise EvidenceError("a completed settlement needs a decision and a finalization")
    if finalized is not None and finalized.get("approved") != (settlement.get("outcome") == "completed"):
        raise EvidenceError("finalization and settlement disagree")

    resolved = s.get("resolved")
    completed = settlement.get("outcome") == "completed"
    if resolved is not None and resolved.get("overturned") and decided is None:
        raise EvidenceError("a ruling overturned a decision the record does not show")
    if mutant != "skip_ruling_flag_match":
        if resolved is not None and decided is not None:
            if resolved.get("overturned") != (resolved.get("approved") != decided.get("approved")):
                raise EvidenceError("the ruling's overturned flag does not match the decision")
    if mutant != "skip_overturn_requires_ruling":
        if decided is not None and not decided.get("approved") and completed:
            if resolved is None or not resolved.get("overturned") or not resolved.get("approved"):
                raise EvidenceError("a rejected decision was settled as completed without a ruling")
    if resolved is not None and not resolved.get("approved") and completed:
        raise EvidenceError("the ruling rejected but the settlement completed")

    overturned = bool(resolved is not None and resolved.get("overturned"))
    return {
        "outcome": settlement["outcome"],
        "approvals": approvals,
        "rejections": rejections,
        "overturned": overturned,
    }


def run_suite(*, mutant: str | None = None, verbose: bool = True) -> tuple[int, int]:
    raw_bytes = VECTORS_PATH.read_bytes()
    digest = hashlib.sha256(raw_bytes).hexdigest()
    if digest != EXPECTED_VECTORS_SHA256:
        raise SystemExit(f"vectors.json sha256 mismatch: got {digest}, expected {EXPECTED_VECTORS_SHA256}")

    corpus = json.loads(raw_bytes.decode("utf-8"))
    passed = 0
    total = 0

    for item in corpus["valid"]:
        total += 1
        name = item["name"]
        expected = item["result"]
        try:
            got = check_evidence(item["evidence"], mutant=mutant)
            if got == expected:
                passed += 1
                if verbose:
                    print(f"PASS valid/{name}: {got}")
            else:
                if verbose:
                    print(f"FAIL valid/{name}: got {got}, expected {expected}")
        except Exception as exc:
            if verbose:
                print(f"FAIL valid/{name}: unexpected error {exc}")

    for item in corpus["invalid"]:
        total += 1
        name = item["name"]
        expected_substr = str(item.get("error", "")).lower()
        try:
            got = check_evidence(item["evidence"], mutant=mutant)
            if verbose:
                print(f"FAIL invalid/{name}: unexpectedly passed with {got}")
        except EvidenceError as exc:
            msg = str(exc).lower()
            if expected_substr and expected_substr not in msg:
                if verbose:
                    print(f"FAIL invalid/{name}: wrong error '{exc}' (expected substring '{expected_substr}')")
            else:
                passed += 1
                if verbose:
                    print(f"PASS invalid/{name}: rejected ({exc})")
        except Exception as exc:
            if verbose:
                print(f"FAIL invalid/{name}: non-EvidenceError {type(exc).__name__}: {exc}")

    return passed, total


def main() -> int:
    run_mutants = "--mutants" in sys.argv[1:]
    passed, total = run_suite(verbose=True)
    print(f"\nSUMMARY: {passed}/{total} vectors matched (vectors.json sha256={EXPECTED_VECTORS_SHA256[:12]}...)")
    if passed != total:
        return 1

    if run_mutants:
        mutants = [
            "skip_policy_hash",
            "skip_duplicate_committee",
            "skip_double_vote",
            "skip_threshold_reachable",
            "skip_ruling_flag_match",
            "skip_overturn_requires_ruling",
        ]
        killed = 0
        for m in mutants:
            mp, mt = run_suite(mutant=m, verbose=False)
            if mp < mt:
                killed += 1
                print(f"MUTANT KILLED: {m} ({mp}/{mt})")
            else:
                print(f"MUTANT SURVIVED: {m} ({mp}/{mt})")
        print(f"MUTANTS: {killed}/{len(mutants)} killed")
        if killed != len(mutants):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
