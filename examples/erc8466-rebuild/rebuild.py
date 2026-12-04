"""Clean-room FULL rebuild of ERC-8466 (Agent Credit History) statements from chain logs.

Written by invinoveritas (babyblueviper1) from ERCS/erc-8466.md on ethereum/ERCs master only (Readers, Leaves, Encoding,
Statement file). No Priors code was read. Needs: requests, rfc8785, eth_hash (keccak).

usage: python3 rebuild.py --rpc <url> --registry <reputation registry> --agents <id,id,...> [--writer 0x..] [--out report.json]
For each (writer, agent) chain of credit.statement / credit.defaulted entries it checks:
  bytes    URI prefix + canonical base64, feedbackHash == keccak256(bytes), UTF-8, canonical JCS (no duplicate keys),
           size, entry fields == file fields, value == closed.onTime.amount, valueDecimals == decimals
  chain    seq 1.., prev == previous feedbackHash, windows back to back, seq 1 starts at or before each source's first
           block, window ends before the posting block, toTime == timestamp(toBlock), asset/decimals/sources unchanged
  rebuild  every source scanned from block 0 (never the writer's `blocks`) to the head:
           leaves, leaf hashes, Merkle root, `leaves`, the four closed totals, opened, outstanding, anchors == latest leaves
  tail     defaults after the last window: reported by a credit.defaulted entry, or awaiting one (< 24 h), or a failure
It does not check that the asset moved (SHOULD), and without a manifest it shows only that the statements match the
logs of the sources the writer declares, which is exactly what the ERC says such a rebuild shows.
"""
import argparse, base64, json, re, sys, time
import requests, rfc8785
from eth_hash.auto import keccak

NF = "0x" + keccak(b"NewFeedback(uint256,address,uint64,int128,uint8,string,string,string,string,string,bytes32)").hex()
TAGS = {t: "0x" + keccak(t.encode()).hex() for t in ("credit.statement", "credit.defaulted")}
PREFIX = "data:application/json;base64,"
STMT_KEYS = {"agentRegistry", "agentId", "clientAddress", "createdAt", "value", "valueDecimals", "tag1", "tag2", "credit"}
CREDIT_KEYS = {"v", "lender", "asset", "decimals", "sources", "seq", "prev", "window", "opened", "closed", "classes",
               "outstanding", "leaves", "root", "anchors"}
DEFAULT_CREDIT_KEYS = {"v", "lender", "asset", "decimals", "sources", "leaf"}
OUTCOMES = ("onTime", "late", "defaulted", "recovered")


class RPC:
    def __init__(self, url): self.url, self.n = url, 0
    def call(self, m, p):
        for a in range(5):
            try:
                self.n += 1
                r = requests.post(self.url, json={"jsonrpc": "2.0", "id": 1, "method": m, "params": p}, timeout=90).json()
                if "error" in r: raise RuntimeError(r["error"])
                return r["result"]
            except Exception:
                if a == 4: raise
                time.sleep(1 + a)
    def batch(self, reqs):
        out = []
        for i in range(0, len(reqs), 50):
            body = [{"jsonrpc": "2.0", "id": j, "method": m, "params": p} for j, (m, p) in enumerate(reqs[i:i + 50])]
            for a in range(5):
                try:
                    self.n += 1
                    r = requests.post(self.url, json=body, timeout=120).json()
                    # 12-04: a rate-limited node answers a batch with ONE error object (a dict), not a list;
                    # treat that, or any per-item error, as a failed attempt and retry with backoff
                    if not isinstance(r, list) or any("error" in x or "result" not in x for x in r):
                        raise RuntimeError(f"batch error: {str(r)[:200]}")
                    out += [x["result"] for x in sorted(r, key=lambda x: x["id"])]; break
                except Exception:
                    if a == 4: raise
                    time.sleep(2 * (a + 1) ** 2)
        return out
    def logs(self, flt, frm, to, step=9_999_999):
        out, b = [], frm
        while b <= to:
            e = min(b + step, to); out += self.call("eth_getLogs", [dict(flt, fromBlock=hex(b), toBlock=hex(e))]); b = e + 1
        return out


def word(d, i): return d[32 * i:32 * i + 32]
def u(b): return int.from_bytes(b, "big")


def decode_feedback(log):
    d = bytes.fromhex(log["data"][2:])
    def s(i):
        off = u(word(d, i)); n = u(d[off:off + 32]); return d[off + 32:off + 32 + n].decode()
    return {"agentId": u(bytes.fromhex(log["topics"][1][2:])), "writer": "0x" + log["topics"][2][-40:],
            "feedbackIndex": u(word(d, 0)), "value": int.from_bytes(word(d, 1), "big", signed=True), "valueDecimals": u(word(d, 2)),
            "tag1": s(3), "tag2": s(4), "endpoint": s(5), "feedbackURI": s(6), "feedbackHash": "0x" + word(d, 7).hex(),
            "block": int(log["blockNumber"], 16), "tx": log["transactionHash"]}


def checksum(addr):
    a = addr.lower()[2:]; h = keccak(a.encode()).hex()
    return "0x" + "".join(c.upper() if c.isalpha() and int(h[i], 16) >= 8 else c for i, c in enumerate(a))


def strict_json(b):
    def pairs(p):
        ks = [k for k, _ in p]
        if len(ks) != len(set(ks)): raise ValueError("duplicate key")
        return dict(p)
    return json.loads(b.decode("utf-8"), object_pairs_hook=pairs)


def check_bytes(e, fails):
    """Entries: URI, hash, encoding, fields. Returns the parsed file or None."""
    uri = e["feedbackURI"]
    if not uri.startswith(PREFIX): fails.append("uri prefix"); return None
    b64 = uri[len(PREFIX):]
    try:
        raw = base64.b64decode(b64, validate=True)
    except Exception: fails.append("base64"); return None
    if base64.b64encode(raw).decode() != b64: fails.append("base64 not canonical"); return None
    if "0x" + keccak(raw).hex() != e["feedbackHash"]: fails.append("feedbackHash != keccak256(bytes)"); return None
    try:
        f = strict_json(raw)
    except Exception as x: fails.append(f"json: {x}"); return None
    if rfc8785.dumps(f) != raw: fails.append("bytes are not canonical JCS")
    if len(raw) > 8192: fails.append("file over 8192 bytes")
    if str(f.get("agentId")) != str(e["agentId"]) or f.get("tag1") != e["tag1"] or f.get("tag2") != e["tag2"]:
        fails.append("file fields != entry fields")
    if f.get("value") != str(e["value"]) or f.get("valueDecimals") != e["valueDecimals"]:
        fails.append("file value/valueDecimals != entry")
    ca = f.get("clientAddress", "")
    if not ca.lower().endswith(e["writer"].lower()) or ca.split(":")[-1] != checksum(e["writer"]):
        fails.append("clientAddress != writer (or not ERC-55)")
    return f


def sig_params(sig):
    m = re.fullmatch(r"(\w+)\((.*)\)", sig.strip())
    name, body = m.group(1), m.group(2)
    params = []
    for p in [x.strip() for x in body.split(",") if x.strip()]:
        parts = p.split()
        params.append({"type": parts[0], "indexed": "indexed" in parts[1:-1], "name": parts[-1]})
    canon = f"{name}({','.join(x['type'] for x in params)})"
    return "0x" + keccak(canon.encode()).hex(), params


def decode_event(log, params):
    out, ti, di = {}, 1, 0
    d = bytes.fromhex(log["data"][2:])
    for p in params:
        raw = bytes.fromhex(log["topics"][ti][2:]) if p["indexed"] else word(d, di)
        if p["indexed"]: ti += 1
        else: di += 1
        out[p["name"]] = ("0x" + raw[-20:].hex()) if p["type"] == "address" else u(raw)
    return out


def leaf_hash(chain_id, contract, agent, loan, amount, due, closed, outcome, tx, logi):
    enc = (chain_id.to_bytes(32, "big") + bytes(12) + bytes.fromhex(contract[2:]) + agent.to_bytes(32, "big")
           + loan.to_bytes(32, "big") + amount.to_bytes(32, "big") + due.to_bytes(32, "big") + closed.to_bytes(32, "big")
           + outcome.to_bytes(32, "big") + bytes.fromhex(tx[2:]) + logi.to_bytes(32, "big"))
    return keccak(keccak(enc))


def merkle_root(hs):
    if not hs: return bytes(32)
    lvl = list(hs)
    while len(lvl) > 1:
        nxt = [keccak(min(lvl[i], lvl[i + 1]) + max(lvl[i], lvl[i + 1])) for i in range(0, len(lvl) - 1, 2)]
        if len(lvl) % 2: nxt.append(lvl[-1])
        lvl = nxt
    return lvl[0]


def deploy_block(rpc, addr, head):
    lo, hi = 0, head
    while lo < hi:
        mid = (lo + hi) // 2
        if len(rpc.call("eth_getCode", [addr, hex(mid)])) > 2: hi = mid
        else: lo = mid + 1
    return lo


def rebuild_agent(rpc, chain_id, agent, stmts, defaults, head, deploy_cache, ts_cache):
    rep = {"agent": agent, "statements": len(stmts), "failures": [], "notes": []}
    F = rep["failures"]
    files = []
    for e in stmts:
        fl = []; f = check_bytes(e, fl)
        F += [f"seq? feedbackIndex {e['feedbackIndex']}: {x}" for x in fl]
        if f: files.append((e, f))
    if not files: F.append("no readable statement"); return rep
    files.sort(key=lambda x: x[1]["credit"]["seq"])
    base = files[0][1]["credit"]
    srcs = {}
    for i, (e, f) in enumerate(files):
        c = f["credit"]; s = c["seq"]
        if set(f) != STMT_KEYS: F.append(f"seq {s}: top-level fields {sorted(set(f) ^ STMT_KEYS)}")
        if set(c) != CREDIT_KEYS: F.append(f"seq {s}: credit fields {sorted(set(c) ^ CREDIT_KEYS)}")
        if s != i + 1: F.append(f"seq gap: expected {i + 1}, got {s}")
        if i == 0 and c["prev"] is not None: F.append("seq 1 prev is not null")
        if i > 0:
            pe, pf = files[i - 1]
            if c["prev"] != pe["feedbackHash"]: F.append(f"seq {s}: prev != feedbackHash of seq {s - 1}")
            if c["window"]["fromBlock"] != pf["credit"]["window"]["toBlock"] + 1: F.append(f"seq {s}: window not back to back")
        if c["asset"] != base["asset"] or c["decimals"] != base["decimals"]: F.append(f"seq {s}: asset/decimals changed")
        if f["valueDecimals"] != c["decimals"]: F.append(f"seq {s}: valueDecimals != decimals")
        if f["value"] != c["closed"]["onTime"]["amount"]: F.append(f"seq {s}: value != closed.onTime.amount")
        if c["window"]["toBlock"] >= e["block"]: F.append(f"seq {s}: window ends at/after its posting block")
        if c["closed"]["recovered"] != {"count": 0, "amount": "0"}: F.append(f"seq {s}: recovered not zero (v1)")
        for sd in c["sources"]:
            key = (sd["chainId"], sd["contract"].lower())
            if key in srcs and (srcs[key]["blocks"][0], srcs[key]["events"], srcs[key]["fields"]) != (sd["blocks"][0], sd["events"], sd["fields"]):
                F.append(f"seq {s}: source {sd['contract']} declaration changed")
            srcs.setdefault(key, sd)
            if i == 0 and c["window"]["fromBlock"] > sd["blocks"][0]: F.append("seq 1 starts after a source's first block")
    # toTime == timestamp(toBlock), batched
    tbs = sorted({f["credit"]["window"]["toBlock"] for _, f in files} - set(ts_cache))
    for b, blk in zip(tbs, rpc.batch([("eth_getBlockByNumber", [hex(b), False]) for b in tbs])): ts_cache[b] = int(blk["timestamp"], 16)
    for _, f in files:
        w = f["credit"]["window"]
        if ts_cache[w["toBlock"]] != w["toTime"]: F.append(f"seq {f['credit']['seq']}: toTime != timestamp(toBlock)")
    # rebuild from every declared source, scanned from its deployment block (found here) to head
    agent_topic = "0x" + agent.to_bytes(32, "big").hex()
    loans = {}
    for (cid, addr), sd in srcs.items():
        if cid != chain_id: rep["notes"].append(f"source {addr} on chain {cid}: not rebuilt"); continue
        # scan from genesis: the public RPC keeps no historical state, so the deployment block can't be read here, and
        # a contract's logs can't predate it -- scanning from 0 never trusts the writer's `blocks` and misses nothing
        deploy_cache.setdefault(addr, 0)
        evs = {k: sig_params(v) for k, v in sd["events"].items()}
        for k, (t, ps) in evs.items():
            if [p["name"] for p in ps if p["indexed"]][1:2] != ["agentId"] and "agentId" not in [p["name"] for p in ps]:
                F.append(f"source {addr}: {k} has no agentId")
        topic_pos = {k: 1 + [p["name"] for p in ps if p["indexed"]].index("agentId") for k, (t, ps) in evs.items()}
        if len(set(topic_pos.values())) != 1: rep["notes"].append("agentId topic position differs by event: scanned per event")
        for k, (t, ps) in evs.items():
            tp = [t, None, None, None][:topic_pos[k] + 1]; tp[topic_pos[k]] = agent_topic
            for lg in rpc.logs({"address": addr, "topics": tp}, deploy_cache[addr], head):
                ev = decode_event(lg, ps)
                if ev.get("agentId") != agent: continue
                L = loans.setdefault((addr, ev["loanId"]), {"src": addr})
                rec = {"block": int(lg["blockNumber"], 16), "tx": lg["transactionHash"], "log": int(lg["logIndex"], 16), "ev": ev}
                if k == "open": L["open"] = rec
                elif "close" in L: F.append(f"loan {ev['loanId']}: closed twice")
                else: L["close"] = rec; L["kind"] = k
        rep.setdefault("deploy", {})[addr] = deploy_cache[addr]
    closes = [L for L in loans.values() if "close" in L]
    need = sorted({L["close"]["block"] for L in closes} - set(ts_cache))
    for b, blk in zip(need, rpc.batch([("eth_getBlockByNumber", [hex(b), False]) for b in need])): ts_cache[b] = int(blk["timestamp"], 16)
    leaves = []
    for L in closes:
        sd = srcs[(chain_id, L["src"])]; amt_f, due_f = sd["fields"]["amount"], sd["fields"]["dueAt"]
        if "open" not in L: F.append(f"loan {L['close']['ev']['loanId']}: close log without an open log"); continue
        due = L["open"]["ev"][due_f]; closed = ts_cache[L["close"]["block"]]
        outcome = 3 if L["kind"] == "defaulted" else (1 if closed <= due else 2)
        amt = L["close"]["ev"][amt_f]; loan = L["close"]["ev"]["loanId"]
        leaves.append({"block": L["close"]["block"], "log": L["close"]["log"], "loan": loan, "amount": amt, "dueAt": due,
                       "closedAt": closed, "outcome": outcome, "tx": L["close"]["tx"], "src": L["src"], "openBlock": L["open"]["block"],
                       "hash": leaf_hash(chain_id, checksum(L["src"]), agent, loan, amt, due, closed, outcome, L["close"]["tx"], L["close"]["log"])})
    leaves.sort(key=lambda x: (x["block"], x["log"]))
    names = {1: "onTime", 2: "late", 3: "defaulted"}
    for _, f in files:
        c = f["credit"]; s = c["seq"]; w = c["window"]
        lv = [x for x in leaves if w["fromBlock"] <= x["block"] <= w["toBlock"]]
        tot = {k: {"count": 0, "amount": 0} for k in OUTCOMES}
        for x in lv: tot[names[x["outcome"]]]["count"] += 1; tot[names[x["outcome"]]]["amount"] += x["amount"]
        tot = {k: {"count": v["count"], "amount": str(v["amount"])} for k, v in tot.items()}
        if c["leaves"] != len(lv): F.append(f"seq {s}: leaves {c['leaves']} != rebuilt {len(lv)}")
        if c["root"] != "0x" + merkle_root([x["hash"] for x in lv]).hex(): F.append(f"seq {s}: root != rebuilt root")
        if c["closed"] != tot: F.append(f"seq {s}: closed totals {c['closed']} != rebuilt {tot}")
        op = [L for L in loans.values() if "open" in L and w["fromBlock"] <= L["open"]["block"] <= w["toBlock"]]
        opened = {"count": len(op), "amount": str(sum(L["open"]["ev"][srcs[(chain_id, L['src'])]["fields"]["amount"]] for L in op))}
        if c["opened"] != opened: F.append(f"seq {s}: opened {c['opened']} != rebuilt {opened}")
        out = [L for L in loans.values() if "open" in L and L["open"]["block"] <= w["toBlock"] and not ("close" in L and L["close"]["block"] <= w["toBlock"])]
        outs = {"count": len(out), "amount": str(sum(L["open"]["ev"][srcs[(chain_id, L['src'])]["fields"]["amount"]] for L in out))}
        if c["outstanding"] != outs: F.append(f"seq {s}: outstanding {c['outstanding']} != rebuilt {outs}")
        cls_sum = {k: {"count": sum(v[k]["count"] for v in c["classes"].values()), "amount": str(sum(int(v[k]["amount"]) for v in c["classes"].values()))} for k in OUTCOMES} if c["classes"] else tot
        if cls_sum != c["closed"]: F.append(f"seq {s}: classes do not add up to closed")
        an = c["anchors"]
        if an:
            last = lv[-len(an):]
            for a_, x in zip(an, last):
                if (int(a_["loan"]), int(a_["amount"]), a_["dueAt"], a_["closedAt"], a_["outcome"], a_["tx"].lower(), a_["log"]) != \
                   (x["loan"], x["amount"], x["dueAt"], x["closedAt"], x["outcome"], x["tx"].lower(), x["log"]):
                    F.append(f"seq {s}: anchor loan {a_['loan']} != the window's latest leaves"); break
    last_to = files[-1][1]["credit"]["window"]["toBlock"]
    rep["chain_ends"] = {"toBlock": last_to, "toTime": files[-1][1]["credit"]["window"]["toTime"], "read_at": head}
    tail = [x for x in leaves if x["block"] > last_to]
    reported = set()
    for d in defaults:
        fl = []; f = check_bytes(d, fl)
        F += [f"default entry {d['feedbackIndex']}: {x}" for x in fl]
        if f:
            if set(f["credit"]) != DEFAULT_CREDIT_KEYS: F.append(f"default entry: credit fields {sorted(set(f['credit']) ^ DEFAULT_CREDIT_KEYS)}")
            reported.add(int(f["credit"]["leaf"]["loan"]))
    head_ts = ts_cache.get("head")
    for x in leaves:
        if x["outcome"] == 3 and x["loan"] not in reported:
            age = head_ts - x["closedAt"]
            (F if age >= 86400 else rep["notes"]).append(f"default loan {x['loan']} at block {x['block']}: no credit.defaulted entry ({'failure' if age >= 86400 else 'awaiting, < 24 h'})")
    rep["tail_after_last_window"] = {"closed": len(tail), "defaults": sum(1 for x in tail if x["outcome"] == 3)}
    rep["rebuilt_leaves"] = len(leaves); rep["loans_seen"] = len(loans)
    return rep


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rpc", required=True); ap.add_argument("--registry", required=True); ap.add_argument("--agents", required=True)
    ap.add_argument("--writer"); ap.add_argument("--from-block", type=int, default=0); ap.add_argument("--out")
    a = ap.parse_args()
    rpc = RPC(a.rpc); head = int(rpc.call("eth_blockNumber", []), 16); chain_id = int(rpc.call("eth_chainId", []), 16)
    ts_cache = {"head": int(rpc.call("eth_getBlockByNumber", [hex(head), False])["timestamp"], 16)}
    deploy_cache, reports = {}, []
    for ag in [int(x) for x in a.agents.split(",")]:
        at = "0x" + ag.to_bytes(32, "big").hex()
        ents = {}
        for t, tg in TAGS.items():
            ents[t] = [decode_feedback(l) for l in rpc.logs({"address": a.registry, "topics": [NF, at, None, tg]}, a.from_block, head)]
        writers = {e["writer"] for e in ents["credit.statement"]} if not a.writer else {a.writer.lower()}
        for w in sorted(writers):
            st = [e for e in ents["credit.statement"] if e["writer"] == w]; df = [e for e in ents["credit.defaulted"] if e["writer"] == w]
            r = rebuild_agent(rpc, chain_id, ag, st, df, head, deploy_cache, ts_cache); r["writer"] = w
            reports.append(r)
            print(f"agent {ag} writer {w[:10]} statements {r['statements']} leaves {r.get('rebuilt_leaves')} "
                  f"failures {len(r['failures'])}" + (f": {r['failures'][:3]}" if r["failures"] else ""), flush=True)
    summary = {"chainId": chain_id, "read_at_block": head, "rpc_calls": rpc.n, "chains": len(reports),
               "chains_clean": sum(1 for r in reports if not r["failures"]), "reports": reports}
    if a.out: json.dump(summary, open(a.out, "w"), indent=1)
    print(f"{summary['chains_clean']}/{summary['chains']} chains rebuilt clean, read at block {head}, {rpc.n} RPC calls")


if __name__ == "__main__":
    main()
