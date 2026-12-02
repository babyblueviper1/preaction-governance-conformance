"""Clean-room checker for the x402 acceptance record, version 0 (CNSLabs/x402-acceptance-record SPEC.md).

Written by invinoveritas (babyblueviper1) from SPEC.md and CASES.md at the release under test, the x402 offer-and-receipt
extension at faa1c694 and the x402ev/1 execution-evidence text at x402 PR #3682 head 23b5c21. No other checker's source
was read. Crypto: our own stdlib Ed25519 (_ed25519.py); keccak-256 (pycryptodome); secp256k1 recovery (coincurve);
RFC 8785 (rfc8785).

verify(inputs) -> {"result", "conditions", ["disposition"], ["reason"], ["policy_refusal"]}   (AR-35, AR-36)
"""
from __future__ import annotations
import base64, hashlib, json, re

import coincurve, rfc8785
from Crypto.Hash import keccak as _keccak
import _ed25519 as ed

HEX32 = re.compile(r"^0x[0-9a-f]{64}$")
B64URL = re.compile(r"^[A-Za-z0-9_-]*$")
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
MAGIC = bytes.fromhex("1626ba7e") + bytes(28)
BODY_KEYS = {"version", "contextId", "deliveryIssuer", "confirmingParty", "signer", "authority", "termsDigest",
             "outcomeDigest", "subject", "disposition", "issuedAt"}
DISPOSITIONS = {"accepted", "rejected", "disputed"}


class Bad(Exception):
    pass


def kec(b: bytes) -> bytes:
    h = _keccak.new(digest_bits=256); h.update(b); return h.digest()


def b64u(s: str) -> bytes:
    """Canonical unpadded base64url: alphabet only, no padding, zero unused trailing bits (AR-15)."""
    if not isinstance(s, str) or not B64URL.match(s) or len(s) % 4 == 1:
        raise Bad("base64url")
    raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if base64.urlsafe_b64encode(raw).decode().rstrip("=") != s:
        raise Bad("non-canonical base64url")
    return raw


# ---------- I-JSON parsing (AR-6) ----------
def _pairs(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise Bad("duplicate member")
    return dict(pairs)


def _int(s):
    if s.startswith("-"):
        raise Bad("negative")
    return int(s)


def _float(_):
    raise Bad("fraction/exponent")


def _const(_):
    raise Bad("non-finite")


def _no_lone_surrogates(o):
    if isinstance(o, str):
        o.encode("utf-8")              # raises on a lone surrogate
    elif isinstance(o, dict):
        for k, v in o.items():
            _no_lone_surrogates(k); _no_lone_surrogates(v)
    elif isinstance(o, list):
        for v in o:
            _no_lone_surrogates(v)


def ijson(raw: bytes):
    try:
        text = raw.decode("utf-8")
        o = json.loads(text, object_pairs_hook=_pairs, parse_int=_int, parse_float=_float, parse_constant=_const)
        _no_lone_surrogates(o)
        return o
    except Bad:
        raise
    except Exception as e:
        raise Bad(f"json: {e}")


def loose_json(raw: bytes):
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception:
        return None


def jcs(o) -> bytes:
    return rfc8785.dumps(o)


def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


# ---------- body form (AR-4, AR-5, AR-1) ----------
def member_ok(body, k) -> bool:
    v = body.get(k)
    if k == "version":
        return is_int(v) and v == 0
    if k in ("contextId", "termsDigest", "outcomeDigest"):
        return isinstance(v, str) and bool(HEX32.match(v))
    if k in ("deliveryIssuer", "signer"):
        return isinstance(v, str) and v != ""
    if k == "confirmingParty":
        return isinstance(v, str)
    if k == "authority":
        return isinstance(v, dict) and set(v) == {"mode", "profile", "reference"} and all(isinstance(x, str) for x in v.values())
    if k == "subject":
        return isinstance(v, dict) and set(v) == {"profile", "reference"} and all(isinstance(x, str) for x in v.values())
    if k == "disposition":
        return isinstance(v, str)
    if k == "issuedAt":
        return is_int(v) and 0 <= v <= 2 ** 53 - 1
    return False


def parse_eip155(s):
    m = re.fullmatch(r"eip155:([1-9][0-9]*):(0x[0-9a-f]{40})", s) if isinstance(s, str) else None
    if not m:
        return None
    cid, acct = int(m.group(1)), m.group(2)
    if cid >= 2 ** 256 or acct == "0x" + "0" * 40:
        return None
    return cid, acct


# ---------- EIP-712 ----------
def _enc_str(s):
    return kec(s.encode("utf-8"))


def _u(n):
    return n.to_bytes(32, "big")


def _addr(a):
    return bytes(12) + bytes.fromhex(a[2:])


T_AUTH = "Authority(string mode,string profile,string reference)"
T_SUBJ = "Subject(string profile,string reference)"
T_ACC = ("Acceptance(uint256 version,bytes32 contextId,string deliveryIssuer,string confirmingParty,uint256 signerChainId,"
         "address signerAccount,Authority authority,bytes32 termsDigest,bytes32 outcomeDigest,Subject subject,"
         "string disposition,uint64 issuedAt)")


def acceptance_digest(body, chain_id, account) -> bytes:
    dom = kec(kec(b"EIP712Domain(string name,string version)") + _enc_str("x402 acceptance") + _enc_str("0"))
    a, s = body["authority"], body["subject"]
    ha = kec(kec(T_AUTH.encode()) + _enc_str(a["mode"]) + _enc_str(a["profile"]) + _enc_str(a["reference"]))
    hs = kec(kec(T_SUBJ.encode()) + _enc_str(s["profile"]) + _enc_str(s["reference"]))
    h = kec(kec((T_ACC + T_AUTH + T_SUBJ).encode()) + _u(body["version"]) + bytes.fromhex(body["contextId"][2:])
            + _enc_str(body["deliveryIssuer"]) + _enc_str(body["confirmingParty"]) + _u(chain_id) + _addr(account) + ha
            + bytes.fromhex(body["termsDigest"][2:]) + bytes.fromhex(body["outcomeDigest"][2:]) + hs
            + _enc_str(body["disposition"]) + _u(body["issuedAt"]))
    return kec(b"\x19\x01" + dom + h)


T_OFFER = ("Offer(uint256 version,string resourceUrl,string scheme,string network,string asset,string payTo,"
           "string amount,uint256 validUntil)")


def offer_digest712(p) -> bytes:
    dom = kec(kec(b"EIP712Domain(string name,string version,uint256 chainId)") + _enc_str("x402 offer") + _enc_str("1") + _u(1))
    vu = p.get("validUntil", 0)
    h = kec(kec(T_OFFER.encode()) + _u(p["version"]) + _enc_str(p["resourceUrl"]) + _enc_str(p["scheme"])
            + _enc_str(p["network"]) + _enc_str(p["asset"]) + _enc_str(p["payTo"]) + _enc_str(p["amount"]) + _u(vu))
    return kec(b"\x19\x01" + dom + h)


def recover(digest: bytes, sig65: bytes) -> str | None:
    v = sig65[64]
    if v >= 27:
        v -= 27
    if v not in (0, 1):
        return None
    try:
        pub = coincurve.PublicKey.from_signature_and_message(sig65[:64] + bytes([v]), digest, hasher=None)
    except Exception:
        return None
    return "0x" + kec(pub.format(compressed=False)[1:])[-20:].hex()


# ---------- trust lookups ----------
def issuer_keys(trust, issuer):
    eds, addrs = [], []
    for e in (trust.get("issuers") or []):
        if e.get("issuer") == issuer:
            for k in e.get("keys") or []:
                if "ed25519" in k:
                    try:
                        eds.append((b64u(k["ed25519"]), k.get("kid")))
                    except Bad:
                        pass
                if "address" in k and isinstance(k["address"], str):
                    addrs.append(k["address"].lower())
    return eds, addrs


def prime_order_point(b: bytes) -> bool:
    try:
        P = ed._decode(b)
    except Exception:
        return False
    return not ed.is_small_order(P) and ed.is_torsion_free(P)


def ed_verify(key: bytes, msg: bytes, sig: bytes) -> bool:
    """AR-19 + AR-20 + RFC 8032 5.1.7 (A and R of order exactly L, S < L)."""
    return len(key) == 32 and prime_order_point(key) and ed.verify(key, msg, sig)


# ---------- subject: x402ev/1 (AR-27) ----------
ADDR = re.compile(r"^0x[0-9a-fA-F]{40}$")


def load_subject(raw, trust, issuer):
    """Return the authenticated subject facts, or None (unavailable)."""
    if raw is None:
        return None
    info = loose_json(raw)
    if not isinstance(info, dict):
        return None
    try:
        for k, t in (("evidenceRef", str), ("scheme", str), ("canonicalization", str), ("payment", dict), ("request", dict),
                     ("delivery", dict), ("signer", dict)):
            if not isinstance(info.get(k), t):
                return None
        if info["canonicalization"] != "RFC8785":
            return None
        pay = info["payment"]
        for k in ("network", "payer", "payee", "amount", "asset"):
            if not isinstance(pay.get(k), str):
                return None
        sg = info["signer"]
        if sg.get("keyType") != "Ed25519" or not isinstance(sg.get("publicKey"), str) or not isinstance(sg.get("signature"), str):
            return None
        body = {k: v for k, v in info.items() if k not in ("evidenceRef", "transparency")}
        body["signer"] = {k: v for k, v in sg.items() if k != "signature"}
        pre = jcs(body)
        if info["evidenceRef"] != "x402ev/1:sha256:" + hashlib.sha256(pre).hexdigest():
            return None
        pk = b64u(sg["publicKey"])
        if pk not in [k for k, _ in issuer_keys(trust, issuer)[0]]:
            return None
        if not sg["signature"].startswith("base64url:"):
            return None
        sig = b64u(sg["signature"][len("base64url:"):])
        if not ed_verify(pk, pre, sig):
            return None
        if not (ADDR.match(pay["payer"]) and ADDR.match(pay["payee"])) or pay["payer"].lower() == pay["payee"].lower():
            return None
        cd, ts = info["delivery"].get("contentDigest"), info["delivery"].get("timestamp")
        if not (isinstance(cd, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", cd)) or not is_int(ts):
            return None
    except Bad:
        return None
    m = re.fullmatch(r"eip155:([0-9]+)", pay["network"])
    payer = f"eip155:{m.group(1)}:{pay['payer'].lower()}" if m else None
    return {"ref": info["evidenceRef"], "outcome": "0x" + cd[7:], "time": ts, "payer": payer, "pay": pay, "pubkey": pk}


# ---------- terms: x402 signed offers (AR-29) ----------
def offer_digests(terms, trust, issuer, subj):
    eds, addrs = issuer_keys(trust, issuer)
    out = []
    for raw in terms or []:
        o = loose_json(raw)
        if not isinstance(o, dict):
            continue
        try:
            if o.get("format") == "jws" and isinstance(o.get("signature"), str):
                parts = o["signature"].split(".")
                if len(parts) != 3:
                    continue
                hdr = loose_json(b64u(parts[0]))
                if not isinstance(hdr, dict) or hdr.get("alg") != "EdDSA":
                    continue
                p = loose_json(b64u(parts[1]))
                sig = b64u(parts[2])
                msg = (parts[0] + "." + parts[1]).encode()
                if not any(ed_verify(k, msg, sig) for k, _ in eds):
                    continue
            elif o.get("format") == "eip712" and isinstance(o.get("payload"), dict) and isinstance(o.get("signature"), str):
                p = o["payload"]
                if not re.fullmatch(r"0x[0-9a-fA-F]{130}", o["signature"]):
                    continue
                if not (is_int(p.get("version")) and p["version"] == 1 and all(isinstance(p.get(k), str) for k in
                        ("resourceUrl", "scheme", "network", "asset", "payTo", "amount")) and is_int(p.get("validUntil", 0))):
                    continue
                who = recover(offer_digest712(p), bytes.fromhex(o["signature"][2:]))
                if who is None or who not in addrs:
                    continue
            else:
                continue
        except (Bad, KeyError, ValueError):
            continue
        if not isinstance(p, dict) or p.get("version") != 1:
            continue
        pay = subj["pay"]
        if p.get("network") != pay["network"] or p.get("amount") != pay["amount"]:
            continue
        if not (isinstance(p.get("asset"), str) and isinstance(p.get("payTo"), str)):
            continue
        if p["asset"].lower() != pay["asset"].lower() or p["payTo"].lower() != pay["payee"].lower():
            continue
        vu = p.get("validUntil", 0)
        if not is_int(vu):
            continue
        if vu != 0 and vu < subj["time"]:
            continue
        out.append("0x" + hashlib.sha256(jcs(p)).hexdigest())
    return out


# ---------- verify (AR-35) ----------
def verify(inp: dict) -> dict:
    trust = inp.get("trust") or {}
    if inp.get("record") is None:
        return {"result": "no_record", "conditions": []}
    raw = b64u(inp["record"])
    malformed = {"result": "malformed", "conditions": ["acceptance_member_invalid"]}

    # 2. preflight
    try:
        env = ijson(raw)
        if not isinstance(env, dict):
            raise Bad("envelope")
        fmt = env.get("format")
        if fmt == "eip712":
            if set(env) != {"format", "payload", "signature"} or not isinstance(env["signature"], str):
                raise Bad("envelope shape")
            body = env["payload"]
            if not isinstance(body, dict) or not all(k in body and member_ok(body, k) for k in BODY_KEYS):
                raise Bad("typed message")
            ca = parse_eip155(body["signer"])
            if ca is None:
                raise Bad("signer")
        elif fmt == "jws":
            if set(env) != {"format", "signature"} or not isinstance(env["signature"], str):
                raise Bad("envelope shape")
            parts = env["signature"].split(".")
            if len(parts) != 3:
                raise Bad("compact")
            hdr_raw, pl_raw, sig = b64u(parts[0]), b64u(parts[1]), b64u(parts[2])
            hdr = ijson(hdr_raw)
            if not (isinstance(hdr, dict) and set(hdr) == {"alg", "kid", "typ"} and hdr["alg"] == "EdDSA"
                    and isinstance(hdr["kid"], str) and hdr["kid"] != "" and hdr["typ"] == "x402-acceptance+jws"):
                raise Bad("header")
            body = ijson(pl_raw)
            if not isinstance(body, dict) or not isinstance(body.get("signer"), str) or body["signer"] == "":
                raise Bad("payload")
        else:
            raise Bad("format")
    except Bad:
        return malformed

    # 3. key step
    verified_key = verified_account = None
    if fmt == "eip712":
        cid, acct = ca
        decl = [d for d in (inp.get("chain") or []) if d.get("chainId") == cid and str(d.get("account", "")).lower() == acct]
        if not decl:
            return {"result": "key_unresolved", "conditions": [], "reason": "chain_state_unavailable", "policy_refusal": False}
        d = decl[0]
        digest = acceptance_digest(body, cid, acct)
        sigs = env["signature"]
        if d.get("code"):
            if inp.get("contractAccounts", True) is False:
                return {"result": "key_unresolved", "conditions": [], "reason": "contract_accounts_unsupported", "policy_refusal": False}
            if not re.fullmatch(r"0x(?:[0-9a-f]{2})*", sigs):
                return {"result": "malformed", "conditions": ["signature_invalid"]}
            calls = [c for c in (d.get("calls") or []) if c.get("digest") == "0x" + digest.hex() and c.get("signature") == sigs]
            if not calls:
                return {"result": "key_unresolved", "conditions": [], "reason": "chain_state_unavailable", "policy_refusal": False}
            c = calls[0]
            ok = False
            if not c.get("revert") and isinstance(c.get("returns"), str) and re.fullmatch(r"0x(?:[0-9a-fA-F]{2})*", c["returns"]):
                rd = bytes.fromhex(c["returns"][2:])
                ok = len(rd) >= 32 and rd[:32] == MAGIC
            if not ok:
                return {"result": "malformed", "conditions": ["signature_invalid"]}
        else:
            ok = False
            if re.fullmatch(r"0x[0-9a-f]{130}", sigs):
                sb = bytes.fromhex(sigs[2:])
                r, s, v = int.from_bytes(sb[:32], "big"), int.from_bytes(sb[32:64], "big"), sb[64]
                if v in (27, 28) and 0 < r < N and 0 < s <= N // 2:
                    ok = recover(digest, sb) == acct
            if not ok:
                return {"result": "malformed", "conditions": ["signature_invalid"]}
        verified_account = acct
    else:
        complete = trust.get("complete") is True
        ents = [k for k in (trust.get("keys") or []) if k.get("kid") == hdr["kid"]]
        unres = lambda why: {"result": "key_unresolved", "conditions": [], "reason": why, "policy_refusal": complete}
        if not ents:
            return unres("key_missing")
        ent = ents[0]
        if ent.get("signer") != body["signer"]:
            return unres("signer_mismatch")
        try:
            key = b64u(ent.get("key", ""))
        except Bad:
            return unres("key_refused")
        if len(key) != 32 or not prime_order_point(key):
            return unres("key_refused")
        if not ed_verify(key, (parts[0] + "." + parts[1]).encode(), sig):
            return {"result": "malformed", "conditions": ["signature_invalid"]}
        verified_key = key

    # 4. malformed pass
    cond = set()
    ok = {k: (k in body and member_ok(body, k)) for k in BODY_KEYS}
    if set(body) != BODY_KEYS or not all(ok.values()):
        cond.add("acceptance_member_invalid")
    if ok["disposition"] and body["disposition"] not in DISPOSITIONS:
        cond.add("acceptance_member_invalid")
    if fmt == "jws":
        try:
            if jcs(body) != pl_raw:
                cond.add("acceptance_member_invalid")
        except Exception:
            cond.add("acceptance_member_invalid")
    if ok["confirmingParty"] and body["confirmingParty"] == "":
        cond.add("confirming_party_absent")
    di = body.get("deliveryIssuer") if ok["deliveryIssuer"] else None
    subj = None
    known_profile = ok["subject"] and body["subject"]["profile"] == "x402ev/1"
    if known_profile and di is not None:
        sraw = None if inp.get("subject") is None else b64u(inp["subject"])
        subj = load_subject(sraw, trust, di)
    # AR-33
    if di is not None:
        eds, addrs = issuer_keys(trust, di)
        if (ok["confirmingParty"] and body["confirmingParty"] == di) or (ok["signer"] and body["signer"] == di):
            cond.add("acceptance_signer_is_issuer")
        if verified_key is not None and (verified_key in [k for k, _ in eds] or (subj and verified_key == subj["pubkey"])):
            cond.add("acceptance_signer_is_issuer")
        if verified_account is not None and verified_account in addrs:
            cond.add("acceptance_signer_is_issuer")
        if verified_key is not None and subj is None and known_profile and inp.get("subject") is not None:
            try:                                                   # key that signed the (unauthenticated) subject record
                info = loose_json(b64u(inp["subject"]))
                if isinstance(info, dict) and b64u(info["signer"]["publicKey"]) == verified_key:
                    cond.add("acceptance_signer_is_issuer")
            except Exception:
                pass
    offers = None
    if subj is not None:
        if ok["subject"] and ok["contextId"]:
            if body["subject"]["reference"] != subj["ref"] or body["contextId"] != "0x" + subj["ref"][len("x402ev/1:sha256:"):]:
                cond.add("acceptance_record_digest_mismatch")
        if ok["outcomeDigest"]:
            if body["outcomeDigest"] != subj["outcome"]:
                cond.add("acceptance_outcome_digest_mismatch")
            if inp.get("outcome") is not None and "0x" + hashlib.sha256(b64u(inp["outcome"])).hexdigest() != body["outcomeDigest"]:
                cond.add("acceptance_outcome_digest_mismatch")
        if ok["issuedAt"] and body["issuedAt"] < subj["time"]:
            cond.add("acceptance_precedes_outcome")
        offers = offer_digests([b64u(t) for t in (inp.get("terms") or [])], trust, di, subj)
        if offers and ok["termsDigest"] and body["termsDigest"] not in offers:
            cond.add("acceptance_terms_digest_mismatch")
    if cond:
        return {"result": "malformed", "conditions": sorted(cond)}
    disp = body["disposition"]
    if not known_profile:
        return {"result": "unknown", "conditions": [], "reason": "profile_unavailable", "disposition": disp}
    if subj is None or not offers:
        return {"result": "unknown", "conditions": [], "reason": "evidence_unavailable", "disposition": disp}
    # 8. authority
    a = body["authority"]
    res = False
    if a == {"mode": "direct", "profile": "payer/0", "reference": ""}:
        res = subj["payer"] is not None and body["signer"] == body["confirmingParty"] == subj["payer"]
    elif a == {"mode": "declared", "profile": "declared-evidence/0", "reference": ""}:
        res = any(e.get("confirmingParty") == body["confirmingParty"] and e.get("signer") == body["signer"]
                  and e.get("subjectProfile") == body["subject"]["profile"] and e.get("subjectReference") == body["subject"]["reference"]
                  for e in (trust.get("authority") or []))
    if not res:
        return {"result": "unknown", "conditions": ["acceptance_authority_unresolved"], "disposition": disp}
    return {"result": "verified", "conditions": [], "disposition": disp}
